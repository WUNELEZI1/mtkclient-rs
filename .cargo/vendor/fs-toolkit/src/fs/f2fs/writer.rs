//! f2fs 写侧：从 Node 树构建 f2fs 镜像（与 [`super::reader::F2fsReader`] 字节级对齐）。
//!
//! 基于 format.rs 的最小布局扩展为动态节点树：
//! - 结构区固定：SB(2B) + CP(2 seg) + SIT(2 seg) + NAT(2 seg) + SSA(1 seg)，主区域从第 4096 块开始。
//! - node block 与 data block 分入不同 main segment，保证 SSA footer 的 NODE/DATA 类型单一。
//! - checkpoint 携带 6 个 current summary block（3 node + 3 data），cp_pack_total=8。
//! - SIT valid_map 使用 f2fs 的 MSB-first 位序；dentry_bitmap 使用 little-endian 位序。
//! - NAT：nid → node 物理块（9B entry，单块 455 项），主备各写一份。
//! - 目录数据块：bitmap(27B) + 214×dentry(11B) + filenames(214×8B)，含 "."/".."；
//!   长文件名占用连续 filename slot，不另开 i_addr 块。
//! - 块映射：i_addr 前 923 直接块 + i_nid[0..4] 的 direct/indirect/double-indirect
//!   node block，支持大文件（5MiB 直接节点、12MiB 间接节点均验证通过）。
//! - 限制：节点总数 ≤ 453（单 NAT block，含保留 nid 1/2）；超出返回明确错误。
//! - 外部验证：f2fs-tools `fsck.f2fs` 全项 Ok（含 Unreachable nat / SIT bitmap /
//!   valid block/node/inode count / i_blocks / other corrupted bugs）。
//!
//! 与 format.rs 共用同样的 superblock/checkpoint 结构，保证 f2fs 工具/内核可识别。

use std::collections::BTreeMap;
use std::io::Write;

use crate::error::{Error, Result};
use crate::traits::{Content, EntryKind, FsWriter, Node};

const F2FS_MAGIC: u32 = 0xF2F5_2010;
const BLOCK_SIZE: usize = 4096;
const BLOCKS_PER_SEG: u32 = 512;
const ROOT_NID: u32 = 3;
const NAT_ENTRY_PER_BLOCK: u32 = 455;
const SIT_ENTRY_PER_BLOCK: u32 = 55;
const SIT_ENTRY_SIZE: usize = 74;
const SIT_VBLOCK_MAP_SIZE: usize = 64;
const SUMMARY_SIZE: usize = 7;
const SUM_TYPE_DATA: u8 = 0;
const SUM_TYPE_NODE: u8 = 1;
const ACTIVE_LOGS: usize = 8;
const SEG_CKPT: u32 = 2;
const SEG_SIT: u32 = 2;
const SEG_NAT: u32 = 2;
const SEG_SSA: u32 = 1;
const VOLUME_LABEL: &[u8] = b"fs-toolkit";

// superblock 偏移
const SB_OFFSET: usize = 1024;
const SB_MAGIC: usize = 0x000;
const SB_MAJOR_VER: usize = 0x004;
const SB_MINOR_VER: usize = 0x006;
const SB_LOG_SECTORSIZE: usize = 0x008;
const SB_LOG_SECTORS_PER_BLOCK: usize = 0x00C;
const SB_LOG_BLOCKSIZE: usize = 0x010;
const SB_LOG_BLOCKS_PER_SEG: usize = 0x014;
const SB_SEGS_PER_SEC: usize = 0x018;
const SB_SECS_PER_ZONE: usize = 0x01C;
const SB_BLOCK_COUNT: usize = 0x024;
const SB_SECTION_COUNT: usize = 0x02C;
const SB_SEGMENT_COUNT: usize = 0x030;
const SB_SEGMENT_COUNT_CKPT: usize = 0x034;
const SB_SEGMENT_COUNT_SIT: usize = 0x038;
const SB_SEGMENT_COUNT_NAT: usize = 0x03C;
const SB_SEGMENT_COUNT_SSA: usize = 0x040;
const SB_SEGMENT_COUNT_MAIN: usize = 0x044;
const SB_SEGMENT0_BLKADDR: usize = 0x048;
const SB_CP_BLKADDR: usize = 0x04C;
const SB_SIT_BLKADDR: usize = 0x050;
const SB_NAT_BLKADDR: usize = 0x054;
const SB_SSA_BLKADDR: usize = 0x058;
const SB_MAIN_BLKADDR: usize = 0x05C;
const SB_ROOT_INO: usize = 0x060;
const SB_NODE_INO: usize = 0x064;
const SB_META_INO: usize = 0x068;
const SB_VOLUME_NAME: usize = 0x07C;
const SB_FEATURE: usize = 0x884;
const SB_CRC: usize = 0xBFC;

// checkpoint 偏移
const CP_VERSION: usize = 0x000;
const CP_USER_BLOCK_COUNT: usize = 0x008;
const CP_VALID_BLOCK_COUNT: usize = 0x010;
const CP_RSV_SEGMENT_COUNT: usize = 0x018;
const CP_OVERPROV_SEGMENT_COUNT: usize = 0x01C;
const CP_FREE_SEGMENT_COUNT: usize = 0x020;
const CP_CUR_NODE_SEGNO: usize = 0x024;
const CP_CUR_NODE_BLKOFF: usize = 0x044;
const CP_CUR_DATA_SEGNO: usize = 0x054;
const CP_CUR_DATA_BLKOFF: usize = 0x074;
const CP_CKPT_FLAGS: usize = 0x084;
const CP_CP_PACK_TOTAL_BLOCK_COUNT: usize = 0x088;
const CP_VALID_NODE_COUNT: usize = 0x090;
const CP_VALID_INODE_COUNT: usize = 0x094;
const CP_NEXT_FREE_NID: usize = 0x098;
const CP_SIT_VER_BITMAP_BYTESIZE: usize = 0x09C;
const CP_NAT_VER_BITMAP_BYTESIZE: usize = 0x0A0;
const CP_CHECKSUM_OFFSET: usize = 0x0A4;

// inode 字段
const INODE_I_MODE: usize = 0x000;
const INODE_I_ADVISE: usize = 0x002;
const INODE_I_INLINE: usize = 0x003;
const INODE_I_UID: usize = 0x004;
const INODE_I_GID: usize = 0x008;
const INODE_I_LINKS: usize = 0x00C;
const INODE_I_SIZE: usize = 0x010;
const INODE_I_BLOCKS: usize = 0x018;
const INODE_I_ADDR: usize = 0x168;
const INODE_I_GENERATION: usize = 0x044;
const INODE_I_PINO: usize = 0x054;
const INODE_I_DIR_LEVEL: usize = 0x15B;
const INODE_I_NID: usize = 0xFD4;
const NODE_FOOTER_NID: usize = 0xFE8;
const NODE_FOOTER_INO: usize = 0xFEC;
const NODE_FOOTER_FLAG: usize = 0xFF0;
const NODE_FOOTER_CP_VER: usize = 0xFF4;
const NODE_FOOTER_NEXT_BLKADDR: usize = 0xFFC;

// dentry
const DENTRY_BITMAP: usize = 0x000;
const DENTRY_ENTRIES: usize = 0x01E;
const DENTRY_FILENAMES: usize = 0x950;
const DENTRY_SLOTS: usize = 214;
const DENTRY_ENTRY_SIZE: usize = 11;
const INODE_ADDRS: usize = 923;
const NODE_ADDRS: usize = 1018;

// f2fs dentry file_type 使用 include/f2fs_fs.h 的 FILE_TYPE 枚举：
// UNKNOWN=0, REG=1, DIR=2, CHR=3, BLK=4, FIFO=5, SOCK=6, SYMLINK=7。
const FILE_TYPE_DIR: u8 = 2;
const FILE_TYPE_FILE: u8 = 1;
const FILE_TYPE_SYMLINK: u8 = 7;

const CURSEG_WARM_DATA: u8 = 1;
const CURSEG_HOT_NODE: u8 = 3;

/// f2fs 镜像构建器。
#[derive(Debug, Clone, Copy, Default)]
pub struct F2fsWriter;

impl F2fsWriter {
    pub fn new() -> Self {
        Self
    }

    pub fn build_vec(&mut self, nodes: &[Node]) -> Result<Vec<u8>> {
        let plan = Plan::build(nodes)?;
        let mut out = Vec::new();
        {
            let mut w = Sink::new(&mut out);
            plan.emit(&mut w)?;
        }
        Ok(out)
    }
}

impl FsWriter for F2fsWriter {
    fn build(&mut self, nodes: &[Node], total_size: u64, out: &mut dyn Write) -> Result<()> {
        let plan = Plan::build(nodes)?;
        let need = plan.image_size();
        if need > total_size {
            return Err(Error::msg(format!(
                "f2fs 内容需 {need} 字节，超过分区 {total_size} 字节"
            )));
        }
        let mut w = Sink::new(out);
        plan.emit(&mut w)
    }

    fn kind(&self) -> &'static str {
        "f2fs"
    }
}

struct PNode {
    path: String,
    name: String,
    kind: EntryKind,
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    nlink: u32,
    data: Vec<u8>,
    nid: u32,
    node_blk: u32,
    data_blks: Vec<u32>,
    children: Vec<usize>,
    parent_nid: u32,
    i_nids: [u32; 5],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtraNodeKind {
    Direct,
    Indirect,
    DoubleIndirect,
}

struct ExtraNode {
    nid: u32,
    node_blk: u32,
    owner: usize,
    kind: ExtraNodeKind,
    /// Direct: 文件内 data block 序号；Indirect: direct node nid；DoubleIndirect: indirect node nid。
    values: Vec<u32>,
}

#[derive(Debug, Clone, Copy)]
struct DataSummary {
    blk: u32,
    nid: u32,
    ofs: u16,
}

struct Plan {
    nodes: Vec<PNode>,
    extra_nodes: Vec<ExtraNode>,
    next_nid: u32,
    image_blocks: u32,
    segment_count: u32,
    seg_main: u32,
    node_segments: u32,
    data_segments: u32,
    data_blkaddr: u32,
    node_used: u32,
    data_used: u32,
    data_summaries: Vec<DataSummary>,
    // 元数据块地址
    cp_blkaddr: u32,
    sit_blkaddr: u32,
    nat_blkaddr: u32,
    ssa_blkaddr: u32,
    main_blkaddr: u32,
}

impl Plan {
    // 索引循环用于在同一迭代中修改 list[idx] 的多个字段（data_blks/i_nids）
    // 并向 extra_nodes 追加、递增 next_nid；iter_mut 会与后续 list[owner] 的
    // 可变借用冲突，故索引访问是刻意选择。
    #[allow(clippy::needless_range_loop)]
    fn build(nodes: &[Node]) -> Result<Self> {
        // 固定结构区布局
        let cp_blkaddr = BLOCKS_PER_SEG;
        let sit_blkaddr = cp_blkaddr + 2 * BLOCKS_PER_SEG;
        let nat_blkaddr = sit_blkaddr + 2 * BLOCKS_PER_SEG;
        let ssa_blkaddr = nat_blkaddr + 2 * BLOCKS_PER_SEG;
        let main_blkaddr = ssa_blkaddr + BLOCKS_PER_SEG;

        // 1) 目录集合（根 + 隐式父 + 显式目录）
        let mut dirs = std::collections::BTreeSet::new();
        dirs.insert(String::new());
        for n in nodes {
            let parts: Vec<&str> = n.entry.path.split('/').filter(|s| !s.is_empty()).collect();
            for i in 1..parts.len() {
                dirs.insert(parts[..i].join("/"));
            }
            if n.entry.kind == EntryKind::Dir {
                dirs.insert(n.entry.path.clone());
            }
        }

        // 2) 建节点列表：root 固定 nid=3，其余从 4 递增
        let mut list: Vec<PNode> = Vec::new();
        let mut index: BTreeMap<String, usize> = BTreeMap::new();
        // root
        index.insert(String::new(), 0);
        list.push(PNode {
            path: String::new(),
            name: String::new(),
            kind: EntryKind::Dir,
            mode: 0o040755,
            uid: 0,
            gid: 0,
            size: 0,
            nlink: 2,
            data: Vec::new(),
            nid: ROOT_NID,
            node_blk: 0,
            data_blks: Vec::new(),
            children: Vec::new(),
            parent_nid: ROOT_NID,
            i_nids: [0; 5],
        });
        let mut next_nid = ROOT_NID + 1;

        for d in dirs.iter().filter(|d| !d.is_empty()) {
            let name = d.rsplit('/').next().unwrap_or(d).to_string();
            let idx = list.len();
            index.insert(d.clone(), idx);
            list.push(PNode {
                path: d.clone(),
                name,
                kind: EntryKind::Dir,
                mode: 0o040755,
                uid: 0,
                gid: 0,
                size: 0,
                nlink: 2,
                data: Vec::new(),
                nid: next_nid,
                node_blk: 0,
                data_blks: Vec::new(),
                children: Vec::new(),
                parent_nid: ROOT_NID,
                i_nids: [0; 5],
            });
            next_nid += 1;
        }

        for n in nodes {
            let p = n.entry.path.trim_matches('/');
            if n.entry.kind == EntryKind::Dir {
                if let Some(&idx) = index.get(p) {
                    let d = &mut list[idx];
                    d.mode = n.entry.mode;
                    d.uid = n.entry.uid;
                    d.gid = n.entry.gid;
                }
                continue;
            }
            let data = match &n.content {
                Content::Inline(v) => v.clone(),
                Content::HostFile(path) => std::fs::read(path)
                    .map_err(|e| Error::msg(format!("f2fs: 读取 {:?} 失败: {e}", path)))?,
                Content::None if n.entry.kind == EntryKind::Symlink => {
                    n.entry.symlink_target.clone().unwrap_or_default().into_bytes()
                }
                Content::None => Vec::new(),
            };
            let name = p.rsplit('/').next().unwrap_or(p).to_string();
            let idx = list.len();
            index.insert(p.to_string(), idx);
            list.push(PNode {
                path: p.to_string(),
                name,
                kind: n.entry.kind,
                mode: n.entry.mode,
                uid: n.entry.uid,
                gid: n.entry.gid,
                size: data.len() as u64,
                nlink: 1,
                data,
                nid: next_nid,
                node_blk: 0,
                data_blks: Vec::new(),
                children: Vec::new(),
                parent_nid: ROOT_NID,
                i_nids: [0; 5],
            });
            next_nid += 1;
        }

        // 3) 父子关系（按名字排序，dentry 需有序）
        let names: Vec<String> = list.iter().map(|p| p.name.clone()).collect();
        for i in 0..list.len() {
            if list[i].path.is_empty() {
                continue;
            }
            let parent = match list[i].path.rfind('/') {
                Some(k) => &list[i].path[..k],
                None => "",
            };
            if let Some(&pi) = index.get(parent) {
                list[pi].children.push(i);
                list[i].parent_nid = list[pi].nid;
            }
        }
        for p in &mut list {
            p.children.sort_by(|&a, &b| names[a].cmp(&names[b]));
        }
        for i in 0..list.len() {
            if list[i].kind != EntryKind::Dir {
                continue; // 普通文件/symlink 的 nlink 保持为 1
            }
            let subs = list[i]
                .children
                .iter()
                .filter(|&&c| list[c].kind == EntryKind::Dir)
                .count();
            list[i].nlink = 2 + subs as u32;
        }

        // 4) 建立文件块映射。inode 内 923 个直接地址，其后走 i_nid[0..4]：
        //    direct(2) / indirect(2) / double-indirect(1)，与 f2fs-tools 官方布局一致。
        let mut extra_nodes: Vec<ExtraNode> = Vec::new();
        for idx in 0..list.len() {
            if list[idx].kind == EntryKind::Dir {
                list[idx].data_blks.push(0); // 目录 dentry block 后面分配物理地址
                continue;
            }
            let nblocks = list[idx].data.len().div_ceil(BLOCK_SIZE);
            for _ in 0..nblocks {
                list[idx].data_blks.push(0);
            }
            let mut consumed = nblocks.min(INODE_ADDRS);

            for slot in 0..2 {
                if consumed >= nblocks {
                    break;
                }
                let count = (nblocks - consumed).min(NODE_ADDRS);
                let nid = next_nid;
                next_nid += 1;
                extra_nodes.push(ExtraNode {
                    nid,
                    node_blk: 0,
                    owner: idx,
                    kind: ExtraNodeKind::Direct,
                    values: (0..count).map(|j| (consumed + j) as u32).collect(),
                });
                list[idx].i_nids[slot] = nid;
                consumed += count;
            }

            for slot in 2..4 {
                if consumed >= nblocks {
                    break;
                }
                let ind_nid = next_nid;
                next_nid += 1;
                extra_nodes.push(ExtraNode {
                    nid: ind_nid,
                    node_blk: 0,
                    owner: idx,
                    kind: ExtraNodeKind::Indirect,
                    values: Vec::new(),
                });
                let ind_pos = extra_nodes.len() - 1;
                list[idx].i_nids[slot] = ind_nid;
                while consumed < nblocks && extra_nodes[ind_pos].values.len() < NODE_ADDRS {
                    let count = (nblocks - consumed).min(NODE_ADDRS);
                    let d_nid = next_nid;
                    next_nid += 1;
                    extra_nodes.push(ExtraNode {
                        nid: d_nid,
                        node_blk: 0,
                        owner: idx,
                        kind: ExtraNodeKind::Direct,
                        values: (0..count).map(|j| (consumed + j) as u32).collect(),
                    });
                    extra_nodes[ind_pos].values.push(d_nid);
                    consumed += count;
                }
            }

            if consumed < nblocks {
                let double_nid = next_nid;
                next_nid += 1;
                extra_nodes.push(ExtraNode {
                    nid: double_nid,
                    node_blk: 0,
                    owner: idx,
                    kind: ExtraNodeKind::DoubleIndirect,
                    values: Vec::new(),
                });
                let double_pos = extra_nodes.len() - 1;
                list[idx].i_nids[4] = double_nid;
                'double: while consumed < nblocks && extra_nodes[double_pos].values.len() < NODE_ADDRS
                {
                    let ind_nid = next_nid;
                    next_nid += 1;
                    extra_nodes.push(ExtraNode {
                        nid: ind_nid,
                        node_blk: 0,
                        owner: idx,
                        kind: ExtraNodeKind::Indirect,
                        values: Vec::new(),
                    });
                    let ind_pos = extra_nodes.len() - 1;
                    extra_nodes[double_pos].values.push(ind_nid);
                    for _ in 0..NODE_ADDRS {
                        if consumed >= nblocks {
                            break 'double;
                        }
                        let count = (nblocks - consumed).min(NODE_ADDRS);
                        let d_nid = next_nid;
                        next_nid += 1;
                        extra_nodes.push(ExtraNode {
                            nid: d_nid,
                            node_blk: 0,
                            owner: idx,
                            kind: ExtraNodeKind::Direct,
                            values: (0..count).map(|j| (consumed + j) as u32).collect(),
                        });
                        extra_nodes[ind_pos].values.push(d_nid);
                        consumed += count;
                    }
                }
            }
        }

        if list.len() + extra_nodes.len() > NAT_ENTRY_PER_BLOCK as usize - 2 {
            return Err(Error::msg(format!(
                "f2fs 节点总数 {} 超过单 NAT block 可用上限 {}（含保留 nid 1/2）",
                list.len() + extra_nodes.len(),
                NAT_ENTRY_PER_BLOCK - 2
            )));
        }

        // 5) 块分配。SSA footer 以 segment 区分 node/data，二者必须落在不同 main segment。
        let node_count = (list.len() + extra_nodes.len()) as u32;
        let node_segments = node_count / BLOCKS_PER_SEG + 1; // 末尾保留空闲块给 curseg
        let node_blkaddr = main_blkaddr;
        let mut next_node = node_blkaddr;
        for p in &mut list {
            p.node_blk = next_node;
            next_node += 1;
        }
        for e in &mut extra_nodes {
            e.node_blk = next_node;
            next_node += 1;
        }

        let data_blkaddr = node_blkaddr + node_segments * BLOCKS_PER_SEG;
        let mut next_data = data_blkaddr;
        let mut data_summaries = Vec::new();
        for (idx, p) in list.iter_mut().enumerate() {
            if p.kind == EntryKind::Dir {
                p.data_blks[0] = next_data;
                data_summaries.push(DataSummary { blk: next_data, nid: p.nid, ofs: 0 });
                next_data += 1;
                continue;
            }
            for i in 0..p.data_blks.len() {
                p.data_blks[i] = next_data;
                if i < INODE_ADDRS {
                    data_summaries.push(DataSummary { blk: next_data, nid: p.nid, ofs: i as u16 });
                }
                next_data += 1;
            }
            let _ = idx;
        }
        // Direct node 中的值已从「文件内块序号」改写为物理块地址。
        for e in &mut extra_nodes {
            if e.kind != ExtraNodeKind::Direct {
                continue;
            }
            let owner = e.owner;
            for (ofs, value) in e.values.iter_mut().enumerate() {
                let blk = list[owner].data_blks[*value as usize];
                *value = blk;
                data_summaries.push(DataSummary { blk, nid: e.nid, ofs: ofs as u16 });
            }
        }

        let data_used = next_data - data_blkaddr;
        let data_segments = data_used / BLOCKS_PER_SEG + 1; // 末尾保留空闲块给 curseg
        let seg_main = node_segments + data_segments;
        if seg_main > BLOCKS_PER_SEG {
            return Err(Error::msg(format!(
                "f2fs 主区需 {seg_main} 个 segment，超过单 SSA 区上限 {BLOCKS_PER_SEG}"
            )));
        }
        let segment_count = SEG_CKPT + SEG_SIT + SEG_NAT + SEG_SSA + seg_main;
        let image_blocks = cp_blkaddr + segment_count * BLOCKS_PER_SEG;

        Ok(Self {
            nodes: list,
            extra_nodes,
            next_nid,
            image_blocks,
            segment_count,
            seg_main,
            node_segments,
            data_segments,
            data_blkaddr,
            node_used: node_count,
            data_used,
            data_summaries,
            cp_blkaddr,
            sit_blkaddr,
            nat_blkaddr,
            ssa_blkaddr,
            main_blkaddr,
        })
    }

    fn image_size(&self) -> u64 {
        self.image_blocks as u64 * BLOCK_SIZE as u64
    }

    /// 全部 node block 数（inode + 间接节点），按物理分配顺序排列。
    fn node_count(&self) -> usize {
        self.nodes.len() + self.extra_nodes.len()
    }

    /// 第 idx 个 node block 的 nid（idx 按物理分配顺序）。
    fn node_nid(&self, idx: usize) -> u32 {
        if idx < self.nodes.len() {
            self.nodes[idx].nid
        } else {
            self.extra_nodes[idx - self.nodes.len()].nid
        }
    }

    /// 第 idx 个 node block 的 footer ino：inode 自身即 nid，间接节点指向 owner inode。
    fn node_ino(&self, idx: usize) -> u32 {
        if idx < self.nodes.len() {
            self.nodes[idx].nid
        } else {
            let e = &self.extra_nodes[idx - self.nodes.len()];
            self.nodes[e.owner].nid
        }
    }

    /// 第 idx 个 node block 的物理块地址。
    fn node_blk(&self, idx: usize) -> u32 {
        if idx < self.nodes.len() {
            self.nodes[idx].node_blk
        } else {
            self.extra_nodes[idx - self.nodes.len()].node_blk
        }
    }

    fn emit(&self, w: &mut Sink<'_>) -> Result<()> {
        let total_blocks = self.image_blocks;
        let seg0_blkaddr = self.cp_blkaddr; // fsck 要求 segment0_blkaddr == cp_blkaddr

        // superblock 主副本 + 备份
        for &off in &[SB_OFFSET, BLOCK_SIZE + SB_OFFSET] {
            let mut sb = vec![0u8; 0x1000];
            put_u32(&mut sb, SB_MAGIC, F2FS_MAGIC);
            put_u16(&mut sb, SB_MAJOR_VER, 1);
            put_u16(&mut sb, SB_MINOR_VER, 2);
            put_u8(&mut sb, SB_LOG_SECTORSIZE, 9);
            put_u8(&mut sb, SB_LOG_SECTORS_PER_BLOCK, 3);
            put_u8(&mut sb, SB_LOG_BLOCKSIZE, 12);
            put_u8(&mut sb, SB_LOG_BLOCKS_PER_SEG, 9);
            put_u8(&mut sb, SB_SEGS_PER_SEC, 1);
            put_u32(&mut sb, SB_SECS_PER_ZONE, 1); // segs_per_zone = segs_per_sec * secs_per_zone，不能为 0
            put_u64(&mut sb, SB_BLOCK_COUNT, total_blocks as u64);
            put_u32(&mut sb, SB_SECTION_COUNT, self.segment_count);
            put_u32(&mut sb, SB_SEGMENT_COUNT, self.segment_count);
            put_u32(&mut sb, SB_SEGMENT_COUNT_CKPT, SEG_CKPT);
            put_u32(&mut sb, SB_SEGMENT_COUNT_SIT, SEG_SIT);
            put_u32(&mut sb, SB_SEGMENT_COUNT_NAT, SEG_NAT);
            put_u32(&mut sb, SB_SEGMENT_COUNT_SSA, SEG_SSA);
            put_u32(&mut sb, SB_SEGMENT_COUNT_MAIN, self.seg_main);
            put_u32(&mut sb, SB_SEGMENT0_BLKADDR, seg0_blkaddr);
            put_u32(&mut sb, SB_CP_BLKADDR, self.cp_blkaddr);
            put_u32(&mut sb, SB_SIT_BLKADDR, self.sit_blkaddr);
            put_u32(&mut sb, SB_NAT_BLKADDR, self.nat_blkaddr);
            put_u32(&mut sb, SB_SSA_BLKADDR, self.ssa_blkaddr);
            put_u32(&mut sb, SB_MAIN_BLKADDR, self.main_blkaddr);
            put_u32(&mut sb, SB_ROOT_INO, ROOT_NID);
            put_u32(&mut sb, SB_NODE_INO, 1);
            put_u32(&mut sb, SB_META_INO, 2);
            sb[SB_VOLUME_NAME..SB_VOLUME_NAME + VOLUME_LABEL.len()].copy_from_slice(VOLUME_LABEL);
            put_u32(&mut sb, SB_FEATURE, 0); // 最小特性集，与 format.rs 一致
            put_u32(&mut sb, SB_CRC, 0); // checksum 省略（reader 不校验）
            w.write_at(off as u64, &sb)?;
        }

        // checkpoint 主副本 + 备份
        let sit_ver_bytes = (SEG_SIT * BLOCKS_PER_SEG).div_ceil(8);
        let nat_ver_bytes = (SEG_NAT * BLOCKS_PER_SEG).div_ceil(8);
        let node_curseg = self.node_segments - 1;
        let node_blkoff = self.node_used - node_curseg * BLOCKS_PER_SEG;
        let data_curseg = self.node_segments + self.data_segments - 1;
        let data_blkoff = self.data_used - (data_curseg - self.node_segments) * BLOCKS_PER_SEG;

        // checkpoint 内需要携带 6 个 current summary block：3 node + 3 data。
        let set_summary = |block: &mut [u8], idx: usize, nid: u32, ofs: u16| {
            let off = idx * SUMMARY_SIZE;
            put_u32(block, off, nid);
            block[off + 4] = 0; // version，与 NAT version 一致
            put_u16(block, off + 5, ofs);
        };
        let seal_summary = |block: &mut [u8], entry_type: u8| {
            block[BLOCK_SIZE - 5] = entry_type;
            let crc = f2fs_crc32(F2FS_MAGIC, &block[..BLOCK_SIZE - 4]);
            put_u32(block, BLOCK_SIZE - 4, crc);
        };
        let mut node_sum = vec![0u8; BLOCK_SIZE];
        let cur_node_first = self.main_blkaddr + node_curseg * BLOCKS_PER_SEG;
        for i in 0..self.node_count() {
            if self.node_blk(i) >= cur_node_first && self.node_blk(i) < cur_node_first + BLOCKS_PER_SEG {
                set_summary(&mut node_sum, (self.node_blk(i) - cur_node_first) as usize, self.node_nid(i), 0);
            }
        }
        seal_summary(&mut node_sum, SUM_TYPE_NODE);
        let mut data_sum = vec![0u8; BLOCK_SIZE];
        let cur_data_first = self.data_blkaddr + (self.data_segments - 1) * BLOCKS_PER_SEG;
        for sum in self
            .data_summaries
            .iter()
            .filter(|s| s.blk >= cur_data_first && s.blk < cur_data_first + BLOCKS_PER_SEG)
        {
            set_summary(&mut data_sum, (sum.blk - cur_data_first) as usize, sum.nid, sum.ofs);
        }
        seal_summary(&mut data_sum, SUM_TYPE_DATA);

        for &cp in &[self.cp_blkaddr, self.cp_blkaddr + BLOCKS_PER_SEG] {
            let mut c = vec![0u8; BLOCK_SIZE];
            put_u64(&mut c, CP_VERSION, 1);
            put_u64(&mut c, CP_USER_BLOCK_COUNT, self.seg_main as u64 * BLOCKS_PER_SEG as u64);
            put_u64(&mut c, CP_VALID_BLOCK_COUNT, (self.node_used + self.data_used) as u64);
            put_u32(&mut c, CP_RSV_SEGMENT_COUNT, 0);
            put_u32(&mut c, CP_OVERPROV_SEGMENT_COUNT, 0);
            put_u32(&mut c, CP_FREE_SEGMENT_COUNT, 0);
            put_u32(&mut c, CP_CKPT_FLAGS, 0);
            for i in 0..ACTIVE_LOGS {
                put_u32(&mut c, CP_CUR_NODE_SEGNO + i * 4, node_curseg);
                put_u16(&mut c, CP_CUR_NODE_BLKOFF + i * 2, node_blkoff as u16);
                put_u32(&mut c, CP_CUR_DATA_SEGNO + i * 4, data_curseg);
                put_u16(&mut c, CP_CUR_DATA_BLKOFF + i * 2, data_blkoff as u16);
            }
            put_u32(&mut c, CP_CP_PACK_TOTAL_BLOCK_COUNT, 8);
            put_u32(&mut c, CP_VALID_NODE_COUNT, self.node_count() as u32);
            put_u32(&mut c, CP_VALID_INODE_COUNT, self.nodes.len() as u32);
            put_u32(&mut c, CP_NEXT_FREE_NID, self.next_nid);
            put_u32(&mut c, CP_SIT_VER_BITMAP_BYTESIZE, sit_ver_bytes);
            put_u32(&mut c, CP_NAT_VER_BITMAP_BYTESIZE, nat_ver_bytes);
            // checkpoint CRC：offset@0xFFC，CRC32(poly 0xEDB88320, init=F2FS_SUPER_MAGIC,
            // 范围 cp[0..0xFFC])，无 final xor（f2fs_cal_crc32 语义）。
            let crc_off = BLOCK_SIZE - 4;
            put_u32(&mut c, CP_CHECKSUM_OFFSET, crc_off as u32);
            let crc = f2fs_crc32(F2FS_MAGIC, &c[..crc_off]);
            put_u32(&mut c, crc_off, crc);
            w.write_at(cp as u64 * BLOCK_SIZE as u64, &c)?;
            for i in 0..3 {
                w.write_at((cp + 1 + i) as u64 * BLOCK_SIZE as u64, &node_sum)?;
            }
            for i in 0..3 {
                w.write_at((cp + 4 + i) as u64 * BLOCK_SIZE as u64, &data_sum)?;
            }
            w.write_at((cp + 7) as u64 * BLOCK_SIZE as u64, &c)?;
        }

        // SIT：segment 从 cp_blkaddr 开始计数（SB 所在的前 512 块不计入 segment_count）。
        // SIT 区只描述 main area segment，索引从 0 开始，不含 CP/SIT/NAT/SSA 元数据段。
        let sit_blocks = self.seg_main.div_ceil(SIT_ENTRY_PER_BLOCK);
        let mut sit = vec![0u8; sit_blocks as usize * BLOCK_SIZE];
        let mut set_sit = |seg: u32, vblocks: u16, seg_type: u8, bits: &[usize]| {
            let blk = seg / SIT_ENTRY_PER_BLOCK; // 相对 SIT 区起始块，不是绝对块号
            let idx = (seg % SIT_ENTRY_PER_BLOCK) as usize;
            let off = blk as usize * BLOCK_SIZE + idx * SIT_ENTRY_SIZE;
            if off + SIT_ENTRY_SIZE > sit.len() {
                return;
            }
            let vbits = (vblocks & 0x03FF) | ((seg_type as u16 & 0x07) << 10);
            sit[off..off + 2].copy_from_slice(&vbits.to_le_bytes());
            for &bit in bits {
                if bit < SIT_VBLOCK_MAP_SIZE * 8 {
                    // f2fs SIT valid_map 使用 f2fs_test_bit 的 MSB-first 位序，
                    // 与 dentry_bitmap 的 little-endian 位序不同。
                    sit[off + 2 + bit / 8] |= 1 << (7 - (bit % 8));
                }
            }
        };
        for s in 0..self.node_segments {
            let start = s * BLOCKS_PER_SEG;
            let end = (start + BLOCKS_PER_SEG).min(self.node_used);
            let bits: Vec<usize> = (start..end).map(|b| (b - start) as usize).collect();
            set_sit(s, (end - start) as u16, CURSEG_HOT_NODE, &bits);
        }
        for s in 0..self.data_segments {
            let start = s * BLOCKS_PER_SEG;
            let end = (start + BLOCKS_PER_SEG).min(self.data_used);
            let bits: Vec<usize> = (start..end).map(|b| (b - start) as usize).collect();
            set_sit(self.node_segments + s, (end - start) as u16, CURSEG_WARM_DATA, &bits);
        }
        for &blk in &[self.sit_blkaddr, self.sit_blkaddr + BLOCKS_PER_SEG] {
            w.write_at(blk as u64 * BLOCK_SIZE as u64, &sit)?;
        }

        // NAT：nid → node 物理块。SEG_NAT=2 表示主备各 1 segment，
        // 每个 NAT segment 512 block；本实现限制单 NAT block，故只写第一块的两份副本。
        let mut nat = vec![0u8; SEG_NAT as usize * BLOCK_SIZE];
        for i in 0..self.node_count() {
            let nid = self.node_nid(i);
            let off = nid as usize * 9;
            if off + 9 > nat.len() {
                return Err(Error::msg(format!("NAT 越界: nid {nid}")));
            }
            nat[off] = 0; // version：与 SSA summary / node footer 的 cp_ver 一致
            nat[off + 1..off + 5].copy_from_slice(&self.node_ino(i).to_le_bytes());
            nat[off + 5..off + 9].copy_from_slice(&self.node_blk(i).to_le_bytes());
        }
        // node inode(nid=1) 与 meta inode(nid=2) 是 f2fs 保留项，fsck 要求其 NAT 有效。
        for &special in &[1u32, 2u32] {
            let off = special as usize * 9;
            nat[off] = 0;
            nat[off + 1..off + 5].copy_from_slice(&special.to_le_bytes());
            nat[off + 5..off + 9].copy_from_slice(&1u32.to_le_bytes());
        }
        for &blk in &[self.nat_blkaddr, self.nat_blkaddr + BLOCKS_PER_SEG] {
            w.write_at(blk as u64 * BLOCK_SIZE as u64, &nat)?;
        }

        // SSA：每个 main segment 一个 summary block；footer 标明 node/data 类型。
        // 必须在 node/data block 之前写，Sink 是顺序输出，不支持回写。
        let mut ssa = vec![0u8; self.seg_main as usize * BLOCK_SIZE];
        for s in 0..self.node_segments {
            let start = s as usize * BLOCK_SIZE;
            let block = &mut ssa[start..start + BLOCK_SIZE];
            let first = s * BLOCKS_PER_SEG;
            let end = (first + BLOCKS_PER_SEG).min(self.node_count() as u32);
            for i in first..end {
                set_summary(block, (i - first) as usize, self.node_nid(i as usize), 0);
            }
            seal_summary(block, SUM_TYPE_NODE);
        }
        for d in 0..self.data_segments {
            let seg = self.node_segments + d;
            let start = seg as usize * BLOCK_SIZE;
            let block = &mut ssa[start..start + BLOCK_SIZE];
            let seg_first_blk = self.data_blkaddr + d * BLOCKS_PER_SEG;
            for sum in self.data_summaries.iter().filter(|s| {
                s.blk >= seg_first_blk && s.blk < seg_first_blk + BLOCKS_PER_SEG
            }) {
                set_summary(block, (sum.blk - seg_first_blk) as usize, sum.nid, sum.ofs);
            }
            seal_summary(block, SUM_TYPE_DATA);
        }
        w.write_at(self.ssa_blkaddr as u64 * BLOCK_SIZE as u64, &ssa)?;

        // node blocks（inode + footer）
        for p in &self.nodes {
            let mut node = vec![0u8; BLOCK_SIZE];
            put_u16(&mut node, INODE_I_MODE, p.mode);
            node[INODE_I_ADVISE] = 0;
            node[INODE_I_INLINE] = 0;
            put_u32(&mut node, INODE_I_UID, p.uid);
            put_u32(&mut node, INODE_I_GID, p.gid);
            put_u32(&mut node, INODE_I_LINKS, p.nlink);
            put_u64(&mut node, INODE_I_SIZE, p.size);
            // f2fs-tools 的 fsck 将 i_blocks 与 blk_cnt 直接比较（单位 4KiB block）：
            // blk_cnt = inode node block(1) + 数据块 + 该 inode 的间接 node block 数。
            let extra = self.extra_nodes.iter().filter(|e| self.nodes[e.owner].nid == p.nid).count();
            put_u64(&mut node, INODE_I_BLOCKS, (p.data_blks.len() + 1 + extra) as u64);
            put_u32(&mut node, INODE_I_GENERATION, 1);
            put_u32(&mut node, INODE_I_PINO, p.parent_nid); // fsck 用 i_pino 校验父子关系
            node[INODE_I_DIR_LEVEL] = 0;
            // 前 923 个数据块地址直接存 inode；超过部分走 i_nid 间接节点。
            for (i, &blk) in p.data_blks.iter().enumerate().take(INODE_ADDRS) {
                put_u32(&mut node, INODE_I_ADDR + i * 4, blk);
            }
            for (i, &nid) in p.i_nids.iter().enumerate() {
                put_u32(&mut node, INODE_I_NID + i * 4, nid);
            }
            put_u32(&mut node, NODE_FOOTER_NID, p.nid);
            put_u32(&mut node, NODE_FOOTER_INO, p.nid);
            put_u32(&mut node, NODE_FOOTER_FLAG, 0);
            put_u64(&mut node, NODE_FOOTER_CP_VER, 1);
            put_u32(&mut node, NODE_FOOTER_NEXT_BLKADDR, 0xFFFF_FFFF);
            w.write_at(p.node_blk as u64 * BLOCK_SIZE as u64, &node)?;
        }

        // 间接 node blocks（direct / indirect / double-indirect）。
        // direct node 的 addr 数组在 build 中已改写为物理块地址；
        // indirect/double-indirect 的 nid 数组存子 node 的 nid。
        for e in &self.extra_nodes {
            let mut node = vec![0u8; BLOCK_SIZE];
            for (i, &v) in e.values.iter().enumerate().take(NODE_ADDRS) {
                put_u32(&mut node, i * 4, v);
            }
            put_u32(&mut node, NODE_FOOTER_NID, e.nid);
            put_u32(&mut node, NODE_FOOTER_INO, self.nodes[e.owner].nid);
            put_u32(&mut node, NODE_FOOTER_FLAG, 0);
            put_u64(&mut node, NODE_FOOTER_CP_VER, 1);
            put_u32(&mut node, NODE_FOOTER_NEXT_BLKADDR, 0xFFFF_FFFF);
            w.write_at(e.node_blk as u64 * BLOCK_SIZE as u64, &node)?;
        }

        // data blocks
        for p in &self.nodes {
            if p.kind == EntryKind::Dir {
                // 目录数据块：bitmap + dentry + filenames（含 "."/".."）
                let mut d = vec![0u8; BLOCK_SIZE];
                let mut slots: Vec<(u32, &[u8], u8)> = Vec::new();
                // "." 与 ".."（f2fs 惯例显式存在）
                slots.push((p.nid, b".", FILE_TYPE_DIR));
                slots.push((p.parent_nid, b"..", FILE_TYPE_DIR));
                for &c in &p.children {
                    let child = &self.nodes[c];
                    slots.push((child.nid, child.name.as_bytes(), ftype(child.kind)));
                }
                let total_slots: usize = slots
                    .iter()
                    .map(|(_, name, _)| {
                        if name.is_empty() || name.len() > 255 {
                            usize::MAX
                        } else {
                            name.len().div_ceil(8)
                        }
                    })
                    .sum();
                if total_slots > DENTRY_SLOTS {
                    return Err(Error::msg(format!(
                        "目录 {} 的 dentry slot 数 {} 超过 f2fs 单块上限 {DENTRY_SLOTS}",
                        p.path, total_slots
                    )));
                }
                let mut slot = 0usize;
                for (nid, name, ftype_val) in slots {
                    let nslots = name.len().div_ceil(8);
                    for s in 0..nslots {
                        d[DENTRY_BITMAP + (slot + s) / 8] |= 1 << ((slot + s) % 8);
                    }
                    let eoff = DENTRY_ENTRIES + slot * DENTRY_ENTRY_SIZE;
                    put_u32(&mut d, eoff, hash_filename(name));
                    put_u32(&mut d, eoff + 4, nid);
                    put_u16(&mut d, eoff + 8, name.len() as u16);
                    d[eoff + 10] = ftype_val;
                    // f2fs 长文件名占用连续的 filename slot，不是额外 i_addr 块。
                    let noff = DENTRY_FILENAMES + slot * 8;
                    d[noff..noff + name.len()].copy_from_slice(name);
                    slot += nslots;
                }
                w.write_at(p.data_blks[0] as u64 * BLOCK_SIZE as u64, &d)?;
            } else if !p.data.is_empty() {
                for (i, &blk) in p.data_blks.iter().enumerate() {
                    let mut d = vec![0u8; BLOCK_SIZE];
                    let start = i * BLOCK_SIZE;
                    let end = (start + BLOCK_SIZE).min(p.data.len());
                    if start < end {
                        d[..end - start].copy_from_slice(&p.data[start..end]);
                    }
                    w.write_at(blk as u64 * BLOCK_SIZE as u64, &d)?;
                }
            }
        }

        // SB 的 block_count 是补齐后的整 segment；文件也必须补到同样长度，
        // 否则 fsck 会把尾部缺失当作截断镜像并触发额外修复。
        w.write_at(total_blocks as u64 * BLOCK_SIZE as u64, &[])?;
        Ok(())
    }
}

fn ftype(kind: EntryKind) -> u8 {
    match kind {
        EntryKind::File => FILE_TYPE_FILE,
        EntryKind::Dir => FILE_TYPE_DIR,
        EntryKind::Char => 3,
        EntryKind::Block => 4,
        EntryKind::Fifo => 5,
        EntryKind::Socket => 6,
        EntryKind::Symlink => FILE_TYPE_SYMLINK,
        EntryKind::Unknown => 0,
    }
}

/// f2fs 文件名 hash（与 format.rs 一致）
/// f2fs CRC32：反射多项式 0xEDB88320，初值由调用方给（checkpoint 用 F2FS_MAGIC），无 final xor。
fn f2fs_crc32(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xEDB8_8320 } else { 0 };
        }
    }
    crc
}

fn hash_filename(name: &[u8]) -> u32 {
    // f2fs 官方：对 "." 与 ".." 特判为 0
    if name.len() <= 2 && name[0] == b'.' && (name.len() == 1 || name[1] == b'.') {
        return 0;
    }
    let mut buf = [0x6745_2301u32, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];
    let mut p = 0usize;
    let mut len = name.len();
    loop {
        let mut inbuf = [0u32; 4];
        str2hashbuf(name, p, len, &mut inbuf);
        tea_transform(&mut buf, &inbuf);
        p += 16;
        if len <= 16 {
            break;
        }
        len -= 16;
    }
    buf[0]
}

fn tea_transform(buf: &mut [u32; 4], input: &[u32; 4]) {
    const DELTA: u32 = 0x9E37_79B9;
    let mut sum = 0u32;
    let mut b0 = buf[0];
    let mut b1 = buf[1];
    let (a, b, c, d) = (input[0], input[1], input[2], input[3]);
    for _ in 0..16 {
        sum = sum.wrapping_add(DELTA);
        b0 = b0.wrapping_add(
            ((b1 << 4).wrapping_add(a)) ^ (b1.wrapping_add(sum)) ^ ((b1 >> 5).wrapping_add(b)),
        );
        b1 = b1.wrapping_add(
            ((b0 << 4).wrapping_add(c)) ^ (b0.wrapping_add(sum)) ^ ((b0 >> 5).wrapping_add(d)),
        );
    }
    buf[0] = buf[0].wrapping_add(b0);
    buf[1] = buf[1].wrapping_add(b1);
}

fn str2hashbuf(msg: &[u8], start: usize, len: usize, out: &mut [u32; 4]) {
    let mut pad = (len as u32) | ((len as u32) << 8);
    pad |= pad << 16;
    let mut val = pad;
    let n = len.min(16);
    for i in 0..n {
        if i % 4 == 0 {
            val = pad;
        }
        val = (msg[start + i] as u32).wrapping_add(val << 8);
        if i % 4 == 3 {
            out[i / 4] = val;
            val = pad;
        }
    }
    let mut idx = n / 4;
    if !n.is_multiple_of(4) {
        out[idx] = val;
        idx += 1;
    }
    while idx < 4 {
        out[idx] = pad;
        idx += 1;
    }
}

fn put_u8(b: &mut [u8], o: usize, v: u8) {
    b[o] = v;
}
fn put_u16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

struct Sink<'a> {
    out: &'a mut dyn Write,
    pos: u64,
}
impl<'a> Sink<'a> {
    fn new(out: &'a mut dyn Write) -> Self {
        Self { out, pos: 0 }
    }
    fn write_at(&mut self, off: u64, data: &[u8]) -> Result<()> {
        let mut gap = off.saturating_sub(self.pos);
        let zeros = [0u8; 4096];
        while gap > 0 {
            let n = gap.min(zeros.len() as u64) as usize;
            self.out.write_all(&zeros[..n]).map_err(|e| Error::msg(format!("f2fs 补零失败: {e}")))?;
            gap -= n as u64;
        }
        self.pos = off.max(self.pos);
        self.out.write_all(data).map_err(|e| Error::msg(format!("f2fs 写失败: {e}")))?;
        self.pos += data.len() as u64;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::f2fs::reader::F2fsReader;
    use crate::io::MemImage;
    use crate::traits::FsReader;

    #[test]
    fn f2fs_writer_roundtrip() {
        let nodes = vec![
            Node::dir("system"),
            Node::file("system/build.prop", b"ro.build=1\n".to_vec()),
            Node::symlink("init", "/system/bin/init"),
            Node::file("big", vec![0x7B; 5000]),
        ];
        let mut w = F2fsWriter::new();
        let img = w.build_vec(&nodes).unwrap();
        assert_eq!(&img[1024..1028], &F2FS_MAGIC.to_le_bytes());
        let mut mem = MemImage::new(&img);
        let mut r = F2fsReader::open(&mut mem).unwrap();
        let entries = r.walk().unwrap();
        assert_eq!(entries.len(), 4, "条目: {:?}", entries.iter().map(|e| &e.path).collect::<Vec<_>>());
        assert_eq!(r.read("system/build.prop").unwrap(), b"ro.build=1\n");
        assert_eq!(r.read("big").unwrap(), vec![0x7B; 5000]);
        let init = r.stat("init").unwrap();
        assert_eq!(init.symlink_target.as_deref(), Some("/system/bin/init"));
    }

    #[test]
    fn f2fs_writer_large_file_direct_node() {
        // 5MiB > 923 直接块(≈3.78MiB)，触发 direct node 映射。
        let big = vec![0x5Au8; 5 * 1024 * 1024 + 123];
        let nodes = vec![
            Node::dir("d"),
            Node::file("d/big.bin", big.clone()),
        ];
        let mut w = F2fsWriter::new();
        let img = w.build_vec(&nodes).unwrap();
        let plan = Plan::build(&nodes).unwrap();
        assert!(!plan.extra_nodes.is_empty(), "应生成 direct node");
        assert_eq!(plan.extra_nodes[0].kind, ExtraNodeKind::Direct);
        assert!(plan.next_nid > plan.nodes.len() as u32 + 3);
        // 磁盘布局：i_nid[0] 指向 direct node；i_blocks 计入间接块；
        // NAT 主备均覆盖该 indirect nid（fsck unreachable 全 Ok 的关键）。
        let big_nid = plan.nodes.iter().find(|p| p.name == "big.bin").unwrap().nid;
        let ino_blk = plan.nodes.iter().find(|p| p.nid == big_nid).unwrap().node_blk as usize * BLOCK_SIZE;
        let nid0 = u32::from_le_bytes(img[ino_blk + INODE_I_NID..ino_blk + INODE_I_NID + 4].try_into().unwrap());
        assert_ne!(nid0, 0, "i_nid[0] 应指向 direct node");
        let ndata = (big.len().div_ceil(BLOCK_SIZE) + 1 + plan.extra_nodes.len()) as u64;
        assert_eq!(
            u64::from_le_bytes(img[ino_blk + INODE_I_BLOCKS..ino_blk + INODE_I_BLOCKS + 8].try_into().unwrap()),
            ndata,
            "i_blocks 应计入间接 node"
        );
        let nat = &img[plan.nat_blkaddr as usize * BLOCK_SIZE..];
        assert_ne!(
            u32::from_le_bytes(nat[nid0 as usize * 9 + 5..nid0 as usize * 9 + 9].try_into().unwrap()),
            0,
            "NAT 应覆盖 direct node"
        );
        let mut mem = MemImage::new(&img);
        let mut r = F2fsReader::open(&mut mem).unwrap();
        assert_eq!(r.read("d/big.bin").unwrap(), big);
    }

    #[test]
    fn f2fs_writer_huge_file_indirect_node() {
        // > 923 + 2×1018 = 2959 块(≈11.5MiB)，触发 indirect node 映射。
        let big = vec![0xC3u8; 12 * 1024 * 1024 + 777];
        let nodes = vec![Node::file("huge.bin", big.clone())];
        let mut w = F2fsWriter::new();
        let img = w.build_vec(&nodes).unwrap();
        let plan = Plan::build(&nodes).unwrap();
        assert!(
            plan.extra_nodes.iter().any(|e| e.kind == ExtraNodeKind::Indirect),
            "应生成 indirect node"
        );
        let mut mem = MemImage::new(&img);
        let mut r = F2fsReader::open(&mut mem).unwrap();
        assert_eq!(r.read("huge.bin").unwrap(), big);
    }

    #[test]
    fn f2fs_writer_via_trait() {
        let nodes = vec![Node::file("a", b"hello".to_vec())];
        let mut w = F2fsWriter::new();
        let mut out = Vec::new();
        w.build(&nodes, 32 * 1024 * 1024, &mut out).unwrap();
        let mut mem = MemImage::new(&out);
        let mut r = F2fsReader::open(&mut mem).unwrap();
        assert_eq!(r.read("a").unwrap(), b"hello");
    }

    #[test]
    fn f2fs_writer_on_disk_spec() {
        // 固化曾被官方 fsck 判错的布局点：cp pack、SIT 位序/类型、SSA footer、symlink ftype。
        let nodes = vec![
            Node::dir("system"),
            Node::file("system/build.prop", b"ro.build=1\n".to_vec()),
            Node::symlink("init", "/system/bin/init"),
        ];
        let mut w = F2fsWriter::new();
        let img = w.build_vec(&nodes).unwrap();

        let cp = &img[512 * BLOCK_SIZE..];
        assert_eq!(u32::from_le_bytes(cp[0x88..0x8C].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(cp[0x90..0x94].try_into().unwrap()), 4); // node_used
        assert_eq!(u16::from_le_bytes(cp[0x44..0x46].try_into().unwrap()), 4); // node cur_blkoff

        let sit = &img[1536 * BLOCK_SIZE..];
        let vbits = u16::from_le_bytes(sit[0..2].try_into().unwrap());
        assert_eq!(vbits & 0x03FF, 4);
        assert_eq!((vbits >> 10) & 7, CURSEG_HOT_NODE as u16);
        assert_eq!(sit[2], 0b1111_0000); // MSB-first: 已分配 block 0..3

        let ssa_node = &img[3584 * BLOCK_SIZE..3585 * BLOCK_SIZE];
        let ssa_data = &img[3585 * BLOCK_SIZE..3586 * BLOCK_SIZE];
        assert_eq!(ssa_node[BLOCK_SIZE - 5], SUM_TYPE_NODE);
        assert_eq!(ssa_data[BLOCK_SIZE - 5], SUM_TYPE_DATA);

        let de = &img[4608 * BLOCK_SIZE..4609 * BLOCK_SIZE];
        let bitmap = &de[DENTRY_BITMAP..DENTRY_BITMAP + 27];
        let mut slot = 0usize;
        let mut found = false;
        while slot < DENTRY_SLOTS {
            if bitmap[slot / 8] & (1 << (slot % 8)) == 0 {
                slot += 1;
                continue;
            }
            let eoff = DENTRY_ENTRIES + slot * DENTRY_ENTRY_SIZE;
            let name_len = u16::from_le_bytes(de[eoff + 8..eoff + 10].try_into().unwrap()) as usize;
            let ftype = de[eoff + 10];
            let noff = DENTRY_FILENAMES + slot * 8;
            if &de[noff..noff + name_len] == b"init" {
                assert_eq!(ftype, FILE_TYPE_SYMLINK);
                found = true;
            }
            slot += name_len.div_ceil(8);
        }
        assert!(found, "root dentry 中未找到 init");
    }
}
