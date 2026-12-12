//! f2fs 只读解析器（checkpoint 双副本选择 / NAT / node / inode / dentry）。
//!
//! on-disk 对齐 Linux f2fs_fs.h 与 fastboot-rs 最小生成器：
//! - superblock @ 1024，magic 0xF2F52010
//! - cp_blkaddr 处两份 checkpoint（间隔 1 segment），取 checkpoint_ver 大者
//! - NAT：每块 455 项，每项 9B（version@0, ino@1, blkaddr@5）：ino → node 块地址
//! - node block：inode 在块首（i_mode@0, i_size@0x10, i_addr@0x168），footer 在 0xFE8
//! - 目录数据块：dentry bitmap(27B) + entries(214×11B) + filenames(214×8B)
//!
//! 零依赖、随机读。写侧（原地分配/GC）极复杂，本 reader 提供稳定的只读能力。

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::io::RandomRead;
use crate::traits::{Entry, EntryKind, FsReader};

const F2FS_MAGIC: u32 = 0xF2F5_2010;
const SUPER_OFFSET: u64 = 1024;
const BLOCK_SIZE: u64 = 4096;
const BLOCKS_PER_SEG: u32 = 512;
const NAT_ENTRY_PER_BLOCK: u32 = 455;
const NAT_ENTRY_SIZE: usize = 9;

// superblock 字段偏移（相对 SB_OFFSET）
const SB_CP_BLKADDR: usize = 0x04C;
const SB_NAT_BLKADDR: usize = 0x054;
const SB_MAIN_BLKADDR: usize = 0x05C;
const SB_ROOT_INO: usize = 0x060;

// checkpoint
const CP_VERSION: usize = 0x000;

// inode 字段
const INODE_I_MODE: usize = 0x000;
const INODE_I_UID: usize = 0x004;
const INODE_I_GID: usize = 0x008;
const INODE_I_SIZE: usize = 0x010;
const INODE_I_ADDR: usize = 0x168;
const INODE_I_NID: usize = 0xFD4;
const NODE_FOOTER: usize = 0xFE8;
const INODE_ADDRS: usize = 923; // DEF_ADDRS_PER_INODE
const NODE_ADDRS: usize = 1018; // ADDRS_PER_BLOCK / NIDS_PER_BLOCK

// dentry
const DENTRY_BITMAP: usize = 0x000;
const DENTRY_ENTRIES: usize = 0x01E;
const DENTRY_FILENAMES: usize = 0x950;
const DENTRY_SLOTS: usize = 214;
const DENTRY_ENTRY_SIZE: usize = 11;

#[derive(Debug, Clone)]
#[allow(dead_code)] // main_blkaddr 预留
struct Superblock {
    cp_blkaddr: u64,
    nat_blkaddr: u64,
    main_blkaddr: u64,
    root_ino: u32,
}

#[derive(Debug, Clone)]
#[allow(dead_code)] // block 预留
struct Inode {
    nid: u32,
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    addrs: Vec<u32>,
    i_nids: [u32; 5],
    block: u64,
}

/// f2fs 只读读取器。
pub struct F2fsReader<'a> {
    io: &'a mut dyn RandomRead,
    sb: Superblock,
}

impl<'a> F2fsReader<'a> {
    pub fn open(io: &'a mut dyn RandomRead) -> Result<Self> {
        let sb = Self::read_super(io)?;
        Ok(Self { io, sb })
    }

    fn read_super(io: &mut dyn RandomRead) -> Result<Superblock> {
        let d = io.read_at(SUPER_OFFSET, 0x100)?;
        if d.len() < 0x64 {
            return Err(Error::msg("f2fs superblock 短读"));
        }
        let magic = u32::from_le_bytes(d[0..4].try_into().unwrap());
        if magic != F2FS_MAGIC {
            return Err(Error::msg(format!("f2fs magic 不匹配: 0x{magic:08X}")));
        }
        let cp = u32::from_le_bytes(d[SB_CP_BLKADDR..SB_CP_BLKADDR + 4].try_into().unwrap()) as u64;
        let nat = u32::from_le_bytes(d[SB_NAT_BLKADDR..SB_NAT_BLKADDR + 4].try_into().unwrap()) as u64;
        let main = u32::from_le_bytes(d[SB_MAIN_BLKADDR..SB_MAIN_BLKADDR + 4].try_into().unwrap()) as u64;
        let root = u32::from_le_bytes(d[SB_ROOT_INO..SB_ROOT_INO + 4].try_into().unwrap());
        Ok(Superblock { cp_blkaddr: cp, nat_blkaddr: nat, main_blkaddr: main, root_ino: root })
    }

    fn read_block(&mut self, blk: u64) -> Result<Vec<u8>> {
        self.io.read_at(blk * BLOCK_SIZE, BLOCK_SIZE)
    }

    /// checkpoint 双副本选择：cp_blkaddr 与 cp_blkaddr+512，取 version 大者。
    #[allow(dead_code)] // 预留：写侧恢复需要；只读路径不改状态
    fn active_checkpoint(&mut self) -> Result<Vec<u8>> {
        let a = self.read_block(self.sb.cp_blkaddr)?;
        let b = self.read_block(self.sb.cp_blkaddr + BLOCKS_PER_SEG as u64)?;
        let va = if a.len() >= 8 { u64::from_le_bytes(a[CP_VERSION..CP_VERSION + 8].try_into().unwrap()) } else { 0 };
        let vb = if b.len() >= 8 { u64::from_le_bytes(b[CP_VERSION..CP_VERSION + 8].try_into().unwrap()) } else { 0 };
        Ok(if vb > va { b } else { a })
    }

    /// NAT 查询：nid → node 物理块地址。
    fn nat_lookup(&mut self, nid: u32) -> Result<u64> {
        let idx = nid as usize;
        let blk = self.sb.nat_blkaddr + (idx / NAT_ENTRY_PER_BLOCK as usize) as u64;
        let off = (idx % NAT_ENTRY_PER_BLOCK as usize) * NAT_ENTRY_SIZE;
        let d = self.read_block(blk)?;
        if off + NAT_ENTRY_SIZE > d.len() {
            return Err(Error::msg("NAT entry 越界"));
        }
        let ino = u32::from_le_bytes(d[off + 1..off + 5].try_into().unwrap());
        let blkaddr = u32::from_le_bytes(d[off + 5..off + 9].try_into().unwrap());
        // NAT ino 对 inode node = 自身 nid；对 indirect/direct node = owner inode nid。
        // 仅拒绝空项，不做 ino==nid 的强校验（间接节点不满足该等式）。
        if ino == 0 {
            return Err(Error::msg(format!("nid {nid} NAT ino 为空")));
        }
        if blkaddr == 0 || blkaddr == u32::MAX {
            return Err(Error::msg(format!("nid {nid} 无有效块地址")));
        }
        Ok(blkaddr as u64)
    }

    /// 读 inode（node block）。
    fn read_inode(&mut self, nid: u32) -> Result<Inode> {
        let blk = self.nat_lookup(nid)?;
        let d = self.read_block(blk)?;
        if d.len() < BLOCK_SIZE as usize {
            return Err(Error::msg("node block 短读"));
        }
        let mode = u16::from_le_bytes([d[INODE_I_MODE], d[INODE_I_MODE + 1]]);
        let uid = u32::from_le_bytes(d[INODE_I_UID..INODE_I_UID + 4].try_into().unwrap());
        let gid = u32::from_le_bytes(d[INODE_I_GID..INODE_I_GID + 4].try_into().unwrap());
        let size = u64::from_le_bytes(d[INODE_I_SIZE..INODE_I_SIZE + 8].try_into().unwrap());
        // i_addr 直接块数组：0x168 起共 DEF_ADDRS_PER_INODE(923) 个。
        let mut addrs = Vec::new();
        for i in 0..INODE_ADDRS {
            let off = INODE_I_ADDR + i * 4;
            let a = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
            if a == 0 || a == u32::MAX {
                break;
            }
            addrs.push(a);
        }
        // i_nid[0..5]：direct(2) / indirect(2) / double-indirect(1)。
        let mut i_nids = [0u32; 5];
        for (i, v) in i_nids.iter_mut().enumerate() {
            let off = INODE_I_NID + i * 4;
            *v = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        }
        Ok(Inode { nid, mode, uid, gid, size, addrs, i_nids, block: blk })
    }

    /// 读一个间接 node block 的 addr/nid 数组（块首开始，footer 在 0xFE8）。
    fn read_node_addrs(&mut self, nid: u32) -> Result<Vec<u32>> {
        let blk = self.nat_lookup(nid)?;
        let d = self.read_block(blk)?;
        if d.len() < NODE_FOOTER {
            return Err(Error::msg("间接 node block 短读"));
        }
        let mut out = Vec::with_capacity(NODE_ADDRS);
        for i in 0..NODE_ADDRS {
            let a = u32::from_le_bytes(d[i * 4..i * 4 + 4].try_into().unwrap());
            if a == 0 || a == u32::MAX {
                break;
            }
            out.push(a);
        }
        Ok(out)
    }

    /// 按 f2fs 规则把 inode 的地址树展开为数据块序列，直到覆盖 need 个块。
    /// 923 直接块 → i_nid[0..2] direct → i_nid[2..4] indirect → i_nid[4] double-indirect。
    fn collect_addrs(&mut self, inode: &Inode, need: usize) -> Result<Vec<u32>> {
        let mut out = inode.addrs.clone();
        if out.len() >= need {
            out.truncate(need);
            return Ok(out);
        }
        // direct node：每个最多 NODE_ADDRS 个数据块地址。
        for &nid in &inode.i_nids[0..2] {
            if nid == 0 || nid == u32::MAX || out.len() >= need {
                continue;
            }
            for a in self.read_node_addrs(nid)? {
                out.push(a);
                if out.len() >= need {
                    break;
                }
            }
        }
        // indirect node：每个含 NODE_ADDRS 个 direct node 的 nid。
        if out.len() < need {
            for &nid in &inode.i_nids[2..4] {
                if nid == 0 || nid == u32::MAX || out.len() >= need {
                    continue;
                }
                for d_nid in self.read_node_addrs(nid)? {
                    for a in self.read_node_addrs(d_nid)? {
                        out.push(a);
                        if out.len() >= need {
                            break;
                        }
                    }
                    if out.len() >= need {
                        break;
                    }
                }
            }
        }
        // double-indirect node：含 NODE_ADDRS 个 indirect node 的 nid。
        if out.len() < need {
            let nid = inode.i_nids[4];
            if nid != 0 && nid != u32::MAX {
                for ind_nid in self.read_node_addrs(nid)? {
                    for d_nid in self.read_node_addrs(ind_nid)? {
                        for a in self.read_node_addrs(d_nid)? {
                            out.push(a);
                            if out.len() >= need {
                                break;
                            }
                        }
                        if out.len() >= need {
                            break;
                        }
                    }
                    if out.len() >= need {
                        break;
                    }
                }
            }
        }
        out.truncate(need);
        Ok(out)
    }

    fn is_dir(inode: &Inode) -> bool {
        inode.mode & 0xF000 == 0x4000
    }

    #[allow(dead_code)] // 预留：symlink 路径解析
    fn is_symlink(inode: &Inode) -> bool {
        inode.mode & 0xF000 == 0xA000
    }

    /// 读 inode 数据（按 i_addr 直接块，截断到 size）。
    fn read_file_data(&mut self, inode: &Inode) -> Result<Vec<u8>> {
        if inode.size == 0 || Self::is_dir(inode) {
            // 目录数据由 read_dir_data 处理
            if Self::is_dir(inode) {
                return self.read_dir_data(inode);
            }
            return Ok(Vec::new());
        }
        let need = (inode.size as usize).div_ceil(BLOCK_SIZE as usize);
        let addrs = self.collect_addrs(inode, need)?;
        let mut out = Vec::with_capacity(inode.size.min(1 << 20) as usize);
        for &blk in &addrs {
            let d = self.read_block(blk as u64)?;
            out.extend_from_slice(&d);
            if out.len() >= inode.size as usize {
                break;
            }
        }
        out.truncate(inode.size as usize);
        Ok(out)
    }

    fn read_dir_data(&mut self, inode: &Inode) -> Result<Vec<u8>> {
        let blk = inode.addrs.first().copied().ok_or_else(|| Error::msg("目录无数据块"))?;
        self.read_block(blk as u64)
    }

    fn parse_dentry(&mut self, data: &[u8], _inode: &Inode) -> Result<Vec<(Vec<u8>, u32, u8)>> {
        if data.len() < DENTRY_FILENAMES + DENTRY_SLOTS * 8 {
            return Err(Error::msg("目录数据块过短"));
        }
        let bitmap = &data[DENTRY_BITMAP..DENTRY_BITMAP + 27];
        let mut out = Vec::new();
        let mut slot = 0usize;
        while slot < DENTRY_SLOTS {
            if bitmap[slot / 8] & (1 << (slot % 8)) == 0 {
                slot += 1;
                continue;
            }
            let eoff = DENTRY_ENTRIES + slot * DENTRY_ENTRY_SIZE;
            let ino = u32::from_le_bytes(data[eoff + 4..eoff + 8].try_into().unwrap());
            let name_len = u16::from_le_bytes(data[eoff + 8..eoff + 10].try_into().unwrap()) as usize;
            let ftype = data[eoff + 10];
            if name_len == 0 || name_len > 255 {
                slot += 1;
                continue;
            }
            let nslots = name_len.div_ceil(8);
            let noff = DENTRY_FILENAMES + slot * 8;
            if slot + nslots > DENTRY_SLOTS || noff + name_len > data.len() {
                slot += 1;
                continue;
            }
            // 保留原始字节：fscrypt 加密目录下文件名是任意二进制。
            let name = data[noff..noff + name_len].to_vec();
            out.push((name, ino, ftype));
            // 长文件名的后续 filename slot 属于同一 dentry，不作为独立条目解析。
            slot += nslots;
        }
        Ok(out)
    }

    fn entry_from_inode(&mut self, name: &str, path: &str, inode: &Inode) -> Result<Entry> {
        let kind = match inode.mode & 0xF000 {
            0x8000 => EntryKind::File,
            0x4000 => EntryKind::Dir,
            0xA000 => EntryKind::Symlink,
            0x6000 => EntryKind::Block,
            0x2000 => EntryKind::Char,
            0x1000 => EntryKind::Fifo,
            0xC000 => EntryKind::Socket,
            _ => EntryKind::Unknown,
        };
        let mut e = Entry::new(name, path, kind);
        e.mode = inode.mode;
        e.uid = inode.uid;
        e.gid = inode.gid;
        e.size = inode.size;
        e.inode = inode.nid as u64;
        e.xattrs = BTreeMap::new(); // f2fs xattr 需独立 xattr node，本 reader 暂不解析
        if kind == EntryKind::Symlink {
            let target = self.read_file_data(inode)?;
            e.symlink_target = Some(String::from_utf8_lossy(&target).into_owned());
        }
        Ok(e)
    }

    fn resolve_nid(&mut self, path: &str) -> Result<u32> {
        let mut current = self.sb.root_ino;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            let inode = self.read_inode(current)?;
            let data = self.read_dir_data(&inode)?;
            let entries = self.parse_dentry(&data, &inode)?;
            let found = entries.iter().find(|(n, _, _)| n.as_slice() == seg.as_bytes())
                .ok_or_else(|| Error::msg(format!("f2fs 路径未找到: {path} ({seg})")))?;
            current = found.1;
        }
        Ok(current)
    }

    fn list_inner(&mut self, path: &str) -> Result<Vec<Entry>> {
        let nid = self.resolve_nid(path)?;
        let inode = self.read_inode(nid)?;
        if !Self::is_dir(&inode) {
            return Err(Error::msg(format!("不是目录: {path}")));
        }
        let data = self.read_dir_data(&inode)?;
        let entries = self.parse_dentry(&data, &inode)?;
        let mut out = Vec::new();
        // 跳过 "." 和 ".."
        for (raw, child_nid, _) in entries {
            if raw.as_slice() == b"." || raw.as_slice() == b".." {
                continue;
            }
            let name = String::from_utf8_lossy(&raw).into_owned();
            let child_path = if path.is_empty() || path == "/" {
                name.clone()
            } else {
                format!("{path}/{name}")
            };
            let child = self.read_inode(child_nid)?;
            let mut e = self.entry_from_inode(&name, &child_path, &child)?;
            e.name_raw = raw;
            out.push(e);
        }
        Ok(out)
    }

    fn walk_inner(&mut self, path: &str, out: &mut Vec<Entry>) -> Result<()> {
        for e in self.list_inner(path)? {
            let is_dir = e.kind == EntryKind::Dir;
            let p = e.path.clone();
            out.push(e);
            if is_dir {
                self.walk_inner(&p, out)?;
            }
        }
        Ok(())
    }
}

impl FsReader for F2fsReader<'_> {
    fn list(&mut self, path: &str) -> Result<Vec<Entry>> { self.list_inner(path) }
    fn walk(&mut self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        self.walk_inner("", &mut out)?;
        Ok(out)
    }
    fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        let nid = self.resolve_nid(path)?;
        let inode = self.read_inode(nid)?;
        if Self::is_dir(&inode) {
            return Err(Error::msg(format!("是目录: {path}")));
        }
        self.read_file_data(&inode)
    }
    fn stat(&mut self, path: &str) -> Result<Entry> {
        let nid = self.resolve_nid(path)?;
        let inode = self.read_inode(nid)?;
        let name = path.rsplit('/').next().unwrap_or(path);
        self.entry_from_inode(name, path, &inode)
    }
    fn xattr(&mut self, _path: &str, _name: &str) -> Result<Option<Vec<u8>>> {
        // f2fs xattr 存于独立 xattr node（i_xattr_nid），本 reader 暂不解析，返回 None
        Ok(None)
    }
    fn kind(&self) -> &'static str { "f2fs" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::f2fs::create_minimal_f2fs;
    use crate::io::MemImage;

    #[test]
    fn f2fs_read_super_and_root() {
        // 用自研生成器造样本：仅含根目录（. 与 ..）
        let img = create_minimal_f2fs(128 * 1024 * 1024);
        let mut mem = MemImage::new(&img);
        let r = F2fsReader::open(&mut mem).expect("open f2fs");
        assert_eq!(r.sb.root_ino, 3);
        assert_eq!(r.sb.main_blkaddr, 4096);
    }

    #[test]
    fn f2fs_bad_magic() {
        let mut img = vec![0u8; 4096 * 2];
        img[1024..1028].copy_from_slice(&0x1234u32.to_le_bytes());
        let mut mem = MemImage::new(&img);
        assert!(F2fsReader::open(&mut mem).is_err());
    }
}
