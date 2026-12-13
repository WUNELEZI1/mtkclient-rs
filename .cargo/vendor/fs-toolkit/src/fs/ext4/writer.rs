//! 纯 Rust 的 ext4 镜像打包器（"合包"），不依赖 make_ext4fs / debugfs 等任何外部二进制。
//!
//! 把由 `system_unpack` 解压出的目录树（含 `system_<slot>.zyb_fs` 元数据清单）重新
//! 写成一个可挂载、可被 Android 接受的 ext4 镜像。完整实现了：
//!   - superblock / 块组描述符 / 块位图 / inode 位图 / inode 表
//!   - 基于 extent 树的文件/目录数据布局（含 depth-1 多级 extent，支持超大文件）
//!   - 线性目录项（"." / ".." + 子项，按 4K 块切分）
//!   - fast / slow 符号链接（目标原样保存，绝不丢失——这正是外部 make_ext4fs 在
//!     Windows 下的致命 bug）
//!   - uid / gid / mode / link count（来自元数据清单）
//!   - 内联 xattr（主要保存 security.selinux，Android 的 SELinux 标签，否则系统不启动）
//!
//! 故意 **不** 启用 METADATA_CSUM 特性：这样 ext4 crate 与 e2fsck 都不会强制校验
//! inode/superblock 校验和，避免引入 crc32c 计算，也避免 device 端因校验失败拒载。
//! 启用的特性：COMPAT_EXT_ATTR(0x8)、INCOMPAT_EXTENTS(0x40)、INCOMPAT_FILETYPE(0x2)、
//! RO_COMPAT_LARGE_FILE(0x2)、RO_COMPAT_EXTRA_ISIZE(0x40)。
//!
//! 协议：本模块只负责"把目录打成镜像"，进度/日志由调用方（system_merge）负责。

use std::collections::BTreeMap;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use crate::error::{Error, Result};
use crate::traits::{Content, FsWriter, Node};

/// 内存稀疏写入器：实现 Seek+Write，未写入区域保持 0。让写侧核心算法无需改动 I/O 代码。
struct MemSeekWriter {
    buf: Vec<u8>,
    pos: u64,
}
impl MemSeekWriter {
    fn new(size: usize) -> Self {
        Self { buf: vec![0u8; size], pos: 0 }
    }
}
impl Write for MemSeekWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let start = self.pos as usize;
        if start >= self.buf.len() { return Ok(0); }
        let end = (start + b.len()).min(self.buf.len());
        self.buf[start..end].copy_from_slice(&b[..end - start]);
        self.pos = end as u64;
        Ok(end - start)
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}
impl Seek for MemSeekWriter {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.pos = match pos {
            SeekFrom::Start(n) => n,
            SeekFrom::End(n) => (self.buf.len() as i64 + n) as u64,
            SeekFrom::Current(n) => (self.pos as i64 + n) as u64,
        };
        Ok(self.pos)
    }
}

// ── 常量 ─────────────────────────────────────────────────────────────────────
const BLOCK_SIZE: u64 = 4096;
const LOG_BLOCK_SIZE: u32 = 2; // 1024 << 2 == 4096
const INODE_SIZE: u64 = 256;
const EXTRA_ISIZE: u16 = 28; // i_extra_isize；xattr 区域从 128+28=156 开始
const BLOCKS_PER_GROUP: u64 = 32768; // 8 * BLOCK_SIZE / 8 位/字节 = 32768
const INODES_PER_GROUP: u64 = 8192;
const ITABLE_BLOCKS_PER_GROUP: u64 = INODES_PER_GROUP * INODE_SIZE / BLOCK_SIZE; // 512

const EXT4_MAGIC: u16 = 0xEF53;
const EXTENT_HEADER_MAGIC: u16 = 0xF30A;
const XATTR_MAGIC: u32 = 0xEA02_0000;

// 目录项 file_type
const FT_REG: u8 = 1;
const FT_DIR: u8 = 2;
const FT_SYMLINK: u8 = 7;

// 不依赖 base64 crate，自己实现（xattr 值可能是二进制，如 security.capability）
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn b64_encode(input: &[u8]) -> String {
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[((n >> 18) & 63) as usize] as char);
        out.push(B64[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_decode(input: &str) -> Vec<u8> {
    let val = |c: u8| -> i32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as i32,
            b'a'..=b'z' => (c - b'a' + 26) as i32,
            b'0'..=b'9' => (c - b'0' + 52) as i32,
            b'+' => 62,
            b'/' => 63,
            _ => -1,
        }
    };
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() + 1 {
        // 处理到末尾
        if i >= bytes.len() {
            break;
        }
        let mut buf = [0u32; 4];
        let mut count = 0;
        for k in 0..4 {
            if i + k < bytes.len() && bytes[i + k] != b'=' {
                buf[k] = val(bytes[i + k]) as u32;
                count += 1;
            } else {
                buf[k] = 0;
            }
        }
        let n = (buf[0] << 18) | (buf[1] << 12) | (buf[2] << 6) | buf[3];
        out.push(((n >> 16) & 0xFF) as u8);
        if count > 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if count > 3 {
            out.push((n & 0xFF) as u8);
        }
        if i + 4 > bytes.len() || bytes[i..].starts_with(b"====") {
            break;
        }
        i += 4;
    }
    out
}

// ── 小端写入辅助 ──────────────────────────────────────────────────────────────
fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

// ── 元数据清单 ──────────────────────────────────────────────────────────────
/// 清单一行：
/// `<rel>\t<type>\t<uid>\t<gid>\t<mode>\t<links>\t<target>\t<xattrs>`
/// - rel：相对镜像根的路径（forward-slash），根为 ""
/// - type：d / f / l
/// - target：符号链接目标（非链接为空）
/// - xattrs：`name:b64;name2:b642;`（为空则无）
pub struct ManifestEntry {
    pub rel: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16, // 含类型位（S_IFREG/S_IFDIR/S_IFLNK）
    pub links: u16,
    pub target: String,
    pub xattrs: Vec<(String, Vec<u8>)>, // (完整名, 值)
}

pub fn parse_manifest(path: &Path) -> std::result::Result<Vec<ManifestEntry>, String> {
    let content =
        fs::read_to_string(path).map_err(|e| format!("读取清单 {} 失败: {}", path.display(), e))?;
    let mut out = Vec::new();
    for line in content.lines() {
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 8 {
            return Err(format!("清单行字段数不足(应为8): {}", line));
        }
        let rel = parts[0].to_string();
        let is_dir = parts[1] == "d";
        let is_symlink = parts[1] == "l";
        let uid: u32 = parts[2]
            .parse()
            .map_err(|_| format!("uid 解析失败: {}", line))?;
        let gid: u32 = parts[3]
            .parse()
            .map_err(|_| format!("gid 解析失败: {}", line))?;
        let mode: u16 = parts[4]
            .parse()
            .map_err(|_| format!("mode 解析失败: {}", line))?;
        let links: u16 = parts[5]
            .parse()
            .map_err(|_| format!("links 解析失败: {}", line))?;
        let target = parts[6].to_string();
        let mut xattrs = Vec::new();
        if !parts[7].is_empty() {
            for pair in parts[7].split(';') {
                if pair.is_empty() {
                    continue;
                }
                let mut kv = pair.splitn(2, ':');
                let name = kv.next().unwrap_or("").to_string();
                let val = kv.next().unwrap_or("");
                xattrs.push((name, b64_decode(val)));
            }
        }
        out.push(ManifestEntry {
            rel,
            is_dir,
            is_symlink,
            uid,
            gid,
            mode,
            links,
            target,
            xattrs,
        });
    }
    Ok(out)
}

/// 把一条清单项格式化为一行（供 system_unpack 复用）
#[allow(clippy::too_many_arguments)]
pub fn format_manifest_line(
    rel: &str,
    is_dir: bool,
    is_symlink: bool,
    uid: u32,
    gid: u32,
    mode: u16,
    links: u16,
    target: &str,
    xattrs: &[(String, Vec<u8>)],
) -> String {
    let t = if is_symlink {
        'l'
    } else if is_dir {
        'd'
    } else {
        'f'
    };
    let mut x = String::new();
    for (name, val) in xattrs {
        x.push_str(&format!("{}:{};", name, b64_encode(val)));
    }
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        rel, t, uid, gid, mode, links, target, x
    )
}

// ── 分配器 ───────────────────────────────────────────────────────────────────
struct Allocator {
    total: u64,
    used: Vec<u8>, // 每块 0/1
    cursor: u64,
}

impl Allocator {
    fn new(total: u64) -> Self {
        Allocator {
            total,
            used: vec![0u8; total as usize],
            cursor: 0,
        }
    }
    fn mark(&mut self, b: u64) {
        self.used[b as usize] = 1;
    }
    fn is_used(&self, b: u64) -> bool {
        self.used[b as usize] != 0
    }
    /// 分配 n 个连续（尽量）数据块，返回按逻辑序排列的 extent 列表。
    /// 遇到元数据空洞或单 extent 上限(32768)时自动拆分。
    fn alloc(&mut self, n: u64) -> std::result::Result<Vec<(u64, u64)>, String> {
        let mut remaining = n;
        let mut extents = Vec::new();
        while remaining > 0 {
            while self.cursor < self.total && self.is_used(self.cursor) {
                self.cursor += 1;
            }
            if self.cursor >= self.total {
                return Err("镜像空间不足，无法分配数据块".to_string());
            }
            let start = self.cursor;
            let mut len = 0u64;
            while self.cursor < self.total
                && !self.is_used(self.cursor)
                && len < remaining
                && len < 32768
            {
                self.mark(self.cursor);
                self.cursor += 1;
                len += 1;
            }
            extents.push((start, len));
            remaining -= len;
        }
        Ok(extents)
    }
    /// 分配单个块（用于 extent 树的叶子索引块）
    fn alloc_one(&mut self) -> std::result::Result<u64, String> {
        while self.cursor < self.total && self.is_used(self.cursor) {
            self.cursor += 1;
        }
        if self.cursor >= self.total {
            return Err("镜像空间不足，无法分配索引块".to_string());
        }
        let b = self.cursor;
        self.mark(b);
        self.cursor += 1;
        Ok(b)
    }
    fn count_used(&self) -> u64 {
        self.used.iter().map(|&b| b as u64).sum()
    }
}

// ── 主打包函数 ───────────────────────────────────────────────────────────────
/// 把 `src_dir`（解压目录）按 `manifest` 的元数据重新打包成 ext4 镜像 `output_img`。
/// `image_size` 为目标镜像字节数（应为 BLOCK_SIZE 的整数倍，通常取原分区大小）。
/// `label` 为卷标（如 "system"）。
fn pack_ext4_inner(
    entries: &[ManifestEntry],
    contents: &BTreeMap<String, Vec<u8>>,
    image_size: u64,
    label: &str,
) -> std::result::Result<Vec<u8>, String> {
    let total_blocks = image_size / BLOCK_SIZE;
    if total_blocks * BLOCK_SIZE != image_size {
        return Err(format!(
            "镜像大小 {} 不是块大小 {} 的整数倍",
            image_size, BLOCK_SIZE
        ));
    }
    let num_groups = total_blocks.div_ceil(BLOCKS_PER_GROUP);
    let inodes_count = num_groups * INODES_PER_GROUP;

    // GDT 块数（每个块组都要放一份描述符副本，因为未启用 SPARSE_SUPER）
    let gdt_blocks = (num_groups * 32).div_ceil(BLOCK_SIZE);

    // 每个块组的元数据布局（相对组起点）
    let bb_off = 1 + gdt_blocks; // 块位图
    let ib_off = bb_off + 1; // inode 位图
    let itable_off = ib_off + 1; // inode 表
    let data_off = itable_off + ITABLE_BLOCKS_PER_GROUP; // 数据块起点

    let mut alloc = Allocator::new(total_blocks);
    // 预留每个块组的元数据（superblock 副本 + GDT 副本 + bb/ib/itable）
    for g in 0..num_groups {
        let gs = g * BLOCKS_PER_GROUP;
        for b in gs..(gs + data_off) {
            if b < total_blocks {
                alloc.mark(b);
            }
        }
    }

    // 建立 rel -> entry 索引，以及 rel -> inode 号
    let mut rel_to_idx: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (i, e) in entries.iter().enumerate() {
        rel_to_idx.insert(e.rel.clone(), i);
    }

    // 分配 inode 号：根("")固定为 2；其余按 rel 排序从 11 开始。
    // 保留 inode 1,3..10（标记已用并清零）。
    let mut inode_used = vec![0u8; inodes_count as usize];
    for r in 1..=10 {
        if r != 2 {
            inode_used[(r - 1) as usize] = 1;
        }
    }
    const FIRST_INO: u32 = 11;
    // 先放根
    let mut ino_of: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    // 根可能在 entries 里（rel==""），也可能不在（理论上一定在）
    let root_idx = rel_to_idx.get("").copied();
    if let Some(ri) = root_idx {
        ino_of.insert("".to_string(), 2);
        inode_used[1] = 1; // inode 2 已用
        let _ = ri;
    } else {
        // 合成根
        ino_of.insert("".to_string(), 2);
        inode_used[1] = 1;
    }
    // 其余条目按 rel 排序分配 inode
    let mut sorted: Vec<&ManifestEntry> = entries.iter().filter(|e| !e.rel.is_empty()).collect();
    sorted.sort_by(|a, b| a.rel.cmp(&b.rel));
    for (i, e) in sorted.iter().enumerate() {
        let ino = FIRST_INO + i as u32;
        inode_used[(ino - 1) as usize] = 1;
        ino_of.insert(e.rel.clone(), ino);
    }

    // 计算每个 inode 的数据块 extent
    struct Plan {
        ino: u32,
        idx: usize,
        extents: Vec<(u64, u64)>,
        file_size: u64,
        dir_block_count: u64,
    }
    let mut plans: Vec<Plan> = Vec::with_capacity(entries.len());
    for e in entries {
        let ino = *ino_of.get(&e.rel).unwrap();
        let idx = rel_to_idx[&e.rel];
        if e.is_symlink {
            // 先当作 fast 链接处理（后续写 inode 时再决定）；这里不计数据块
            plans.push(Plan {
                ino,
                idx,
                extents: vec![],
                file_size: e.target.len() as u64,
                dir_block_count: 0,
            });
            continue;
        }
        if e.is_dir {
            // 目录块数稍后根据其子项计算；先占位
            plans.push(Plan {
                ino,
                idx,
                extents: vec![],
                file_size: 0,
                dir_block_count: 0,
            });
            continue;
        }
        // 普通文件：从内存内容表取大小并分配数据块
        let fsize = contents
            .get(&e.rel)
            .map(|c| c.len() as u64)
            .ok_or_else(|| format!("文件内容缺失: {}", e.rel))?;
        let nblocks = fsize.div_ceil(BLOCK_SIZE);
        let extents = if nblocks == 0 {
            vec![]
        } else {
            alloc.alloc(nblocks)?
        };
        plans.push(Plan {
            ino,
            idx,
            extents,
            file_size: fsize,
            dir_block_count: 0,
        });
    }

    // 计算每个目录的块数（基于其子项），并分配目录数据块
    // 先构建 父 -> 子 关系
    let mut children: std::collections::HashMap<String, Vec<(String, String)>> =
        std::collections::HashMap::new(); // parent_rel -> vec[(child_name, child_rel)]
    for e in entries {
        if e.rel.is_empty() {
            continue;
        }
        let parent = parent_rel(&e.rel);
        let name = e.rel.rsplit('/').next().unwrap_or(&e.rel).to_string();
        children
            .entry(parent)
            .or_default()
            .push((name, e.rel.clone()));
    }
    // 统计每个目录的直接子目录数，用于正确计算目录的 i_links_count：
    // 链接数 = 2 + 直接子目录数（与 ext4 约定一致）。注入会在已有目录下新增子目录，
    // 而清单里的 links 是在解压时记录的、不含这些后来新增的子目录，必须按真实树重算。
    let mut dir_subdir_count: std::collections::HashMap<String, u16> =
        std::collections::HashMap::new();
    for e in entries {
        // 根目录自身（rel 为空）必须跳过：否则 parent_rel("") == ""，会把根目录
        // 自己计入 dir_subdir_count[""]，使根目录 i_links_count = 2 + (真实子目录数+1)，
        // e2fsck Pass 4 会报 "Inode 2 ref count is N, should be N-1"。
        // 与上面 children 构建循环保持一致的跳过条件。
        if e.rel.is_empty() {
            continue;
        }
        if e.is_dir && !e.is_symlink {
            let p = parent_rel(&e.rel);
            *dir_subdir_count.entry(p).or_insert(0) += 1;
        }
    }
    let dir_ftype = |e: &ManifestEntry| -> u8 {
        if e.is_symlink {
            FT_SYMLINK
        } else if e.is_dir {
            FT_DIR
        } else {
            FT_REG
        }
    };
    // 为目录预计算块数并分配
    for plan in plans.iter_mut() {
        let e = &entries[plan.idx];
        if !e.is_dir || e.is_symlink {
            continue;
        }
        let kids = children.get(&e.rel).cloned().unwrap_or_default();
        // 构建与“写目录数据”阶段完全一致的 (name, ino, ftype) 列表，
        // 用真实打包结果算块数（避免末尾出现全零块被 ext4 解析器拒绝）。
        let self_ino = plan.ino;
        let parent_ino = ino_of.get(&parent_rel(&e.rel)).copied().unwrap_or(self_ino);
        let mut items: Vec<(String, u32, u8)> = vec![
            (".".to_string(), self_ino, FT_DIR),
            ("..".to_string(), parent_ino, FT_DIR),
        ];
        for (name, child_rel) in &kids {
            let ce = &entries[rel_to_idx[child_rel]];
            let cino = ino_of[child_rel];
            items.push((name.clone(), cino, dir_ftype(ce)));
        }
        let blocks = dir_blocks_needed(&items);
        plan.dir_block_count = blocks as u64;
        plan.extents = if blocks == 0 {
            vec![]
        } else {
            alloc.alloc(blocks as u64)?
        };
        plan.file_size = (blocks as u64) * BLOCK_SIZE;
    }

    // 内存稀疏写入：预置全 0 镜像，按偏移写入；结尾一次性交给调用方。
    let mut out = MemSeekWriter::new(image_size as usize);

    // 写文件数据
    for plan in &plans {
        let e = &entries[plan.idx];
        if e.is_dir || e.is_symlink {
            continue;
        }
        if plan.extents.is_empty() {
            continue;
        }
        let data = contents
            .get(&e.rel)
            .ok_or_else(|| format!("文件内容缺失: {}", e.rel))?;
        let total = plan.file_size;
        let mut written: u64 = 0usize as u64;
        for (start, len) in &plan.extents {
            for b in 0..*len {
                let phys = start + b;
                // 逐块处理：仅文件的最后一块可能不足 BLOCK_SIZE，其余块必须写满，
                // 否则多块文件（含跨 extent）的尾部块会留空、读回内容错乱。
                let remain = total - written;
                let take = remain.min(BLOCK_SIZE);
                out.seek(SeekFrom::Start(phys * BLOCK_SIZE))
                    .map_err(|e| format!("定位数据块失败: {}", e))?;
                let chunk = &data[written as usize..(written + take) as usize];
                out.write_all(chunk)
                    .map_err(|e| format!("写入数据块失败: {}", e))?;
                written += take;
            }
        }
    }

    // 写目录数据
    for plan in &plans {
        let e = &entries[plan.idx];
        if !e.is_dir || e.is_symlink {
            continue;
        }
        if plan.extents.is_empty() {
            continue;
        }
        let self_ino = plan.ino;
        let parent_ino = ino_of.get(&parent_rel(&e.rel)).copied().unwrap_or(self_ino);
        let kids = children.get(&e.rel).cloned().unwrap_or_default();
        let mut items: Vec<(String, u32, u8)> = vec![
            (".".to_string(), self_ino, FT_DIR),
            ("..".to_string(), parent_ino, FT_DIR),
        ];
        for (name, child_rel) in kids {
            let ce = &entries[rel_to_idx[&child_rel]];
            let cino = ino_of[&child_rel];
            items.push((name, cino, dir_ftype(ce)));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        let dir_bytes = build_dir_block(&items, plan.dir_block_count as usize);
        let mut off = 0u64;
        for (start, len) in &plan.extents {
            out.seek(SeekFrom::Start(start * BLOCK_SIZE))
                .map_err(|e| format!("定位目录块失败: {}", e))?;
            let chunk = &dir_bytes[off as usize..(off + len * BLOCK_SIZE) as usize];
            out.write_all(chunk)
                .map_err(|e| format!("写入目录块失败: {}", e))?;
            off += len * BLOCK_SIZE;
        }
    }

    // 计算每个 inode 的 extent 树（文件/目录），符号链接稍后处理
    // 先收集每个 plan 的 extent 树与可能的额外叶子块
    struct ExtentTreeOut {
        iblock: [u8; 60],
        leaf_blocks: Vec<(u64, Vec<u8>)>, // (phys, bytes)
        data_blocks_for_inode: u64,       // 计入 i_blocks 的数据块数（含叶子索引块）
    }
    let mut tree_outs: Vec<ExtentTreeOut> = Vec::with_capacity(plans.len());
    for plan in &plans {
        let e = &entries[plan.idx];
        if e.is_symlink {
            tree_outs.push(ExtentTreeOut {
                iblock: [0u8; 60],
                leaf_blocks: vec![],
                data_blocks_for_inode: 0,
            });
            continue;
        }
        let extents = &plan.extents;
        let ndata: u64 = extents.iter().map(|(_, l)| l).sum();
        if extents.is_empty() {
            tree_outs.push(ExtentTreeOut {
                iblock: [0u8; 60],
                leaf_blocks: vec![],
                data_blocks_for_inode: 0,
            });
            continue;
        }
        let (iblock, leaf_blocks) = build_extent_tree(extents, &mut alloc)?;
        let extra: u64 = leaf_blocks.len() as u64;
        tree_outs.push(ExtentTreeOut {
            iblock,
            leaf_blocks,
            data_blocks_for_inode: ndata + extra,
        });
    }
    // 写 extent 叶子块
    for to in &tree_outs {
        for (phys, bytes) in &to.leaf_blocks {
            out.seek(SeekFrom::Start(phys * BLOCK_SIZE))
                .map_err(|e| format!("定位 extent 叶子块失败: {}", e))?;
            out.write_all(bytes)
                .map_err(|e| format!("写入 extent 叶子块失败: {}", e))?;
        }
    }

    // 写 inode 表
    let fixed_time: u32 = 1230768000; // 2009-01-01，固定时间避免无意义差异
    let uuid = [0u8; 16];
    for plan in &plans {
        let e = &entries[plan.idx];
        let to = &tree_outs[plan.idx]; // plans 与 entries 同序，tree_outs 同序
        let mut inode = vec![0u8; INODE_SIZE as usize];
        let ftype_bits = if e.is_symlink {
            0xA000
        } else if e.is_dir {
            0x4000
        } else {
            0x8000
        };
        let mode = (e.mode & 0x0FFF) | ftype_bits; // 保留权限位，强制类型位
        put_u16(&mut inode, 0x00, mode);
        put_u16(&mut inode, 0x02, (e.uid & 0xFFFF) as u16);
        if e.is_symlink {
            put_u32(&mut inode, 0x04, e.target.len() as u32); // fast symlink 长度
        } else {
            put_u32(&mut inode, 0x04, plan.file_size as u32);
        }
        put_u32(&mut inode, 0x08, fixed_time);
        put_u32(&mut inode, 0x0C, fixed_time);
        put_u32(&mut inode, 0x10, fixed_time);
        put_u16(&mut inode, 0x18, (e.gid & 0xFFFF) as u16);
        let links = if e.is_dir && !e.is_symlink {
            // 目录链接数 = 2 + 直接子目录数（见 dir_subdir_count 注释）
            2 + dir_subdir_count.get(&e.rel).copied().unwrap_or(0)
        } else if e.links == 0 {
            1
        } else {
            e.links
        };
        put_u16(&mut inode, 0x1A, links);
        // i_blocks：512 字节扇区数
        let i_blocks = if e.is_symlink {
            if e.target.len() <= 60 {
                0 // fast 符号链接：目标存 i_block，无数据块
            } else {
                8 // slow 符号链接：目标存 1 个数据块
            }
        } else {
            to.data_blocks_for_inode * 8
        };
        put_u32(&mut inode, 0x1C, i_blocks as u32);
        // i_flags：使用 extent 树（fast 符号链接除外）
        let flags: u32 = if e.is_symlink && e.target.len() <= 60 {
            0
        } else {
            0x0008_0000 // EXTENTS
        };
        put_u32(&mut inode, 0x20, flags);
        // i_block
        if e.is_symlink {
            if e.target.len() <= 60 {
                // fast symlink：目标直接存 i_block
                let tb = e.target.as_bytes();
                inode[0x28..0x28 + tb.len()].copy_from_slice(tb);
            } else {
                // slow symlink：目标存一个数据块
                let phys = alloc.alloc_one()?;
                out.seek(SeekFrom::Start(phys * BLOCK_SIZE))
                    .map_err(|e| format!("定位 slow symlink 块失败: {}", e))?;
                let mut blk = vec![0u8; BLOCK_SIZE as usize];
                blk[..e.target.len()].copy_from_slice(e.target.as_bytes());
                out.write_all(&blk)
                    .map_err(|e| format!("写入 slow symlink 块失败: {}", e))?;
                let (iblock, _lb) = build_extent_tree(&[(phys, 1)], &mut alloc)?;
                inode[0x28..0x28 + 60].copy_from_slice(&iblock);
            }
        } else {
            inode[0x28..0x28 + 60].copy_from_slice(&to.iblock);
        }
        // i_size_high（>4GB 才用，这里恒 0）
        // i_extra_isize 在 inode 内偏移 0x80（128 字节基础 inode 之后、osd2 尾部之前）。
        // 注意 0x7C 是 osd2.linux2.l_i_checksum_lo，写那里内核读不到 extra_isize。
        put_u16(&mut inode, 0x80, EXTRA_ISIZE);
        // xattr（内联优先，空间不足自动外部块）
        let xattr_external = write_xattr(&mut inode, &e.xattrs, &mut alloc, &mut out)?;
        if xattr_external {
            // 外部 xattr 块占用 1 个 4096 块 = 8 个 512 字节扇区
            let cur = u32::from_le_bytes([inode[0x1C], inode[0x1D], inode[0x1E], inode[0x1F]]);
            put_u32(&mut inode, 0x1C, cur + 8);
        }

        // 定位该 inode 在 inode 表中的位置
        let ino0 = (plan.ino - 1) as u64;
        let group = ino0 / INODES_PER_GROUP;
        let idx_in_group = ino0 % INODES_PER_GROUP;
        let gs = group * BLOCKS_PER_GROUP;
        let itable_start = gs + itable_off;
        let off = (itable_start * BLOCK_SIZE) + idx_in_group * INODE_SIZE;
        out.seek(SeekFrom::Start(off))
            .map_err(|e| format!("定位 inode 表失败: {}", e))?;
        out.write_all(&inode)
            .map_err(|e| format!("写入 inode 失败: {}", e))?;
    }

    // 写块位图 / inode 位图
    let used_blocks = alloc.count_used();
    for g in 0..num_groups {
        let gs = g * BLOCKS_PER_GROUP;
        // 块位图：覆盖 [gs, gs+BLOCKS_PER_GROUP)
        let mut bm = vec![0u8; BLOCK_SIZE as usize];
        for b in 0..BLOCKS_PER_GROUP {
            let blk = gs + b;
            if blk < total_blocks {
                // 真实属于本文件系统的块：已用则置 1，否则保持 0（空闲）
                if alloc.is_used(blk) {
                    bm[(b / 8) as usize] |= 1 << (b % 8);
                }
            } else {
                // 超出文件系统总块数的“填充位”必须置 1（ext4 规范要求），
                // 否则 e2fsck 报 "Padding at end of block bitmap is not set"
                bm[(b / 8) as usize] |= 1 << (b % 8);
            }
        }
        out.seek(SeekFrom::Start((gs + bb_off) * BLOCK_SIZE))
            .map_err(|e| format!("定位块位图失败: {}", e))?;
        out.write_all(&bm)
            .map_err(|e| format!("写块位图失败: {}", e))?;
        // inode 位图
        let mut im = vec![0u8; BLOCK_SIZE as usize];
        for i in 0..INODES_PER_GROUP {
            let ino = g * INODES_PER_GROUP + i;
            if ino < inodes_count {
                if inode_used[ino as usize] != 0 {
                    im[(i / 8) as usize] |= 1 << (i % 8);
                }
            } else {
                // 填充位（超出总 inode 数）必须置 1，否则 e2fsck 报
                // "Padding at end of inode bitmap is not set"
                im[(i / 8) as usize] |= 1 << (i % 8);
            }
        }
        // inode 位图块尾部（INODES_PER_GROUP .. 块容量）同样必须置 1：
        // 一个 4096 字节位图块可容纳 32768 个 inode 槽，而每组的
        // INODES_PER_GROUP 通常小于此值（如 8192），超出组的槽位不属于任何
        // 组，必须标记为已占用，否则 e2fsck 同样报 "Padding at end of inode
        // bitmap is not set"。
        for b in (INODES_PER_GROUP as usize)..(BLOCK_SIZE as usize * 8) {
            im[b / 8] |= 1 << (b % 8);
        }
        out.seek(SeekFrom::Start((gs + ib_off) * BLOCK_SIZE))
            .map_err(|e| format!("定位 inode 位图失败: {}", e))?;
        out.write_all(&im)
            .map_err(|e| format!("写 inode 位图失败: {}", e))?;
    }

    // 写 GDT（含每个块组副本）
    let mut ino_to_entry: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    for p in &plans {
        ino_to_entry.insert(p.ino, p.idx);
    }
    let mut gdt = vec![0u8; (num_groups * 32) as usize];
    for g in 0..num_groups {
        let gs = g * BLOCKS_PER_GROUP;
        let o = (g * 32) as usize;
        put_u32(&mut gdt, o, (gs + bb_off) as u32); // bg_block_bitmap
        put_u32(&mut gdt, o + 4, (gs + ib_off) as u32); // bg_inode_bitmap
        put_u32(&mut gdt, o + 8, (gs + itable_off) as u32); // bg_inode_table
        // 空闲计数
        let mut free_blocks = 0u32;
        for b in 0..BLOCKS_PER_GROUP {
            let blk = gs + b;
            if blk < total_blocks && !alloc.is_used(blk) {
                free_blocks += 1;
            }
        }
        let mut free_inodes = 0u32;
        let mut used_dirs = 0u32;
        for i in 0..INODES_PER_GROUP {
            let ino = g * INODES_PER_GROUP + i;
            if ino >= inodes_count {
                // 填充 inode：不属于本文件系统（位图已标记占用），不计为空闲
                continue;
            }
            if inode_used[ino as usize] == 0 {
                free_inodes += 1;
            } else {
                // 统计该组内的目录 inode 数
                if let Some(&idx) = ino_to_entry.get(&(ino as u32 + 1)) {
                    if entries[idx].is_dir {
                        used_dirs += 1;
                    }
                }
            }
        }
        put_u16(&mut gdt, o + 12, free_blocks as u16);
        put_u16(&mut gdt, o + 14, free_inodes as u16);
        put_u16(&mut gdt, o + 16, used_dirs as u16);
        // bg_flags / bg_reserved 等保持 0
    }
    for g in 0..num_groups {
        let gs = g * BLOCKS_PER_GROUP;
        out.seek(SeekFrom::Start((gs + 1) * BLOCK_SIZE))
            .map_err(|e| format!("定位 GDT 失败: {}", e))?;
        out.write_all(&gdt)
            .map_err(|e| format!("写 GDT 失败: {}", e))?;
    }

    // 写 superblock（含每个块组副本）
    let free_blocks = total_blocks - used_blocks;
    let free_inodes = inodes_count - (inode_used.iter().map(|&b| b as u64).sum::<u64>());
    let sb_base = build_superblock(
        total_blocks,
        inodes_count,
        free_blocks,
        free_inodes,
        &uuid,
        label,
    );
    for g in 0..num_groups {
        let mut sb = sb_base.clone();
        // 每个块组的备份超级块必须记录自己的块组号（s_block_group_nr @0x5A），
        // 否则多组文件系统时 e2fsck 会报 "Group N's s_block_group_nr field is wrong"。
        put_u16(&mut sb, 0x5A, g as u16);
        let gs = g * BLOCKS_PER_GROUP;
        out.seek(SeekFrom::Start(gs * BLOCK_SIZE + 1024))
            .map_err(|e| format!("定位 superblock 失败: {}", e))?;
        out.write_all(&sb)
            .map_err(|e| format!("写 superblock 失败: {}", e))?;
    }

    out.flush().map_err(|e| format!("刷新镜像失败: {}", e))?;
    Ok(out.buf)
}

// ── 辅助：父路径、目录块构建、extent 树、xattr、superblock ─────────────────────

pub(crate) fn parent_rel(rel: &str) -> String {
    match rel.rfind('/') {
        Some(i) => rel[..i].to_string(),
        None => "".to_string(),
    }
}

/// 精确计算目录项需要的 4K 块数（与 `build_dir_block` 的打包/末项撑满逻辑一致）。
///
/// 之前用"每项最多 255 字符"粗估，导致 300 个短名目录被算出 21 个块、实际只填 1 个，
/// 留下 20 个全零尾块——ext4 解析器读到 rec_len=0 直接报错。必须按真实打包结果算。
fn dir_blocks_needed(items: &[(String, u32, u8)]) -> usize {
    let mut sorted: Vec<&(String, u32, u8)> = items.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut off = 0usize;
    let mut block_start = 0usize;
    for (name, _, _) in &sorted {
        let rec_len = 8 + round4(name.len());
        if off + rec_len > block_start + BLOCK_SIZE as usize {
            block_start += BLOCK_SIZE as usize;
            off = block_start;
        }
        off += rec_len;
    }
    let blocks = (block_start / BLOCK_SIZE as usize) + 1;
    blocks.max(1)
}

/// 把目录项打包进 dir_blocks 个 4K 块；最后一个块末项 rec_len 撑满到块尾。
fn build_dir_block(items: &[(String, u32, u8)], dir_blocks: usize) -> Vec<u8> {
    let mut buf = vec![0u8; dir_blocks * BLOCK_SIZE as usize];
    if dir_blocks == 0 {
        return buf;
    }
    let mut off = 0usize;
    let mut block_start = 0usize;
    let mut last_entry_off: Option<usize> = None;
    for (name, ino, ft) in items {
        let name_bytes = name.as_bytes();
        let rec_len = 8 + round4(name_bytes.len());
        // 若当前块放不下，先把上一末项撑满到块尾，跳到下一行
        if off + rec_len > block_start + BLOCK_SIZE as usize {
            if let Some(lo) = last_entry_off {
                let cur = read_u16(&buf, lo + 4);
                let new_len = (block_start + BLOCK_SIZE as usize - lo) as u16;
                put_u16(&mut buf, lo + 4, new_len);
                let _ = cur;
            }
            block_start += BLOCK_SIZE as usize;
            off = block_start;
        }
        put_u32(&mut buf, off, *ino);
        put_u16(&mut buf, off + 4, rec_len as u16);
        buf[off + 6] = name_bytes.len() as u8;
        buf[off + 7] = *ft;
        buf[off + 8..off + 8 + name_bytes.len()].copy_from_slice(name_bytes);
        last_entry_off = Some(off);
        off += rec_len;
    }
    // 最后一个块末项撑满
    if let Some(lo) = last_entry_off {
        let new_len = (block_start + BLOCK_SIZE as usize - lo) as u16;
        put_u16(&mut buf, lo + 4, new_len);
    }
    buf
}

fn round4(n: usize) -> usize {
    (n + 3) & !3
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

/// 构建 extent 树。extents 为按逻辑序的物理块运行。
/// 若 <=4 个 extent：depth-0 内联在 i_block(60字节)；否则 depth-1（分配叶子索引块）。
/// extent 树结果：(60字节内联 i_block, 叶子块列表 (块号, 块数据))
type ExtentTreeResult = ([u8; 60], Vec<(u64, Vec<u8>)>);

fn build_extent_tree(
    extents: &[(u64, u64)],
    alloc: &mut Allocator,
) -> std::result::Result<ExtentTreeResult, String> {
    if extents.len() <= 4 {
        let mut ib = [0u8; 60];
        put_u16(&mut ib, 0, EXTENT_HEADER_MAGIC);
        put_u16(&mut ib, 2, extents.len() as u16); // eh_entries
        put_u16(&mut ib, 4, 4); // eh_max
        put_u16(&mut ib, 6, 0); // eh_depth
        put_u32(&mut ib, 8, 0); // eh_generation
        let mut logical = 0u64;
        let mut p = 12usize;
        for (start, len) in extents {
            put_u32(&mut ib, p, logical as u32); // ee_block
            put_u16(&mut ib, p + 4, *len as u16); // ee_len
            put_u16(&mut ib, p + 6, 0); // ee_start_hi
            put_u32(&mut ib, p + 8, *start as u32); // ee_start_lo
            logical += len;
            p += 12;
        }
        Ok((ib, vec![]))
    } else {
        // depth-1：每片叶子最多 340 个 extent
        let per = 340usize;
        let nleaf = extents.len().div_ceil(per);
        let mut leaf_phys = Vec::with_capacity(nleaf);
        for _ in 0..nleaf {
            leaf_phys.push(alloc.alloc_one()?);
        }
        let mut leaf_blocks: Vec<(u64, Vec<u8>)> = Vec::with_capacity(nleaf);
        let mut root_ib = [0u8; 60];
        put_u16(&mut root_ib, 0, EXTENT_HEADER_MAGIC);
        put_u16(&mut root_ib, 2, nleaf as u16); // eh_entries
        put_u16(&mut root_ib, 4, 4); // eh_max
        put_u16(&mut root_ib, 6, 1); // eh_depth
        put_u32(&mut root_ib, 8, 0);
        let mut logical = 0u64;
        let mut rp = 12usize;
        for (li, &lp) in leaf_phys.iter().enumerate() {
            // 该叶子的 extent 切片
            let s = li * per;
            let e = (s + per).min(extents.len());
            let slice = &extents[s..e];
            let mut leaf = vec![0u8; BLOCK_SIZE as usize];
            put_u16(&mut leaf, 0, EXTENT_HEADER_MAGIC);
            put_u16(&mut leaf, 2, slice.len() as u16);
            put_u16(&mut leaf, 4, 340);
            put_u16(&mut leaf, 6, 0);
            put_u32(&mut leaf, 8, 0);
            let mut lp_off = 12usize;
            let mut leaf_logical = 0u64;
            for (start, len) in slice {
                put_u32(&mut leaf, lp_off, leaf_logical as u32);
                put_u16(&mut leaf, lp_off + 4, *len as u16);
                put_u16(&mut leaf, lp_off + 6, 0);
                put_u32(&mut leaf, lp_off + 8, *start as u32);
                leaf_logical += len;
                lp_off += 12;
            }
            leaf_blocks.push((lp, leaf));
            // 根索引项
            put_u32(&mut root_ib, rp, logical as u32); // ei_block
            put_u32(&mut root_ib, rp + 4, lp as u32); // ei_leaf_lo
            put_u16(&mut root_ib, rp + 8, 0); // ei_leaf_hi
            put_u16(&mut root_ib, rp + 10, 0); // ei_unused
            logical += slice.iter().map(|(_, l)| l).sum::<u64>();
            rp += 12;
        }
        Ok((root_ib, leaf_blocks))
    }
}

/// 把 xattr 名拆成 (前缀 magic, 后缀)，与 ext4 内核/读端的约定对齐：
/// 当 e_name_prefix_magic 非 0 时，name 字段只存"前缀之后的部分"。
fn xattr_prefix(name: &str) -> (u8, &str) {
    if let Some(rest) = name.strip_prefix("security.") {
        (6, rest)
    } else if let Some(rest) = name.strip_prefix("user.") {
        (1, rest)
    } else if let Some(rest) = name.strip_prefix("trusted.") {
        (4, rest)
    } else if let Some(rest) = name.strip_prefix("system.") {
        (7, rest)
    } else {
        // 无已知前缀：整串作为 name 写入，magic=0
        (0, name)
    }
}

/// 把 xattr 写入 inode。
/// 优先内联（inode 偏移 156 起，共 100 字节，头部仅 4 字节 magic）；
/// 若内联空间不足，则分配“外部 xattr 块”并在 inode.i_block[0] 记录块号，
/// 避免此前空间不足时静默丢弃 xattr 数据（旧实现直接 return，xattr 丢失）。
///
/// 返回 Ok(true) 表示使用了外部 xattr 块，Ok(false) 表示内联完成。
fn write_xattr<W: Write + Seek>(
    inode: &mut [u8],
    xattrs: &[(String, Vec<u8>)],
    alloc: &mut Allocator,
    out: &mut W,
) -> std::result::Result<bool, String> {
    // 先尝试内联（ibody header 仅 4 字节 magic，entries 从 160 起，值从 256 反向；
    // e_value_offs 相对 entries 起点，即 buf 内偏移 4）
    if layout_xattr(&mut inode[156..256], 4, 4, xattrs).is_ok() {
        return Ok(false);
    }
    // 内联放不下 → 外部 xattr 块（header 32 字节，entries 从块首+32 起，
    // e_value_offs 相对**块首**，即 buf 内偏移 0）
    let block = alloc.alloc_one()?;
    let mut buf = vec![0u8; BLOCK_SIZE as usize];
    layout_xattr(&mut buf, 32, 0, xattrs)
        .map_err(|e| format!("xattr 过大，无法写入外部块: {}", e))?;
    out.seek(SeekFrom::Start(block * BLOCK_SIZE))
        .map_err(|e| format!("定位外部 xattr 块失败: {}", e))?;
    out.write_all(&buf)
        .map_err(|e| format!("写外部 xattr 块失败: {}", e))?;
    // 外部 xattr 块号写入 i_file_acl_lo（偏移 0x68），而非 i_block[0]（那是数据 extent 树根）
    put_u32(inode, 0x68, block as u32);
    Ok(true)
}

/// 在给定缓冲区里布局 xattr（头部 + 条目 + 末尾值反向生长）。
/// header_size：ibody 为 4（仅 magic），外部块为 32（magic+refcount+blocks+hash+checksum+reserved）。
/// value_base：`e_value_offs` 的基准（ibody = 4 即 entries 起点；外部块 = 0 即块首）。
/// entry 区从 header_size 起，值区从缓冲区末尾反向。空间不足返回 Err（不写半截数据）。
fn layout_xattr(
    buf: &mut [u8],
    header_size: usize,
    value_base: usize,
    xattrs: &[(String, Vec<u8>)],
) -> std::result::Result<(), String> {
    let entry_start = header_size;
    let region_end = buf.len();
    // 头部
    put_u32(buf, 0, XATTR_MAGIC);
    if header_size >= 32 {
        put_u32(buf, 4, 1); // h_refcount
        put_u32(buf, 8, 1); // h_blocks
        put_u32(buf, 12, 0); // h_hash
        put_u32(buf, 16, 0); // h_checksum
        // h_reserved[3] 保持 0
    }
    // 先放置值（从末尾反向），记录每个值的偏移
    let mut value_cursor = region_end;
    let mut val_offsets: Vec<usize> = Vec::with_capacity(xattrs.len());
    for (_, val) in xattrs {
        // 先判断是否放得下，避免减法下溢（内联区仅 100 字节，大 xattr 会走外部块）
        if value_cursor < val.len() {
            return Err("xattr 值空间不足".into());
        }
        value_cursor -= val.len();
        // 4 字节对齐
        if !value_cursor.is_multiple_of(4) {
            value_cursor -= value_cursor % 4;
        }
        if value_cursor < entry_start {
            return Err("xattr 值空间不足".into());
        }
        val_offsets.push(value_cursor);
    }
    // 写值
    for (i, (_, val)) in xattrs.iter().enumerate() {
        let vo = val_offsets[i];
        buf[vo..vo + val.len()].copy_from_slice(val);
    }
    // 写条目（前向），并确认不与值区重叠（值从末尾反向生长）
    let min_val = val_offsets.iter().min().copied().unwrap_or(region_end);
    let mut eoff = entry_start;
    for (i, (name, _val)) in xattrs.iter().enumerate() {
        // e_name_prefix_magic 约定的前缀 + name 字段里只放"后缀"。
        // 例如 security.selinux => 前缀 magic=6("security.") + 后缀 "selinux"。
        // 若把整串 "security.selinux" 当后缀写，回读时会拼成
        // "security.security.selinux" 导致查不到。
        let (prefix_magic, suffix) = xattr_prefix(name);
        let nb = suffix.as_bytes();
        let vo = val_offsets[i];
        // e_value_offs 相对 value_base（ibody 为 entries 起点，外部块为块首）
        let e_value_off = (vo - value_base) as u16;
        buf[eoff] = nb.len() as u8; // e_name_len（仅后缀长度）
        buf[eoff + 1] = prefix_magic; // e_name_prefix_magic
        put_u16(buf, eoff + 2, e_value_off); // e_value_off
        put_u32(buf, eoff + 4, 0); // e_value_block
        put_u32(buf, eoff + 8, xattrs[i].1.len() as u32); // e_value_size
        put_u32(buf, eoff + 12, 0); // e_hash
        buf[eoff + 16..eoff + 16 + nb.len()].copy_from_slice(nb);
        let next = eoff + 16 + round4(nb.len());
        // 保证剩余区域 >=16 字节（crate 读取要求），且不与值区重叠
        if next + 16 > region_end || next > min_val {
            return Err("xattr 条目空间不足".into());
        }
        eoff = next;
    }
    // 末尾 4 字节零终止（vec 初始化已为零，crate 以全零判定结束）
    Ok(())
}

fn build_superblock(
    total_blocks: u64,
    inodes_count: u64,
    free_blocks: u64,
    free_inodes: u64,
    uuid: &[u8; 16],
    label: &str,
) -> Vec<u8> {
    let mut sb = vec![0u8; 1024];
    put_u32(&mut sb, 0x00, inodes_count as u32); // s_inodes_count
    put_u32(&mut sb, 0x04, total_blocks as u32); // s_blocks_count_lo
    put_u32(&mut sb, 0x08, 0); // s_r_blocks_count_lo
    put_u32(&mut sb, 0x0C, free_blocks as u32); // s_free_blocks_count_lo
    put_u32(&mut sb, 0x10, free_inodes as u32); // s_free_inodes_count
    put_u32(&mut sb, 0x14, 0); // s_first_data_block
    put_u32(&mut sb, 0x18, LOG_BLOCK_SIZE); // s_log_block_size
    put_u32(&mut sb, 0x1C, LOG_BLOCK_SIZE); // s_log_cluster_size
    put_u32(&mut sb, 0x20, BLOCKS_PER_GROUP as u32); // s_blocks_per_group
    put_u32(&mut sb, 0x24, BLOCKS_PER_GROUP as u32); // s_clusters_per_group
    put_u32(&mut sb, 0x28, INODES_PER_GROUP as u32); // s_inodes_per_group
    let t: u32 = 1230768000;
    put_u32(&mut sb, 0x2C, t); // s_mtime
    put_u32(&mut sb, 0x30, t); // s_wtime
    put_u16(&mut sb, 0x34, 0); // s_mnt_count
    put_u16(&mut sb, 0x36, 0xFFFF); // s_max_mnt_count
    put_u16(&mut sb, 0x38, EXT4_MAGIC); // s_magic
    put_u16(&mut sb, 0x3A, 0x0001); // s_state：干净卸载
    put_u16(&mut sb, 0x3C, 0x0001); // s_errors：继续
    put_u16(&mut sb, 0x3E, 0); // s_minor_rev_level
    put_u32(&mut sb, 0x40, 0); // s_lastcheck
    put_u32(&mut sb, 0x44, 0); // s_checkinterval
    put_u32(&mut sb, 0x48, 0); // s_creator_os：Linux
    put_u32(&mut sb, 0x4C, 1); // s_rev_level：动态
    put_u16(&mut sb, 0x50, 0); // s_def_resuid
    put_u16(&mut sb, 0x52, 0); // s_def_resgid
    put_u32(&mut sb, 0x54, 11); // s_first_ino
    put_u16(&mut sb, 0x58, INODE_SIZE as u16); // s_inode_size
    put_u16(&mut sb, 0x5A, 0); // s_block_group_nr
    // 特性
    let compat: u32 = 0x0008; // EXT_ATTR
    let incompat: u32 = 0x0040 | 0x0002; // EXTENTS | FILETYPE
    let ro_compat: u32 = 0x0002 | 0x0040; // LARGE_FILE | EXTRA_ISIZE
    put_u32(&mut sb, 0x5C, compat);
    put_u32(&mut sb, 0x60, incompat);
    put_u32(&mut sb, 0x64, ro_compat);
    sb[0x68..0x78].copy_from_slice(uuid);
    // s_volume_name：16 字节
    let lbl = label.as_bytes();
    let n = lbl.len().min(15);
    sb[0x78..0x78 + n].copy_from_slice(&lbl[..n]);
    put_u16(&mut sb, 0xFE, 0); // s_desc_size：未启用 64BIT，必须为 0（crate/内核按 32 字节描述符处理）
    put_u16(&mut sb, 0x15C, 28); // s_min_extra_isize
    put_u16(&mut sb, 0x15E, 28); // s_want_extra_isize
    sb
}


// ── 公开入口：FsWriter trait ────────────────────────────────────────────────

/// ext4 镜像写入器：零外部依赖，从 Node 树构建完整 ext4 镜像。
pub struct Ext4Writer;

impl FsWriter for Ext4Writer {
    fn build(&mut self, nodes: &[Node], total_size: u64, out: &mut dyn Write) -> Result<()> {
        // 尺寸守护：至少要放得下 superblock + GDT + inode table + 根目录块。
        // 缺这个检查时 total_size=0 会在 inode_used 分配处 panic（数组越界）。
        const MIN_SIZE: u64 = BLOCK_SIZE * (2 + ITABLE_BLOCKS_PER_GROUP + 1);
        if total_size < MIN_SIZE {
            return Err(Error::msg(format!(
                "ext4 镜像太小: {total_size} < 最小结构区 {MIN_SIZE}"
            )));
        }
        // 1) Node → ManifestEntry + contents 表
        let mut entries = Vec::with_capacity(nodes.len() + 1);
        let mut contents = BTreeMap::new();
        // 合成根节点（rel=""）
        entries.push(ManifestEntry {
            rel: String::new(),
            is_dir: true,
            is_symlink: false,
            uid: 0,
            gid: 0,
            mode: 0o040755,
            links: 2,
            target: String::new(),
            xattrs: Vec::new(),
        });
        for n in nodes {
            let e = &n.entry;
            let is_dir = e.kind == crate::traits::EntryKind::Dir;
            let is_symlink = e.kind == crate::traits::EntryKind::Symlink;
            let links = if is_dir { 2 } else { 1 };
            let target = e.symlink_target.clone().unwrap_or_default();
            let xattrs = e.xattrs.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            entries.push(ManifestEntry {
                rel: e.path.clone(),
                is_dir,
                is_symlink,
                uid: e.uid,
                gid: e.gid,
                mode: if e.mode == 0 { if is_dir { 0o040755 } else { 0o100644 } } else { e.mode },
                links,
                target,
                xattrs,
            });
            if !is_dir && !is_symlink {
                let data = match &n.content {
                    Content::Inline(v) => v.clone(),
                    Content::HostFile(path) => fs::read(path)
                        .map_err(|err| Error::msg(format!("读取宿主文件 {:?} 失败: {}", path, err)))?,
                    Content::None => Vec::new(),
                };
                contents.insert(e.path.clone(), data);
            }
        }
        let img = pack_ext4_inner(&entries, &contents, total_size, "system")
            .map_err(Error::msg)?;
        out.write_all(&img)?;
        Ok(())
    }

    fn kind(&self) -> &'static str { "ext4" }
}
