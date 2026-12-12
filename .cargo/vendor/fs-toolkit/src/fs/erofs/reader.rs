//! erofs 只读解析器（AOSP 新版 Android system 分区常用）。
//!
//! on-disk 结构对齐 Linux `include/linux/erofs_fs.h`：
//! - superblock @ 0x400，magic=0xE0F5E1E2
//! - inode 由 nid 索引，位于 meta_blkaddr 区；compact=32B / extended=64B
//! - i_format: bit0=version(0 compact/1 extended), bit1..3=datalayout
//!   (0=plain, 1=compressed legacy, 2=inline, 3=compressed)
//! - 目录项 erofs_dirent(12B) + 名字区（nameoff 相对目录数据起点）
//! - xattr：内联在 inode 头部 + 共享 xattr 区；index 6 = security.*
//!
//! 文件内容：plain/inline 完整支持；legacy 压缩(LZ4)按 cluster 解压；
//! 现代压缩(layout 3 / compact index)支持 HEAD1/PLAIN + deflate/lz4，
//! 单 pcluster（含 big_pcluster），真实 mkfs.erofs -zdeflate 镜像回归通过。
//! 限制：packed inode / fragment / interlaced、extent index（EXTENTS）明确报错。
//! 零依赖、随机读、不整包加载。

use std::collections::BTreeMap;

use crate::compress::lz4;
use crate::error::{Error, Result};
use crate::io::RandomRead;
use crate::traits::{Entry, EntryKind, FsReader};

/// erofs 目录项：(展示名, 原始名字节, inode, 文件类型)
type DirEntry = (String, Vec<u8>, u64, u8);

const EROFS_MAGIC: u32 = 0xE0F5_E1E2;
const SUPER_OFFSET: u64 = 1024;

#[derive(Debug, Clone)]
#[allow(dead_code)] // inos/xattr_blkaddr 预留给共享 xattr 区
struct Superblock {
    block_size: u64,
    blkszbits: u8,
    root_nid: u16,
    inos: u64,
    meta_blkaddr: u64,
    xattr_blkaddr: u64,
    feature_incompat: u32,
    /// superblock 可用的压缩算法位图（Z_EROFS_COMPRESSION_*）。
    available_compr_algs: u16,
    /// fragment 数据使用的 packed inode（0 表示无 fragment 特性）。
    packed_nid: u64,
}

#[derive(Debug, Clone)]
#[allow(dead_code)] // nlink/raw 预留
struct Inode {
    nid: u64,
    mode: u16,
    size: u64,
    nlink: u16,
    uid: u32,
    gid: u32,
    version: u8, // 0 compact, 1 extended
    datalayout: u8,
    xattr_icount: u16,
    /// compact/extended 的 i_u 联合（plain=blkaddr, compressed=compressed_blocks）
    iu: u32,
    /// compressed inode 的完整块数：iu(low) | (i_nb.blocks_hi << 32)。
    compressed_blocks: u64,
    raw: Vec<u8>,
}

/// 单个 lcn 的解码结果（多 lcluster 引擎）。
#[derive(Debug, Clone, Copy)]
struct LCluster {
    typ: u8,            // 0=PLAIN 1=HEAD1 2=NONHEAD 3=HEAD2
    clusterofs: usize,  // HEAD 内数据起点；NONHEAD 为 1<<lclusterbits
    pblk: u32,          // HEAD 的物理块号
    cblkcnt: u32,       // 由 CBLKCNT 解析出的压缩块数（0=未指定）
}

/// fragment 信息：数据的存放方式。
#[derive(Debug, Clone, Copy)]
enum Fragment {
    /// 无 fragment，按常规解压。
    None,
    /// 整文件存放在 packed inode，值为 packed 内偏移。
    Whole(u64),
    /// 仅尾部 pcluster 在 packed inode，值为 packed 内偏移。
    Tail(u64),
}

/// erofs 只读读取器。
pub struct ErofsReader<'a> {
    io: &'a mut dyn RandomRead,
    sb: Superblock,
    /// packed inode 解压后的完整数据（fragment 文件从此切片），惰性加载。
    packed_cache: Option<Vec<u8>>,
}

impl<'a> ErofsReader<'a> {
    pub fn open(io: &'a mut dyn RandomRead) -> Result<Self> {
        let sb = Self::read_super(io)?;
        Ok(Self { io, sb, packed_cache: None })
    }

    /// 按 nid 直接读取 inode 数据（调试用：可导出 packed inode 等无路径节点）。
    pub fn read_nid(&mut self, nid: u64) -> Result<Vec<u8>> {
        let inode = self.read_inode(nid)?;
        self.read_file_data(&inode)
    }

    fn read_super(io: &mut dyn RandomRead) -> Result<Superblock> {
        // 先读头部 128B 拿 magic / feature_compat / blkszbits。
        let head = io.read_at(SUPER_OFFSET, 128)?;
        if head.len() < 0x56 {
            return Err(Error::msg("erofs superblock 短读"));
        }
        let magic = u32::from_le_bytes(head[0..4].try_into().unwrap());
        if magic != EROFS_MAGIC {
            return Err(Error::msg(format!("erofs magic 不匹配: 0x{magic:08X}")));
        }
        let blkszbits = head[12];
        if !(9..=20).contains(&blkszbits) {
            return Err(Error::msg(format!("erofs blkszbits 非法: {blkszbits}")));
        }
        let block_size = 1u64 << blkszbits;

        // feature_compat bit0 = SB_CHKSUM：CRC32C 覆盖 1024..block_end（block_size-1024 字节）。
        let feature_compat = u32::from_le_bytes(head[8..12].try_into().unwrap());
        if feature_compat & 1 != 0 {
            let checksum_len = block_size - SUPER_OFFSET;
            let d = io.read_at(SUPER_OFFSET, checksum_len)?;
            let expected = u32::from_le_bytes(d[4..8].try_into().unwrap());
            let mut zeroed = d;
            zeroed[4..8].fill(0);
            let actual = crate::compress::crc32c::update(u32::MAX, &zeroed);
            if actual != expected {
                return Err(Error::msg(format!(
                    "erofs superblock checksum 错误（实际 0x{actual:08X}，应为 0x{expected:08X}）"
                )));
            }
        }

        let root_nid = u16::from_le_bytes(head[14..16].try_into().unwrap());
        let inos = u64::from_le_bytes(head[16..24].try_into().unwrap());
        let meta_blkaddr = u32::from_le_bytes(head[40..44].try_into().unwrap()) as u64;
        let xattr_blkaddr = u32::from_le_bytes(head[44..48].try_into().unwrap()) as u64;
        let feature_incompat = u32::from_le_bytes(head[0x50..0x54].try_into().unwrap());
        let available_compr_algs = u16::from_le_bytes(head[0x54..0x56].try_into().unwrap());
        // packed_nid @ 0x60（96）：fragment 特性下指向存放 fragment 数据的 packed inode。
        let packed_nid = u64::from_le_bytes(head[0x60..0x68].try_into().unwrap());
        Ok(Superblock {
            block_size,
            blkszbits,
            root_nid,
            inos,
            meta_blkaddr,
            xattr_blkaddr,
            feature_incompat,
            available_compr_algs,
            packed_nid,
        })
    }

    /// 按 nid 定位 inode 物理偏移并读取。
    fn read_inode(&mut self, nid: u64) -> Result<Inode> {
        // 先按 compact(32B) 计算；version 位会决定实际大小，但 inode 起点只依赖 nid 与每块 inode 数。
        // erofs: inode 按固定 slots 排列，nid 从 0 开始；每块可放 block_size/32 个 compact inode。
        // extended inode 占 2 个 slot（64B），起点仍按 slot*32 对齐。
        let slot_size = 32u64;
        let per_block = self.sb.block_size / slot_size;
        let blk = self.sb.meta_blkaddr + nid / per_block;
        let off = (nid % per_block) * slot_size;
        let abs = blk * self.sb.block_size + off;
        // 先读 32 字节拿 i_format 判断 version
        let head = self.io.read_at(abs, 32)?;
        if head.len() < 32 {
            return Err(Error::msg(format!("erofs inode {nid} 短读")));
        }
        let format = u16::from_le_bytes([head[0], head[1]]);
        let version = (format & 1) as u8;
        let datalayout = ((format >> 1) & 0x7) as u8;
        let inode_size = if version == 1 { 64usize } else { 32usize };
        let raw = if inode_size == 64 {
            let mut r = head;
            r.extend_from_slice(&self.io.read_at(abs + 32, 32)?);
            r
        } else {
            head
        };

        let xattr_icount = u16::from_le_bytes(raw[2..4].try_into().unwrap());
        let mode = u16::from_le_bytes(raw[4..6].try_into().unwrap());
        let (size, uid, gid, iu) = if version == 0 {
            let size = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as u64;
            let iu = u32::from_le_bytes(raw[16..20].try_into().unwrap());
            let uid = u16::from_le_bytes(raw[24..26].try_into().unwrap()) as u32;
            let gid = u16::from_le_bytes(raw[26..28].try_into().unwrap()) as u32;
            (size, uid, gid, iu)
        } else {
            let size = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let iu = u32::from_le_bytes(raw[16..20].try_into().unwrap());
            let uid = u32::from_le_bytes(raw[24..28].try_into().unwrap());
            let gid = u32::from_le_bytes(raw[28..32].try_into().unwrap());
            (size, uid, gid, iu)
        };
        // EROFS_I_NLINK_1_BIT(bit4)：非目录 compact inode 置位时 nlink 隐含为 1，
        // i_nb 解释为 blocks_hi；未置位时 i_nb 是实际 nlink。
        let nlink_1_bit = format & (1 << 4) != 0;
        let nb = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        let nlink = if version == 0 {
            if nlink_1_bit && mode & 0xF000 != 0x4000 { 1 } else { nb }
        } else {
            u32::from_le_bytes(raw[52..56].try_into().unwrap()) as u16
        };
        // compressed inode 块数 = iu(low) | (i_nb.blocks_hi << 32)，
        // 仅当 i_format bit4 置位时 i_nb 才是 blocks_hi，否则块数就是 iu。
        let compressed_blocks = if datalayout == 3 {
            if nlink_1_bit && version == 0 {
                iu as u64 | ((nb as u64) << 32)
            } else {
                iu as u64
            }
        } else {
            0
        };
        Ok(Inode {
            nid,
            mode,
            size,
            nlink,
            uid,
            gid,
            version,
            datalayout,
            xattr_icount,
            iu,
            compressed_blocks,
            raw,
        })
    }

    fn read_block(&mut self, blkaddr: u64) -> Result<Vec<u8>> {
        self.io.read_at(blkaddr * self.sb.block_size, self.sb.block_size)
    }

    /// 解析 inode 的 `z_erofs_map_header`（紧邻 inode 元数据之后，8 字节）。
    ///
    /// - header 最高位为 1 → 整文件存放在 packed inode，其余 63 位为偏移；
    /// - `h_advise` bit5（FRAGMENT_PCLUSTER）→ 仅尾部 pcluster 在 packed inode，
    ///   偏移取 `h_fragmentoff`（header 低 32 位）。
    fn fragment_info(&mut self, inode: &Inode) -> Result<Fragment> {
        let hdr_off = self.inode_abs_offset(inode)
            + self.inode_ondisk_size(inode) as u64
            + self.inline_xattr_bytes(inode) as u64;
        let raw = self.io.read_at(hdr_off, 8)?;
        if raw.len() != 8 {
            return Err(Error::msg("erofs map header 短读"));
        }
        let v = u64::from_le_bytes(raw[..8].try_into().unwrap());
        if v >> 63 != 0 {
            return Ok(Fragment::Whole(v & !(1u64 << 63)));
        }
        let advise = u16::from_le_bytes([raw[4], raw[5]]);
        const FRAGMENT_PCLUSTER: u16 = 0x0020;
        if advise & FRAGMENT_PCLUSTER != 0 {
            // compact index（layout3）下 fragmentoff 为 32 位；
            // full index（layout1）的高 32 位来自 m.pblk，真机极少见，这里按 32 位处理。
            let frag_off = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64;
            return Ok(Fragment::Tail(frag_off));
        }
        Ok(Fragment::None)
    }

    /// inode 在镜像内的绝对字节偏移。
    fn inode_abs_offset(&self, inode: &Inode) -> u64 {
        let per_block = self.sb.block_size / 32;
        let blk = self.sb.meta_blkaddr + inode.nid / per_block;
        blk * self.sb.block_size + (inode.nid % per_block) * 32
    }

    /// 从 packed inode 的已解压数据中切片得到 fragment 文件内容。
    fn read_fragment(&mut self, frag_off: u64, size: usize) -> Result<Vec<u8>> {
        let packed = self.packed_bytes()?;
        let start = usize::try_from(frag_off).map_err(|_| Error::msg("fragment 偏移溢出"))?;
        let end = start
            .checked_add(size)
            .ok_or_else(|| Error::msg("fragment 范围溢出"))?;
        if end > packed.len() {
            return Err(Error::msg(format!(
                "erofs fragment 越界: off={start} len={size} packed={}",
                packed.len()
            )));
        }
        Ok(packed[start..end].to_vec())
    }

    /// 惰性加载 packed inode 的完整数据（其为普通压缩/flat inode，不会自引用）。
    fn packed_bytes(&mut self) -> Result<Vec<u8>> {
        if let Some(v) = &self.packed_cache {
            return Ok(v.clone());
        }
        if self.sb.packed_nid == 0 {
            return Err(Error::msg("erofs fragment: superblock 无 packed_nid"));
        }
        let inode = self.read_inode(self.sb.packed_nid)?;
        let data = self.read_file_data(&inode)?;
        self.packed_cache = Some(data.clone());
        Ok(data)
    }

    /// 读取文件的原始内容。
    fn read_file_data(&mut self, inode: &Inode) -> Result<Vec<u8>> {
        let size = inode.size as usize;
        // fragment：数据存放在 packed inode。只有压缩布局（1/3）才有 map header；
        // layout4 的 inode 后紧跟 chunk index 数组，不能按 map header 解析。
        let mut frag_tail: Option<u64> = None;
        if inode.datalayout == 1 || inode.datalayout == 3 {
            match self.fragment_info(inode)? {
                Fragment::Whole(off) => return self.read_fragment(off, size),
                Fragment::Tail(off) => frag_tail = Some(off),
                Fragment::None => {}
            }
        }
        match inode.datalayout {
            0 => {
                // FLAT_PLAIN：i_u.blkaddr 指向数据块起点，连续 nblocks 块（不压缩）
                let nblocks = size.div_ceil(self.sb.block_size as usize);
                let mut out = Vec::with_capacity(size);
                for b in 0..nblocks {
                    let blk = self.read_block(inode.iu as u64 + b as u64)?;
                    out.extend_from_slice(&blk);
                }
                out.truncate(size);
                Ok(out)
            }
            1 => {
                // COMPRESSED_FULL：现代 full index（有 map_header）用定长 index；
                // 老式 VLE（无 map_header）回退到 decompressed index。
                if frag_tail.is_some() {
                    return Err(Error::msg(
                        "erofs fragment: full index 的尾部 fragment 暂不支持",
                    ));
                }
                if self.sb.feature_incompat & 0x1 != 0 {
                    self.read_compressed_full_index(inode, size)
                } else {
                    self.read_compressed_legacy(inode, size)
                }
            }
            2 => {
                // FLAT_INLINE（tailpacking）：前 nblocks-1 个完整块从 i_u.blkaddr
                // 连续读；不足一块的尾部从 inode 头（含 inline xattr）之后读。
                // 对齐 erofs-utils data.c: __erofs_map_blocks 的 tailpacking 分支：
                //   pos = (nblocks - 1) * block_size
                //   la < pos  → pa = blkaddr*block_size + la（主数据区）
                //   la >= pos → pa = inode_pos + inode_isize + xattr_isize + blkoff(la)
                // 小文件 nblocks=1 时主数据区为 0，全部走尾部（旧行为）。
                let bs = self.sb.block_size as usize;
                let nblocks = size.div_ceil(bs);
                let main_blocks = nblocks.saturating_sub(1);
                let main_bytes = main_blocks * bs;
                let mut out = Vec::with_capacity(size);
                for b in 0..main_blocks {
                    out.extend_from_slice(&self.read_block(inode.iu as u64 + b as u64)?);
                }
                let ino_off = {
                    let per_block = self.sb.block_size / 32;
                    let blk = self.sb.meta_blkaddr + inode.nid / per_block;
                    blk * self.sb.block_size + (inode.nid % per_block) * 32
                };
                let header_len = self.inode_ondisk_size(inode) + self.inline_xattr_bytes(inode);
                let tail_len = size - main_bytes.min(size);
                if tail_len > 0 {
                    let d = self.io.read_at(ino_off + header_len as u64, tail_len as u64)?;
                    out.extend_from_slice(&d);
                }
                out.truncate(size);
                Ok(out)
            }
            3 => self.read_compressed_modern(inode, size, frag_tail),
            4 => self.read_chunk_based(inode, size),
            _ => Err(Error::msg(format!("erofs 未知 datalayout {}", inode.datalayout))),
        }
    }

    /// chunk-based 布局（datalayout=4）：文件按固定大小 chunk 切分，每 chunk 映射到
    /// 独立物理块；blkaddr=0 表示稀疏洞（全零）。
    ///
    /// on-disk（Linux `erofs_fs.h`）：
    /// - `i_u.chunk_info.format`：低 5 位为 chunkbits **增量**（chunkbits = blkszbits + 值），
    ///   bit5 = INDEXES。有 INDEXES 时每个 chunk 用 8 字节索引
    ///   （`startblk_hi/advise:u16, device_id:u16, blkaddr:u32`）；无 INDEXES 时为
    ///   紧凑的 4 字节 blkaddr 数组。
    /// - 索引/数组紧跟 inode 元数据（inode_isize + xattr_isize）之后。
    fn read_chunk_based(&mut self, inode: &Inode, size: usize) -> Result<Vec<u8>> {
        const CHUNK_FORMAT_BLKBITS_MASK: u32 = 0x1F;
        const CHUNK_FORMAT_INDEXES: u32 = 0x20;

        let format = inode.iu & 0xFFFF;
        let blkszbits = self.sb.block_size.trailing_zeros();
        let chunkbits = blkszbits + (format & CHUNK_FORMAT_BLKBITS_MASK);
        if chunkbits > 30 {
            return Err(Error::msg(format!("erofs chunk-based: 非法 chunkbits {chunkbits}")));
        }
        let chunk_size = 1usize << chunkbits;
        let nchunks = size.div_ceil(chunk_size);
        // 有 INDEXES → 8 字节索引；否则 4 字节 blkaddr 数组。
        let has_indexes = format & CHUNK_FORMAT_INDEXES != 0;
        let entry_size = if has_indexes { 8u64 } else { 4u64 };

        // 数组起点 = inode 位置 + inode 结构大小 + inline xattr
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let idx_off = ino_off
            + self.inode_ondisk_size(inode) as u64
            + self.inline_xattr_bytes(inode) as u64;

        let mut out = Vec::with_capacity(size);
        for i in 0..nchunks {
            let raw = self.io.read_at(idx_off + (i as u64) * entry_size, entry_size)?;
            if raw.len() != entry_size as usize {
                return Err(Error::msg("erofs chunk index 短读"));
            }
            let device_id = u16::from_le_bytes([raw[2], raw[3]]);
            let blkaddr = if has_indexes {
                u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
            } else {
                u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
            };
            let take = chunk_size.min(size - i * chunk_size);
            if blkaddr == 0 {
                // 稀疏洞
                out.resize(out.len() + take, 0);
                continue;
            }
            if device_id != 0 {
                return Err(Error::msg(format!(
                    "erofs chunk-based: 多设备 chunk（device_id={device_id}）不支持"
                )));
            }
            let pa = blkaddr as u64 * self.sb.block_size;
            let data = self.io.read_at(pa, take as u64)?;
            if data.len() != take {
                return Err(Error::msg("erofs chunk 数据短读"));
            }
            out.extend_from_slice(&data);
        }
        out.truncate(size);
        Ok(out)
    }

    fn inode_ondisk_size(&self, inode: &Inode) -> usize {
        if inode.version == 1 { 64 } else { 32 }
    }

    fn inline_xattr_bytes(&self, inode: &Inode) -> usize {
        // erofs_xattr_ibody_size = 12 + 4*(icount-1)，icount=0 时为 0。
        if inode.xattr_icount == 0 {
            0
        } else {
            12 + 4 * (inode.xattr_icount as usize - 1)
        }
    }

    // ---- 现代压缩（layout 3 / EROFS_INODE_COMPRESSED_*）----
    //
    // on-disk：inode 之后（跳过 inline xattr）8 字节 map_header：
    //   h_fragmentoff/extents_lo[0..4], h_advise[4..6], h_algorithmtype[6], h_clusterbits[7]
    // 之后是 lcluster index。本实现支持 compact index（ADVISE 无 EXTENTS 位）：
    //   4B-per-record 紧凑编码，decode_compactedbits(lobits, encodebits*i) 得到
    //   (lo, type)：type 0=PLAIN, 1=HEAD1, 2=NONHEAD, 3=HEAD2。
    // 每个 HEAD lcluster 的数据在 pblk 指向的物理块，跳过后继 0 padding
    // （z_erofs_fixup_insize）后为 raw deflate/lz4 流。
    // 限制：单 lcluster（文件 ≤ cluster size）、无 packed/fragment/interlaced；
    //       超范围明确报错，不静默给错数据。

    /// 解析压缩文件的 map_header，返回 (advise, lclusterbits, alg_index)。
    fn z_map_header(&mut self, inode: &Inode) -> Result<(u16, u32, u8)> {
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let header_end = ino_off
            + self.inode_ondisk_size(inode) as u64
            + self.inline_xattr_bytes(inode) as u64;
        let pos = (header_end + 7) & !7; // round_up(..., 8)
        let d = self.io.read_at(pos, 8)?;
        if d.len() < 8 {
            return Err(Error::msg("erofs map_header 短读"));
        }
        let advise = u16::from_le_bytes([d[4], d[5]]);
        let alg_type = d[6];
        let clusterbits = d[7];
        // bit7 (packed inode) 不支持
        if clusterbits & 0x80 != 0 {
            return Err(Error::msg("erofs layout3: packed inode 不支持"));
        }
        let lclusterbits = self.sb.blkszbits as u32 + (clusterbits & 0xF) as u32;
        Ok((advise, lclusterbits, alg_type & 0xF))
    }

    // ---- 通用多 lcluster 引擎（对齐内核 lib/zmap.c）----
    //
    // erofs 压缩文件由若干 logical cluster(lcn) 组成，每 cluster 逻辑长
    // 1<<lclusterbits。index 记录每个 lcn 的类型：
    //   PLAIN(0)/HEAD1(1)/HEAD2(3)：新 pcluster 起点，带 clusterofs 与 pblk；
    //   NONHEAD(2)：属于前面某个 HEAD 的 pcluster，delta[0] 是到 HEAD 的距离。
    // 一个 pcluster 解压后覆盖若干 lcn（big pcluster 时更多）。

    fn decode_compactedbits(lobits: u32, data: &[u8], pos: usize) -> (u32, u8) {
        // get_unaligned_le32(data + pos/8) >> (pos&7)
        let byte = pos / 8;
        let word = if byte + 4 <= data.len() {
            u32::from_le_bytes(data[byte..byte + 4].try_into().unwrap())
        } else {
            // 尾部不足 4B 时按 0 补齐（对齐 le32 unaligned 读的语义）
            let mut b = [0u8; 4];
            for (i, &v) in data.get(byte..).unwrap_or(&[]).iter().enumerate().take(4) {
                b[i] = v;
            }
            u32::from_le_bytes(b)
        };
        let w = word >> (pos & 7);
        let lo = w & ((1u32 << lobits) - 1);
        let typ = ((w >> lobits) & 3) as u8;
        (lo, typ)
    }

    /// 加载 compact index 的第 lcn 条记录。
    fn load_compact_lcn(
        &mut self,
        inode: &Inode,
        advise: u16,
        lclusterbits: u32,
        lcn: usize,
    ) -> Result<LCluster> {
        const COMPACTED_2B: u16 = 0x1;
        const BIG_PCLUSTER_1: u16 = 0x2;
        const D0_CBLKCNT: u32 = 1 << 11;
        let totalidx = (inode.size as usize).div_ceil(1usize << lclusterbits);
        if lcn >= totalidx || lclusterbits > 14 {
            return Err(Error::msg("erofs compact index: lcn 越界或 lclusterbits 过大"));
        }
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let header_end = ino_off
            + self.inode_ondisk_size(inode) as u64
            + self.inline_xattr_bytes(inode) as u64;
        let ebase = ((header_end + 7) & !7) + 8;
        let c4init = (((32 - ebase % 32) / 4) & 7) as usize;
        let c2b = if advise & COMPACTED_2B != 0 && c4init < totalidx {
            (totalidx - c4init) / 16 * 16
        } else {
            0
        };

        // 定位 pos / amortizedshift / 有效 lcn
        let mut pos = ebase as usize;
        let mut amortizedshift: u32 = 2;
        let mut lc = lcn;
        if lc >= c4init {
            pos += c4init * 4;
            lc -= c4init;
            if lc < c2b {
                amortizedshift = 1;
            } else {
                pos += c2b * 2;
                lc -= c2b;
            }
        }
        pos += lc * (1 << amortizedshift) as usize;

        let unit = 1u32 << amortizedshift;
        let vcnt: u32 = if unit == 4 && lclusterbits <= 14 {
            2
        } else if unit == 2 && lclusterbits <= 12 {
            16
        } else {
            return Err(Error::msg("erofs compact index: amortizedshift/lclusterbits 组合不支持"));
        };
        let packsize = (vcnt << amortizedshift) as usize;
        let lobits = lclusterbits.max(12);
        // 内核：encodebits = (((vcnt << shift) - 4) * 8) >> ilog2(vcnt)
        // vcnt 是 2 的幂，ilog2 = trailing_zeros
        let encodebits = (((vcnt << amortizedshift) - 4) * 8) >> vcnt.trailing_zeros();

        let packbase = pos & !(packsize - 1);
        let bytes = pos - packbase;
        let idx = (bytes >> amortizedshift) as i32;
        let raw = self.io.read_at(packbase as u64, packsize as u64)?;
        if raw.len() < packsize {
            return Err(Error::msg("erofs compact index 短读"));
        }
        let dec = |j: i32| -> (u32, u8) {
            Self::decode_compactedbits(lobits, &raw, (encodebits as i32 * j) as usize)
        };
        let (lo, typ) = dec(idx);

        if typ == 2 {
            // NONHEAD：提取 CBLKCNT（第一个 NONHEAD 的 lo 带 big-pcluster 压缩块数）
            let cblkcnt = if lo & D0_CBLKCNT != 0 {
                if advise & BIG_PCLUSTER_1 == 0 {
                    return Err(Error::msg("erofs compact index: CBLKCNT 但非 big pcluster"));
                }
                lo & !D0_CBLKCNT
            } else {
                0
            };
            Ok(LCluster {
                typ,
                clusterofs: 1usize << lclusterbits,
                pblk: 0,
                cblkcnt,
            })
        } else {
            // HEAD：从 pack 末尾 le32 + 回溯 nblk 得 pblk（内核 i 为有符号）
            let mut nblk: i32 = if advise & BIG_PCLUSTER_1 != 0 { 0 } else { 1 };
            let mut j = idx;
            while j > 0 {
                j -= 1;
                let (l, t) = dec(j);
                if t == 2 {
                    if advise & BIG_PCLUSTER_1 != 0 {
                        if l & D0_CBLKCNT != 0 {
                            j -= 1;
                            nblk += (l & !D0_CBLKCNT) as i32;
                            continue;
                        }
                        if l <= 1 {
                            return Err(Error::msg("erofs compact index: 非法 big pcluster delta"));
                        }
                        j -= (l - 2) as i32;
                        continue;
                    } else {
                        j -= l as i32;
                    }
                }
                if j >= 0 {
                    nblk += 1;
                }
            }
            let pblk = u32::from_le_bytes(raw[packsize - 4..packsize].try_into().unwrap())
                .wrapping_add(nblk as u32);
            Ok(LCluster {
                typ,
                clusterofs: lo as usize,
                pblk,
                cblkcnt: 0,
            })
        }
    }

    /// 解压单个压缩 cluster：从 pblk 起读 compressed_blocks 块，跳 padding，按算法解压。
    fn z_decompress_cluster(&mut self, pblk: u32, blocks: u64, alg: u8) -> Result<Vec<u8>> {
        let n = blocks.max(1) as usize;
        let mut input = Vec::with_capacity(n * self.sb.block_size as usize);
        for i in 0..n {
            input.extend_from_slice(&self.read_block(pblk as u64 + i as u64)?);
        }
        let mut margin = 0;
        while margin < input.len() && input[margin] == 0 {
            margin += 1;
        }
        let src = &input[margin..];
        match alg {
            // Z_EROFS_COMPRESSION_DEFLATE = 2
            2 => crate::compress::deflate::inflate(src),
            // Z_EROFS_COMPRESSION_LZ4 = 0：legacy block 格式
            0 => lz4::decompress(src, 0),
            // Z_EROFS_COMPRESSION_ZSTD = 3：zstd frame（含 COMPRESSED block）
            3 => crate::compress::zstd::decompress(src),
            _ => Err(Error::msg(format!(
                "erofs layout3: 压缩算法 {alg} 暂未支持（已支持 deflate=2/lz4=0/zstd=3）"
            ))),
        }
    }

    /// 现代压缩文件读取：通用多 pcluster 引擎（COMPRESSED_COMPACT）。
    ///
    /// 逐 HEAD 遍历：解压每个 pcluster，逐 lcn 扫描定位下一个 HEAD 以确定
    /// 覆盖的逻辑区间，拼接所有区间。支持单 pcluster 与多 pcluster 大文件。
    fn read_compressed_modern(
        &mut self,
        inode: &Inode,
        size: usize,
        frag_tail: Option<u64>,
    ) -> Result<Vec<u8>> {
        let (advise, lclusterbits, alg_idx) = self.z_map_header(inode)?;
        // 算法 id：无 compr_cfgs 时 h_algorithmtype 直接是 Z_EROFS_COMPRESSION_*；
        // 有 compr_cfgs 时是 ccfg 索引，这里在单算法镜像下由 available_compr_algs 推断。
        let alg = if self.sb.feature_incompat & 0x4 == 0 {
            alg_idx
        } else if self.sb.available_compr_algs.count_ones() == 1 {
            self.sb.available_compr_algs.trailing_zeros() as u8
        } else {
            return Err(Error::msg("erofs layout3: 多算法 compr_cfgs 暂未支持"));
        };
        let totalidx = size.div_ceil(1usize << lclusterbits);
        const BIG_PCLUSTER_1: u16 = 0x2;
        const HEAD1: u8 = 1;
        const NONHEAD: u8 = 2;

        let mut out = Vec::with_capacity(size);
        let mut lcn = 0usize;
        while lcn < totalidx {
            let cur = self.load_compact_lcn(inode, advise, lclusterbits, lcn)?;
            if cur.typ == NONHEAD {
                return Err(Error::msg("erofs compact index: 孤立 NONHEAD lcn"));
            }
            let map_la = (lcn << lclusterbits) + cur.clusterofs;

            // compressedblks：HEAD1 非 big → 1；否则从下一 lcn 的 CBLKCNT 取
            let mut comp_blks = if cur.typ == HEAD1 && advise & BIG_PCLUSTER_1 == 0 {
                1u64
            } else {
                inode.compressed_blocks.max(1)
            };
            if lcn + 1 < totalidx {
                let nx = self.load_compact_lcn(inode, advise, lclusterbits, lcn + 1)?;
                if nx.typ == NONHEAD && nx.cblkcnt > 0 {
                    comp_blks = nx.cblkcnt as u64;
                }
            }

            // 覆盖逻辑长度：逐 lcn 扫描到下一个 HEAD 或 EOF。
            // （内核用 NONHEAD 的 delta1 跳，但跨 compact pack 边界时 delta1
            //   只到 pack 末尾；逐 lcn 扫描更稳妥，lcn 数量有限，代价可接受。）
            let mut next = lcn + 1;
            let mut covered_end = size;
            while next < totalidx {
                if (next << lclusterbits) >= size {
                    break;
                }
                let nx = self.load_compact_lcn(inode, advise, lclusterbits, next)?;
                if nx.typ != NONHEAD {
                    covered_end = (next << lclusterbits) + nx.clusterofs;
                    break;
                }
                next += 1;
            }
            let covered = covered_end.saturating_sub(map_la);
            if covered == 0 {
                break;
            }

            // 尾部 pcluster 打包：最后一个 HEAD（其覆盖区间延伸到文件末尾）的数据不在
            // 本 pcluster，而在 packed inode 的 fragmentoff 处，长度 = 该 extent 的逻辑长度。
            // 尾部 extent = 覆盖到文件末尾的那个（内核 FINDTAIL 记录的 tailextent_headlcn），
            // 与 next 是否越过 totalidx 无关。
            let is_tail = covered_end >= size;
            if let Some(fo) = frag_tail {
                if is_tail {
                    let packed = self.packed_bytes()?;
                    let start =
                        usize::try_from(fo).map_err(|_| Error::msg("fragment 偏移溢出"))?;
                    let end = start
                        .checked_add(covered)
                        .ok_or_else(|| Error::msg("fragment 范围溢出"))?;
                    if end > packed.len() {
                        return Err(Error::msg(format!(
                            "erofs 尾部 fragment 越界: off={start} len={covered} packed={}",
                            packed.len()
                        )));
                    }
                    out.extend_from_slice(&packed[start..end]);
                    lcn = next;
                    continue;
                }
            }

            if cur.typ == 0 {
                // PLAIN HEAD：未压缩数据，直接物理拷贝。起点分两种（内核 zmap.c）：
                // - SHIFTED（无 INTERLACED 标志）：物理从 pblk*block_size 起，
                //   逻辑写到 map_la（块内 cofs 处）；
                // - INTERLACED：物理从 pblk*block_size + clusterofs 起（数据与其它
                //   pcluster 在块内交错存放）。
                let bs = self.sb.block_size;
                const ADVISE_INTERLACED: u16 = 0x0010;
                let shift = if advise & ADVISE_INTERLACED != 0 {
                    cur.clusterofs as u64
                } else {
                    0
                };
                let mut pos = cur.pblk as u64 * bs + shift;
                let mut remaining = covered;
                while remaining > 0 {
                    let blk = pos / bs;
                    let off = (pos % bs) as usize;
                    let block = self.read_block(blk)?;
                    let n = (bs as usize - off).min(remaining);
                    out.extend_from_slice(&block[off..off + n]);
                    pos += n as u64;
                    remaining -= n;
                }
            } else {
                // 解压输出 decomp[0] 对应 map_la（内核 map.m_la = (lcn<<bits)|clusterofs，
                // decompress 输出即该处数据）；clusterofs 只用于算 map_la/covered_end，
                // 不能再对 decomp 二次切片。
                let decomp = self.z_decompress_cluster(cur.pblk, comp_blks, alg)?;
                let take = covered.min(decomp.len());
                out.extend_from_slice(&decomp[..take]);
            }

            lcn = next;
        }
        out.truncate(size);
        Ok(out)
    }

    /// COMPRESSED_FULL 现代 full index 读取（erofs feature COMPRESSION bit 置位）。
    ///
    /// index 是定长 8B `z_erofs_lcluster_index`，起点 =
    /// `round_up(inode_end, 8) + 8(map_header) + 8`，即 map_header 之后再 +8。
    /// HEAD 记录：di_advise(type), di_clusterofs, di_u.blkaddr；
    /// 紧随的第一个 NONHEAD 若 d0 带 CBLKCNT(bit11)，低 11 位是 pcluster 压缩块数。
    /// 单 pcluster（HEAD1 + NONHEAD 链）下，一次解压 HEAD 的 pblk 即可覆盖整个文件。
    fn read_compressed_full_index(&mut self, inode: &Inode, size: usize) -> Result<Vec<u8>> {
        let (_advise, lclusterbits, alg_idx) = self.z_map_header(inode)?;
        if lclusterbits > 14 {
            return Err(Error::msg(format!(
                "erofs full index: lclusterbits {lclusterbits} 过大"
            )));
        }
        // 算法 id：无 compr_cfgs(feature bit2) 时直接是 Z_EROFS_COMPRESSION_*；
        // 有 compr_cfgs 且单算法时由 available_compr_algs 推断。
        let alg = if self.sb.feature_incompat & 0x4 == 0 {
            alg_idx
        } else if self.sb.available_compr_algs.count_ones() == 1 {
            self.sb.available_compr_algs.trailing_zeros() as u8
        } else {
            return Err(Error::msg("erofs full index: 多算法 compr_cfgs 暂未支持"));
        };

        // map_header 位置（与 z_map_header 一致），full index = +8(map_header)+8
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let header_end = ino_off
            + self.inode_ondisk_size(inode) as u64
            + self.inline_xattr_bytes(inode) as u64;
        let map_pos = (header_end + 7) & !7;
        let idx_base = map_pos + 8 + 8;
        let totalidx = size.div_ceil(1usize << lclusterbits).max(1);

        // lcn0：HEAD
        let d0 = self.io.read_at(idx_base, 8)?;
        if d0.len() < 8 {
            return Err(Error::msg("erofs full index 短读"));
        }
        let advise0 = u16::from_le_bytes([d0[0], d0[1]]);
        let typ0 = advise0 & 0x3;
        let clusterofs = u16::from_le_bytes([d0[2], d0[3]]) as usize;
        let u0 = u32::from_le_bytes([d0[4], d0[5], d0[6], d0[7]]);
        const PLAIN: u16 = 0;
        const HEAD1: u16 = 1;
        const HEAD2: u16 = 3;
        const NONHEAD: u16 = 2;
        const D0_CBLKCNT: u32 = 1 << 11;
        if typ0 != HEAD1 && typ0 != HEAD2 && typ0 != PLAIN {
            return Err(Error::msg(format!(
                "erofs full index: 首 lcluster type={typ0}（非 HEAD/PLAIN）"
            )));
        }
        let pblk = u0;

        // compressedblks：从紧随的 NONHEAD 的 CBLKCNT 读；否则回退 inode 块数。
        let mut compressed_blks = inode.compressed_blocks.max(1);
        if totalidx > 1 {
            let d1 = self.io.read_at(idx_base + 8, 8)?;
            if d1.len() >= 8 {
                let adv1 = u16::from_le_bytes([d1[0], d1[1]]);
                let lo1 = u16::from_le_bytes([d1[4], d1[5]]) as u32;
                if adv1 & 0x3 == NONHEAD && lo1 & D0_CBLKCNT != 0 {
                    compressed_blks = (lo1 & !D0_CBLKCNT) as u64;
                }
            }
        }

        if typ0 == PLAIN {
            // PLAIN HEAD：数据未压缩，pblk 起连续 nblocks 块
            let nblocks = size.div_ceil(self.sb.block_size as usize);
            let mut out = Vec::with_capacity(size);
            for b in 0..nblocks {
                out.extend_from_slice(&self.read_block(pblk as u64 + b as u64)?);
            }
            let start = clusterofs.min(out.len());
            return Ok(out[start..].to_vec());
        }

        let decomp = self.z_decompress_cluster(pblk, compressed_blks, alg)?;
        if clusterofs > decomp.len() {
            return Err(Error::msg("erofs full index: clusterofs 越界"));
        }
        let mut out = decomp[clusterofs..].to_vec();
        out.truncate(size);
        Ok(out)
    }

    /// legacy VLE 压缩：compressed_blocks 个压缩块，配 decompressed index 表。
    fn read_compressed_legacy(&mut self, inode: &Inode, size: usize) -> Result<Vec<u8>> {
        let comp_blocks = inode.iu as usize; // i_u.compressed_blocks
        // index 表紧跟 inode + inline xattr
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let idx_off = ino_off + self.inode_ondisk_size(inode) as u64 + self.inline_xattr_bytes(inode) as u64;
        let idx_bytes = comp_blocks * 8;
        let idx_data = self.io.read_at(idx_off, idx_bytes as u64)?;
        let mut out = Vec::with_capacity(size);

        for c in 0..comp_blocks {
            let e = &idx_data[c * 8..c * 8 + 8];
            let advise = u16::from_le_bytes([e[0], e[1]]);
            let ctype = advise & 0x3;
            let clusterofs = u16::from_le_bytes([e[2], e[3]]) as usize;
            if ctype == 0 {
                // literal cluster：blkaddr 直接指向未压缩块
                let blkaddr = u32::from_le_bytes([e[4], e[5], e[6], e[7]]) as u64;
                let d = self.read_block(blkaddr)?;
                let start = if c == 0 { clusterofs } else { 0 };
                out.extend_from_slice(&d[start..]);
            } else {
                // compressed cluster：blkaddr 指向压缩数据；lz4 解压
                let blkaddr = u32::from_le_bytes([e[4], e[5], e[6], e[7]]) as u64;
                let compressed = self.read_block(blkaddr)?;
                let decomp = lz4::decompress(&compressed, 0)?;
                let start = if c == 0 { clusterofs } else { 0 };
                out.extend_from_slice(&decomp[start..]);
            }
        }
        out.truncate(size);
        Ok(out)
    }

    /// 读取 inode 的 xattr（内联）。
    ///
    /// i_xattr_icount 是 4 字节单元数而非 entry 个数：
    /// xattr_isize = 12 + 4*(icount-1)（header 12B + (icount-1)*4）。
    /// entry 从 header 之后开始，按各自的 e_name_len + e_value_size（4B 对齐）依次遍历，
    /// 直到 xattr_isize 耗尽。
    fn read_xattrs(&mut self, inode: &Inode) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut out = BTreeMap::new();
        if inode.xattr_icount == 0 {
            return Ok(out);
        }
        let icount = inode.xattr_icount as usize;
        let isize = 12 + 4 * (icount - 1); // erofs_xattr_ibody_size
        if isize <= 12 {
            return Ok(out); // header-only，无 entry
        }
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let inode_bytes = self.inode_ondisk_size(inode);
        let xhdr_off = ino_off + inode_bytes as u64;
        let xhdr = self.io.read_at(xhdr_off, 12)?;
        let shared_count = if xhdr.len() > 4 { xhdr[4] as usize } else { 0 };
        // entry 区起点 = header(12) + shared_count*4
        let entries_off = xhdr_off + 12 + (shared_count * 4) as u64;
        let entry_bytes = isize - 12 - shared_count * 4;
        let data = self.io.read_at(entries_off, entry_bytes as u64)?;
        self.parse_xattr_entries(&data, &mut out)?;
        Ok(out)
    }

    fn parse_xattr_entries(&self, data: &[u8], out: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
        let mut pos = 0usize;
        while pos + 4 <= data.len() {
            let name_len = data[pos] as usize;
            let index = data[pos + 1];
            let value_size = u16::from_le_bytes(data[pos + 2..pos + 4].try_into().unwrap()) as usize;
            let name_start = pos + 4;
            let val_start = name_start + name_len;
            let end = val_start + value_size;
            if end > data.len() {
                break;
            }
            let suffix = String::from_utf8_lossy(&data[name_start..val_start]).into_owned();
            let name = match index {
                1 => format!("user.{suffix}"),
                4 => format!("trusted.{suffix}"),
                6 => format!("security.{suffix}"),
                _ => suffix,
            };
            out.insert(name, data[val_start..end].to_vec());
            pos = (end + 3) & !3; // 4B 对齐
        }
        Ok(())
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
        let xattrs = self.read_xattrs(inode)?;
        let mut e = Entry::new(name, path, kind);
        e.mode = inode.mode;
        e.uid = inode.uid;
        e.gid = inode.gid;
        e.size = inode.size;
        e.inode = inode.nid;
        e.xattrs = xattrs;
        if kind == EntryKind::Symlink {
            let target = self.read_file_data(inode)?;
            e.symlink_target = Some(String::from_utf8_lossy(&target).into_owned());
        }
        Ok(e)
    }

    /// 目录数据：dirent 数组（i_size 字节）+ 其后的名字区。读整块以覆盖 nameoff。
    fn read_dir_data(&mut self, inode: &Inode) -> Result<Vec<u8>> {
        if inode.datalayout == 2 {
            // inline 目录：数据紧跟 inode + inline xattr，i_u 为 INVALID_ADDR。
            let per_block = self.sb.block_size / 32;
            let ino_off = self.sb.meta_blkaddr * self.sb.block_size
                + (inode.nid / per_block) * self.sb.block_size
                + (inode.nid % per_block) * 32;
            let header_len = self.inode_ondisk_size(inode) + self.inline_xattr_bytes(inode);
            return self.io.read_at(ino_off + header_len as u64, inode.size);
        }
        let blk = inode.iu as u64;
        self.read_block(blk)
    }

    fn parse_dirents(&mut self, data: &[u8], _dir_size: usize) -> Result<Vec<DirEntry>> {
        // erofs 规范：dirent 数组紧跟名字区，第一个 dirent 的 nameoff 即名字区起点，
        // 也等于 dirent 数组字节数（每个 dirent 12B）。i_size 覆盖 dirent+名字区，
        // 故不能拿 i_size 当 dirent 边界（会把名字区误解析）。
        let first_nameoff = if data.len() >= 10 {
            u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize
        } else {
            0
        };
        let dirent_bytes = if first_nameoff >= 12 && first_nameoff % 12 == 0 && first_nameoff <= data.len() {
            first_nameoff
        } else {
            // 兼容旧布局（nameoff 不指向名字区起点时退化为整块扫描）
            data.len().min(4096)
        };
        let mut out = Vec::new();
        let nentries = dirent_bytes.min(data.len()) / 12;
        // erofs 名字不以 NUL 分隔：每个名字长度 = 下一个 dirent 的 nameoff - 当前 nameoff，
        // 最后一个名字延伸到目录数据末尾。（plain 布局也可能带 NUL，但差值法通用。）
        for e in 0..nentries {
            let pos = e * 12;
            let nid = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
            let nameoff = u16::from_le_bytes(data[pos + 8..pos + 10].try_into().unwrap()) as usize;
            let ftype = data[pos + 10];
            if nameoff >= data.len() {
                break;
            }
            let name_end = if e + 1 < nentries {
                let next = u16::from_le_bytes(data[(e + 1) * 12 + 8..(e + 1) * 12 + 10].try_into().unwrap()) as usize;
                if next > nameoff && next <= data.len() {
                    next
                } else {
                    data.len()
                }
            } else {
                data.len()
            };
            let mut nlen = name_end - nameoff;
            // plain 布局名字区带 NUL 填充时去掉尾部 NUL。
            while nlen > 0 && data[nameoff + nlen - 1] == 0 {
                nlen -= 1;
            }
            // 保留原始字节（fscrypt 场景下名字是二进制）。
            let raw = data[nameoff..nameoff + nlen].to_vec();
            let name = String::from_utf8_lossy(&raw).into_owned();
            // "." / ".." 是目录链接，不作为子项暴露，避免 walk 递归自引用。
            if name != "." && name != ".." {
                out.push((name, raw, nid, ftype));
            }
        }
        Ok(out)
    }

    fn resolve_nid(&mut self, path: &str) -> Result<u64> {
        let mut current = self.sb.root_nid as u64;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            let inode = self.read_inode(current)?;
            let data = self.read_dir_data(&inode)?;
            let entries = self.parse_dirents(&data, inode.size as usize)?;
            let found = entries.iter().find(|(n, _, _, _)| n == seg)
                .ok_or_else(|| Error::msg(format!("erofs 路径未找到: {path} ({seg})")))?;
            current = found.2;
        }
        Ok(current)
    }

    fn list_inner(&mut self, path: &str) -> Result<Vec<Entry>> {
        let nid = self.resolve_nid(path)?;
        let inode = self.read_inode(nid)?;
        if inode.mode & 0xF000 != 0x4000 {
            return Err(Error::msg(format!("不是目录: {path}")));
        }
        let data = self.read_dir_data(&inode)?;
        let entries = self.parse_dirents(&data, inode.size as usize)?;
        let mut out = Vec::new();
        for (name, raw, child_nid, _) in entries {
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

impl FsReader for ErofsReader<'_> {
    fn list(&mut self, path: &str) -> Result<Vec<Entry>> { self.list_inner(path) }
    fn walk(&mut self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        self.walk_inner("", &mut out)?;
        Ok(out)
    }
    fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        let nid = self.resolve_nid(path)?;
        let inode = self.read_inode(nid)?;
        if inode.mode & 0xF000 == 0x4000 {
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
    fn xattr(&mut self, path: &str, name: &str) -> Result<Option<Vec<u8>>> {
        let nid = self.resolve_nid(path)?;
        let inode = self.read_inode(nid)?;
        Ok(self.read_xattrs(&inode)?.get(name).cloned())
    }
    fn kind(&self) -> &'static str { "erofs" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::MemImage;


    fn sample_erofs() -> Vec<u8> {
        let bs = 4096usize;
        let mut img = vec![0u8; bs * 16];
        // superblock @1024
        img[1024..1028].copy_from_slice(&EROFS_MAGIC.to_le_bytes());
        img[1024 + 12] = 12; // blkszbits → 4096
        img[1024 + 14..1024 + 16].copy_from_slice(&0u16.to_le_bytes()); // root_nid=0
        img[1024 + 16..1024 + 24].copy_from_slice(&2u64.to_le_bytes()); // inos=2
        img[1024 + 40..1024 + 44].copy_from_slice(&1u32.to_le_bytes()); // meta_blkaddr=1
        // root inode (nid=0) @ block1: compact, dir
        let base = bs;
        img[base..base + 2].copy_from_slice(&0u16.to_le_bytes()); // format: compact, plain
        img[base + 4..base + 6].copy_from_slice(&0x4000u16.to_le_bytes()); // dir mode
        img[base + 8..base + 12].copy_from_slice(&12u32.to_le_bytes()); // i_size=12 (1个 dirent=12B；name 区不计入)
        // i_u @16: raw_blkaddr = 2 (目录数据在 block2)
        img[base + 16..base + 20].copy_from_slice(&2u32.to_le_bytes());
        // 目录数据 @ block2: 一个 dirent 指向 nid=1, nameoff=12
        let db = bs * 2;
        img[db..db + 8].copy_from_slice(&1u64.to_le_bytes()); // nid=1
        img[db + 8..db + 10].copy_from_slice(&12u16.to_le_bytes()); // nameoff=12
        img[db + 10] = 1; // file_type=reg
        img[db + 12..db + 18].copy_from_slice(b"a.txt\0");
        // inode nid=1 @ block1 offset 32: compact, regular file, inline data
        let ib = bs + 32;
        let format = 2u16 << 1; // datalayout=2 inline, version=0
        img[ib..ib + 2].copy_from_slice(&format.to_le_bytes());
        img[ib + 4..ib + 6].copy_from_slice(&0x8000u16.to_le_bytes()); // reg
        img[ib + 8..ib + 12].copy_from_slice(&5u32.to_le_bytes()); // size=5
        // inline data 紧跟 inode(32B)，xattr_icount=0 → offset ib+32
        img[ib + 32..ib + 37].copy_from_slice(b"HELLO");
        img
    }

    #[test]
    fn erofs_parse_list_and_read() {
        let img = sample_erofs();
        let mut mem = MemImage::new(&img);
        let mut r = ErofsReader::open(&mut mem).expect("open erofs");
        let root = r.list("").expect("list root");
        assert_eq!(root.len(), 1);
        assert_eq!(root[0].name, "a.txt");
        assert_eq!(root[0].kind, EntryKind::File);
        let data = r.read("a.txt").expect("read a.txt");
        assert_eq!(data, b"HELLO");
    }

    #[test]
    fn erofs_bad_magic() {
        let mut img = vec![0u8; 4096 * 2];
        img[1024..1028].copy_from_slice(&0x1234u32.to_le_bytes());
        let mut mem = MemImage::new(&img);
        assert!(ErofsReader::open(&mut mem).is_err());
    }
}
