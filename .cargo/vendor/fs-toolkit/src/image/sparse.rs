//! Android sparse 镜像格式：解析、校验、与反向生成（对应 AOSP `sparse_format.h`）。
//!
//! sparse 镜像是 Android 对超大分区的紧凑表示：把"全零 / 重复填充"区域用
//! `DONT_CARE` / `FILL` chunk 描述，仅 `RAW` chunk 携带真实数据。Host 端（fastboot）需把
//! 每个 chunk 还原成原始字节流，按块 `download` + `flash` 写入设备；bootloader 在多次
//! `flash:<part>` 之间保持写入偏移、顺序追加。
//!
//! 本模块零平台依赖、可独立测试：
//! - [`SparseImage::parse`]：严格解析 + 校验（版本 / 头大小 / 块大小 / chunk 结构 / 总块数一致）。
//! - [`SparseImage::verify_crc`]：按 AOSP 约定对**展开后**的原始数据做 CRC-32 校验。
//! - [`SparseImage::write`]：把任意原始镜像编码为 sparse（全零块→`DONT_CARE`、均匀填充块→
//!   `FILL`、其余→`RAW`），并写入正确的 CRC-32 chunk，可与原生 `simg2img` 产物互操作。

pub const SPARSE_MAGIC: u32 = 0xed26ff3a;

const CHUNK_RAW: u16 = 0xCAC1;
const CHUNK_FILL: u16 = 0xCAC2;
const CHUNK_DONT_CARE: u16 = 0xCAC3;
const CHUNK_CRC32: u16 = 0xCAC4;

/// sparse 文件头固定大小（AOSP `sparse_header`）。
const FILE_HDR_SIZE: u16 = 28;
/// sparse chunk 头固定大小（AOSP `chunk_header`）。
const CHUNK_HDR_SIZE: u16 = 12;

/// 一个 chunk 的语义化表示。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SparseChunk<'a> {
    /// 原始数据切片（直接取自镜像缓冲，零拷贝）
    Raw(&'a [u8]),
    /// 4 字节填充值 + 该 chunk 展开后的总字节数
    Fill { value: u32, bytes: u64 },
    /// 不关心内容的区域：需下载零缓冲并 `flash` 以推进写入偏移（字节数）
    DontCare(u64),
    /// CRC32 chunk（展开后原始数据的 CRC-32；Host 端用于校验）
    Crc(u32),
}

struct ChunkMeta {
    ty: u16,
    /// RAW: 数据在镜像中的偏移与长度
    offset: usize,
    len: usize,
    /// FILL / CRC 的 4 字节值
    value: u32,
    /// FILL / DONT_CARE 展开后的字节数
    bytes: u64,
}

/// 解析后的 sparse 镜像，提供逐 chunk 迭代与校验。
pub struct SparseImage<'a> {
    #[allow(dead_code)]
    data: &'a [u8],
    #[allow(dead_code)]
    blk_size: u32,
    chunks: Vec<ChunkMeta>,
    /// CRC32 chunk 携带的校验值（如有）
    crc_value: Option<u32>,
}

impl<'a> SparseImage<'a> {
    /// 解析 sparse 镜像。
    ///
    /// - `magic` 不匹配 → [`SparseError::NotSparse`]（调用方应视为原始镜像）；
    /// - 其它任何结构非法 → 对应的 [`SparseError`]（调用方应视为损坏并上报）。
    pub fn parse(data: &'a [u8]) -> Result<Self, SparseError> {
        if data.len() < FILE_HDR_SIZE as usize {
            return Err(SparseError::NotSparse);
        }
        let magic = rd_u32(data, 0);
        if magic != SPARSE_MAGIC {
            return Err(SparseError::NotSparse);
        }
        let major = rd_u16(data, 4);
        if major != 1 {
            return Err(SparseError::UnsupportedVersion(major));
        }
        let minor = rd_u16(data, 6);
        // AOSP 目前仅定义 minor 0 / 1；更高版本保留，按不支持处理。
        if minor > 1 {
            return Err(SparseError::UnsupportedVersion(minor));
        }
        let file_hdr_size = rd_u16(data, 8) as usize;
        let chunk_hdr_size = rd_u16(data, 10) as usize;
        if file_hdr_size < FILE_HDR_SIZE as usize || chunk_hdr_size < CHUNK_HDR_SIZE as usize {
            return Err(SparseError::BadHeader);
        }
        let blk_size = rd_u32(data, 12);
        // 规范要求块大小为 2 的幂；非 2 的幂视为损坏（可拦截大多数结构错误）。
        if blk_size == 0 || !blk_size.is_power_of_two() {
            return Err(SparseError::BadBlockSize(blk_size));
        }
        let total_blks = rd_u32(data, 16) as u64;
        let total_chunks = rd_u32(data, 20) as usize;
        // data[24..28] 为文件头 image_checksum 字段（AOSP 现代工具置 0，实际 CRC 在 CRC32 chunk）。

        let mut chunks = Vec::with_capacity(total_chunks);
        let mut pos = file_hdr_size;
        let mut blk_acc = 0u64;
        let mut crc_value = None;

        for _ in 0..total_chunks {
            if pos + chunk_hdr_size > data.len() {
                return Err(SparseError::Truncated);
            }
            let cty = rd_u16(data, pos);
            let chunk_sz = rd_u32(data, pos + 4) as u64;
            let total_sz = rd_u32(data, pos + 8) as usize;
            if total_sz < chunk_hdr_size || pos + total_sz > data.len() {
                return Err(SparseError::Truncated);
            }
            let bytes = chunk_sz * blk_size as u64;

            let meta = match cty {
                CHUNK_RAW => {
                    let dlen = total_sz - chunk_hdr_size;
                    if dlen != chunk_sz as usize * blk_size as usize {
                        return Err(SparseError::BadChunk);
                    }
                    let offset = pos + chunk_hdr_size;
                    ChunkMeta { ty: cty, offset, len: dlen, value: 0, bytes }
                }
                CHUNK_FILL => {
                    if total_sz - chunk_hdr_size != 4 {
                        return Err(SparseError::BadChunk);
                    }
                    let value = rd_u32(data, pos + chunk_hdr_size);
                    ChunkMeta { ty: cty, offset: 0, len: 0, value, bytes }
                }
                CHUNK_DONT_CARE => {
                    if total_sz != chunk_hdr_size {
                        return Err(SparseError::BadChunk);
                    }
                    ChunkMeta { ty: cty, offset: 0, len: 0, value: 0, bytes }
                }
                CHUNK_CRC32 => {
                    if total_sz - chunk_hdr_size != 4 {
                        return Err(SparseError::BadChunk);
                    }
                    let value = rd_u32(data, pos + chunk_hdr_size);
                    crc_value = Some(value);
                    ChunkMeta { ty: cty, offset: 0, len: 0, value, bytes: 0 }
                }
                _ => return Err(SparseError::UnknownChunkType(cty)),
            };
            chunks.push(meta);
            blk_acc += chunk_sz;
            pos += total_sz;
        }

        // 所有 chunk 占用块数之和必须等于文件头声明的 total_blks（捕获截断 / 伪造头）。
        if blk_acc != total_blks {
            return Err(SparseError::BadHeader);
        }

        Ok(Self { data, blk_size, chunks, crc_value })
    }

    /// 逐个 chunk 迭代，供刷写逻辑使用。
    pub fn chunks(&self) -> impl Iterator<Item = SparseChunk<'_>> {
        self.chunks.iter().map(|m| match m.ty {
            CHUNK_RAW => SparseChunk::Raw(&self.data[m.offset..m.offset + m.len]),
            CHUNK_FILL => SparseChunk::Fill { value: m.value, bytes: m.bytes },
            CHUNK_DONT_CARE => SparseChunk::DontCare(m.bytes),
            CHUNK_CRC32 => SparseChunk::Crc(m.value),
            _ => unreachable!(),
        })
    }

    /// 展开后的原始镜像总字节数（用于日志 / 校验 / 进度条）。
    pub fn expanded_size(&self) -> u64 {
        self.chunks.iter().map(|m| m.bytes).sum()
    }

    /// 镜像是否携带 CRC32 chunk。
    #[allow(dead_code)] // 反向生成 / 校验场景的查询能力，供后续命令扩展使用
    pub fn has_crc(&self) -> bool {
        self.crc_value.is_some()
    }

    /// 镜像携带的期望 CRC32 值（若无 CRC chunk 则返回 `None`）。
    #[allow(dead_code)]
    pub fn expected_crc(&self) -> Option<u32> {
        self.crc_value
    }

    /// 对**展开后**的原始数据做 CRC-32 校验，与原生 `simg2img` 产物的校验语义一致。
    ///
    /// - 无 CRC chunk → 直接返回 `Ok(())`（无需校验）；
    /// - 有 CRC chunk 且不匹配 → [`SparseError::CrcMismatch`]。
    ///
    /// 采用流式展开（不额外分配整个镜像缓冲）：逐 chunk 把展开字节喂入 [`Crc32`]。
    pub fn verify_crc(&self) -> Result<(), SparseError> {
        let expected = match self.crc_value {
            Some(v) => v,
            None => return Ok(()),
        };
        let mut crc = Crc32::new();
        let mut buf = [0u8; 4096];
        for chunk in self.chunks() {
            match chunk {
                SparseChunk::Raw(d) => crc.feed(d),
                SparseChunk::Fill { value, bytes } => {
                    fill_buf(&mut buf, value);
                    feed_repeated(&mut crc, &buf, bytes);
                }
                SparseChunk::DontCare(bytes) => {
                    feed_repeated(&mut crc, &[], bytes);
                }
                SparseChunk::Crc(_) => {}
            }
        }
        if crc.finalize() != expected {
            return Err(SparseError::CrcMismatch);
        }
        Ok(())
    }

    /// 把大 sparse 镜像重切为多个 ≤ `max_bytes` 的完整 sparse 分片（对齐 AOSP `sparse_file_resparse`）。
    ///
    /// 返回的每个分片都是**独立可 flash** 的 sparse 字节流：分片头声明该片结束时的绝对块数，
    /// 第二片起在开头用 `DONT_CARE` 跳过已写区域（设备端解析时推进偏移不写 flash），后续
    /// `RAW`/`FILL` 写到正确偏移——与官方 fastboot `Sending sparse N/M` 分片机制一致。
    ///
    /// `max_bytes` 应为设备 `max-download-size`（如 256MB）；分片内 chunk 累积的 packed 字节数
    /// 不超过该值。每片自带独立 CRC-32 chunk（覆盖该片展开数据）。
    pub fn resparse(&self, max_bytes: usize) -> Result<Vec<Vec<u8>>, SparseError> {
        let bs = self.blk_size as u64;
        // 镜像总块数超出 u32 字段（>4G 块）时无法在分片头表示，提前报错
        if self.expanded_size().div_ceil(bs) > u32::MAX as u64 {
            return Err(SparseError::BadHeader);
        }
        let mut pieces: Vec<Vec<u8>> = Vec::new();
        let mut cur: Vec<&ChunkMeta> = Vec::new();
        let mut cur_start_block = 0u64; // 该片起始绝对块号
        let mut cur_end_block = 0u64; // 该片已含块的绝对末尾
        // 当前片的 packed 字节预算：文件头 + 末尾 CRC chunk 头 + 4 字节。
        // 非首片（cur_start_block>0）时，build_piece 会在开头额外写入一个 DONT_CARE
        // 空洞 chunk 头（见 `hole`），必须把它的 CHUNK_HDR_SIZE 计入预算，否则分片可能超出
        // max_download_size 最多 12 字节。旧实现把该开销写在 `!cur.is_empty()` 分支里，使
        // 其恒为 0，属于死代码。
        let mut cur_bytes = piece_budget(cur_start_block);

        for m in &self.chunks {
            if m.ty == CHUNK_CRC32 {
                continue;
            }
            let packed = chunk_packed_len(m);
            // 单 chunk packed 超过 max_bytes 无法细分（RAW 是连续数据），download 会被设备拒绝，
            // 提前报错而不是静默生成超限分片。
            if packed > max_bytes {
                return Err(SparseError::BadChunk);
            }
            let blocks = m.bytes / bs;
            if !cur.is_empty() && cur_bytes + packed > max_bytes {
                pieces.push(build_piece(self.data, &cur, cur_start_block, cur_end_block, self.blk_size)?);
                cur.clear();
                cur_start_block = cur_end_block;
                cur_bytes = piece_budget(cur_start_block);
            }
            cur.push(m);
            cur_bytes += packed;
            cur_end_block += blocks;
        }
        if !cur.is_empty() {
            pieces.push(build_piece(self.data, &cur, cur_start_block, cur_end_block, self.blk_size)?);
        }
        if pieces.is_empty() {
            // 空镜像（只有 CRC chunk）：生成一个空分片（无数据）
            pieces.push(build_piece(self.data, &[], 0, 0, self.blk_size)?);
        }
        Ok(pieces)
    }

    /// 将原始镜像 `raw` 编码为 sparse 格式，追加写入 `out`。
    ///
    /// 编码策略（与 AOSP `make_sparse` 一致）：
    /// - 块内全零 → `DONT_CARE`（不写数据）；
    /// - 块内每 4 字节均为同一值 → `FILL`（仅写 4 字节填充值）；
    /// - 其余 → `RAW`（写真实数据）。
    ///
    /// `block_size` 必须是 2 的幂（通常 4096）；`raw` 长度不必对齐，尾部不足一块会按 `RAW`
    /// 写出实际字节（该块 `chunk_sz` 仍记为 1 块，保持自洽）。生成的 sparse 自带正确 CRC-32 chunk。
    #[allow(dead_code)] // 反向生成 API：由 format/flashall 等上层按需把 raw 镜像封装为 sparse
    pub fn write(raw: &[u8], block_size: u32, out: &mut Vec<u8>) -> Result<(), SparseError> {
        if block_size == 0 || !block_size.is_power_of_two() {
            return Err(SparseError::BadBlockSize(block_size));
        }
        let bs = block_size as usize;
        if !bs.is_multiple_of(4) {
            return Err(SparseError::BadBlockSize(block_size));
        }

        // 预扫描：统计块数（用于文件头 total_chunks），分类逻辑与下方写入保持一致。
        let num_blocks = raw.len().div_ceil(bs);
        // 分区块数超出 sparse 文件头 u32 字段（>4G 块）时无法表示，提前报错
        if num_blocks > u32::MAX as usize {
            return Err(SparseError::BadHeader);
        }
        let total_chunks = num_blocks + 1; // +1 为末尾 CRC32 chunk
        let total_blks = num_blocks as u32;

        // ---- 文件头 ----
        out.extend_from_slice(&SPARSE_MAGIC.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // major
        out.extend_from_slice(&0u16.to_le_bytes()); // minor
        out.extend_from_slice(&FILE_HDR_SIZE.to_le_bytes());
        out.extend_from_slice(&CHUNK_HDR_SIZE.to_le_bytes());
        out.extend_from_slice(&block_size.to_le_bytes());
        out.extend_from_slice(&total_blks.to_le_bytes());
        out.extend_from_slice(&(total_chunks as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // image checksum (unused)

        let mut crc = Crc32::new();
        let mut buf = [0u8; 4096];
        let mut offset = 0usize;
        while offset < raw.len() {
            let end = (offset + bs).min(raw.len());
            // 尾部不足一块：补零到整块，保证输出可重解析且展开数据自洽
            // （每轮迭代恰好一个块，chunk_sz 恒为 1）。
            // 用循环体内局部 `full` 承接尾部块的补零缓冲，避免跨轮覆盖触发 unused_assignments。
            let mut full = raw[offset..end].to_vec();
            let block_ref: &[u8] = if end - offset == bs {
                &raw[offset..end]
            } else {
                full.resize(bs, 0);
                &full
            };
            match classify(block_ref) {
                Class::Zero => {
                    write_chunk_header(out, CHUNK_DONT_CARE, 1, 0);
                    feed_repeated(&mut crc, &[], block_ref.len() as u64);
                }
                Class::Fill(value) => {
                    write_chunk_header(out, CHUNK_FILL, 1, 4);
                    out.extend_from_slice(&value.to_le_bytes());
                    fill_buf(&mut buf, value);
                    feed_repeated(&mut crc, &buf, block_ref.len() as u64);
                }
                Class::Raw => {
                    write_chunk_header(out, CHUNK_RAW, 1, block_ref.len() as u32);
                    out.extend_from_slice(block_ref);
                    crc.feed(block_ref);
                }
            }
            offset = end;
        }

        // ---- 末尾 CRC32 chunk ----
        write_chunk_header(out, CHUNK_CRC32, 0, 4);
        out.extend_from_slice(&crc.finalize().to_le_bytes());
        Ok(())
    }

    /// 把「结构前缀 + 其余全零」编码为覆盖整个分区的 sparse，追加写入 `out`。
    ///
    /// 与 [`Self::write`] 的区别：`prefix` 只含文件系统/布局的结构块（占用**结构区**大小的内存，
    /// 而非整个分区），`prefix` 之后一直到 `total_size` 的块一律按全零 `DONT_CARE` 处理。
    /// 这样 format 等场景无需在内存中展开整块分区镜像，同时生成的 sparse `expanded_size()`
    /// 恰为 `total_size`，刷写时可对 DONT_CARE 区域以零推进写入偏移。
    ///
    /// 要求：`prefix.len()` 必须是 `block_size` 的整数倍，且 `total_size >= prefix.len()`。
    /// 生成的 sparse 自带正确 CRC-32 chunk（覆盖整个分区展开后的数据）。
    ///
    /// `allow_dont_care`：是否允许用 `CHUNK_DONT_CARE` 表示全零块。
    /// - `true`：零块写为 DONT_CARE（设备端跳过，不产生写入流量），适合通用 AOSP fastboot。
    /// - `false`：零块改为 `CHUNK_FILL`（值 0，4 字节载荷）—— 部分设备（本机 MediaTek LK /
    ///   fastbootd）的 fastboot 实现**拒绝 DONT_CARE**（`Bogus chunk size for chunk type Dont
    ///   Care`），FILL-0 写入零，语义等价且被所有实现接受。format 场景用 `false`。
    pub fn write_partition_sparse(
        prefix: &[u8],
        block_size: u32,
        total_size: u64,
        out: &mut Vec<u8>,
        allow_dont_care: bool,
    ) -> Result<(), SparseError> {
        let bs = block_size as usize;
        if block_size == 0 || !block_size.is_power_of_two() || !bs.is_multiple_of(4) {
            return Err(SparseError::BadBlockSize(block_size));
        }
        if !prefix.len().is_multiple_of(bs) {
            return Err(SparseError::BadHeader);
        }
        let prefix_blocks = (prefix.len() / bs) as u32;
        let total_blocks_u64 = total_size.div_ceil(block_size as u64);
        // 分区块数超出 sparse 文件头 u32 字段（>4G 块，如 16TB@4K）时无法表示，提前报错
        if total_blocks_u64 > u32::MAX as u64 {
            return Err(SparseError::BadHeader);
        }
        let total_blocks = total_blocks_u64 as u32;
        if prefix_blocks > total_blocks {
            return Err(SparseError::BadHeader);
        }
        let zero_blocks = total_blocks - prefix_blocks;

        // zero 块展开后的 CRC 参与方式（FILL/DONT_CARE 都是既定内容，CRC 都需覆盖）
        // 注意：当有零块时，chunk 数多 1（不论用 DONT_CARE 还是 FILL）。
        // ---- 文件头 ----
        // chunk 数 = prefix 内每块 1 个（含 DONT_CARE/FILL/RAW）+ 剩余零合并 1 个（若 >0）+ 末尾 CRC32
        let total_chunks = prefix_blocks + if zero_blocks > 0 { 1 } else { 0 } + 1;
        out.extend_from_slice(&SPARSE_MAGIC.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&FILE_HDR_SIZE.to_le_bytes());
        out.extend_from_slice(&CHUNK_HDR_SIZE.to_le_bytes());
        out.extend_from_slice(&block_size.to_le_bytes());
        out.extend_from_slice(&total_blocks.to_le_bytes());
        out.extend_from_slice(&total_chunks.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // image checksum (unused)

        let mut crc = Crc32::new();
        let mut fbuf = [0u8; 4096];

        // prefix 内逐块分类写出
        for bi in 0..prefix_blocks as usize {
            let block = &prefix[bi * bs..bi * bs + bs];
            match classify(block) {
                Class::Zero => {
                    if allow_dont_care {
                        write_chunk_header(out, CHUNK_DONT_CARE, 1, 0);
                        feed_repeated(&mut crc, &[], bs as u64);
                    } else {
                        // 不支持 DONT_CARE 的设备：用 FILL(0) 写零，语义等价且被接受
                        write_chunk_header(out, CHUNK_FILL, 1, 4);
                        out.extend_from_slice(&0u32.to_le_bytes());
                        fill_buf(&mut fbuf, 0);
                        feed_repeated(&mut crc, &fbuf, bs as u64);
                    }
                }
                Class::Fill(value) => {
                    write_chunk_header(out, CHUNK_FILL, 1, 4);
                    out.extend_from_slice(&value.to_le_bytes());
                    fill_buf(&mut fbuf, value);
                    feed_repeated(&mut crc, &fbuf, bs as u64);
                }
                Class::Raw => {
                    write_chunk_header(out, CHUNK_RAW, 1, bs as u32);
                    out.extend_from_slice(block);
                    crc.feed(block);
                }
            }
        }

        // 剩余全零区域：合并为一个 chunk（DONT_CARE 或 FILL(0)，依 allow_dont_care）
        if zero_blocks > 0 {
            let bytes = zero_blocks as u64 * block_size as u64;
            if allow_dont_care {
                write_chunk_header(out, CHUNK_DONT_CARE, zero_blocks, 0);
                feed_repeated(&mut crc, &[], bytes);
            } else {
                write_chunk_header(out, CHUNK_FILL, zero_blocks, 4);
                out.extend_from_slice(&0u32.to_le_bytes());
                fill_buf(&mut fbuf, 0);
                feed_repeated(&mut crc, &fbuf, bytes);
            }
        }

        // ---- 末尾 CRC32 chunk ----
        write_chunk_header(out, CHUNK_CRC32, 0, 4);
        out.extend_from_slice(&crc.finalize().to_le_bytes());
        Ok(())
    }
}

// ==================== 内部辅助 ====================

/// 块的类别（用于 `write` 的分类与压缩决策）。
enum Class {
    /// 全零
    Zero,
    /// 每 4 字节均匀填充（携带 4 字节值）
    Fill(u32),
    /// 含真实数据
    Raw,
}

/// 判断一个块属于 [`Class`] 的哪一种（全零 / 均匀填充 / 原始）。
fn classify(block: &[u8]) -> Class {
    debug_assert!(block.len().is_multiple_of(4));
    if block.iter().all(|&b| b == 0) {
        return Class::Zero;
    }
    let w0 = [block[0], block[1], block[2], block[3]];
    let mut i = 4;
    while i < block.len() {
        if block[i..i + 4] != w0[..] {
            return Class::Raw;
        }
        i += 4;
    }
    Class::Fill(u32::from_le_bytes(w0))
}

/// 写一个 chunk 头（type / reserved / chunk_sz / total_sz）。
/// `extra` 为该 chunk 头之后的数据字节数（RAW 为真实数据长度，FILL/CRC32 为 4，DONT_CARE 为 0），
/// 必须与随后实际写入的字节数一致，否则解析端按 `total_sz` 定位下一个 chunk 会错位。
///
/// AOSP `chunk_header` 为 12 字节：`chunk_type(u16) + reserved1(u16) + chunk_sz(u32) + total_sz(u32)`，
/// 故在 `chunk_type` 之后必须补 2 字节 `reserved1`，否则字段错位导致无法被 [`SparseImage::parse`] 重解析。
fn write_chunk_header(out: &mut Vec<u8>, ty: u16, chunk_sz: u32, extra: u32) {
    let total_sz = CHUNK_HDR_SIZE as u32 + extra;
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved1
    out.extend_from_slice(&chunk_sz.to_le_bytes());
    out.extend_from_slice(&total_sz.to_le_bytes());
}

/// chunk 在 sparse 格式下的 packed 字节数（头 + 数据）。
fn chunk_packed_len(m: &ChunkMeta) -> usize {
    match m.ty {
        CHUNK_RAW => CHUNK_HDR_SIZE as usize + m.len,
        CHUNK_FILL => CHUNK_HDR_SIZE as usize + 4,
        CHUNK_DONT_CARE => CHUNK_HDR_SIZE as usize,
        _ => CHUNK_HDR_SIZE as usize,
    }
}

/// 计算单片 sparse 的初始 packed 字节预算。
///
/// 预算包含：文件头（`FILE_HDR_SIZE`）+ 末尾 CRC32 chunk 头（`CHUNK_HDR_SIZE`）+ 4 字节 CRC
/// 校验值。当该片非首片（`start_block > 0`）时，`build_piece` 会在开头额外写入一个 DONT_CARE
/// 空洞 chunk 头，因此还需预留一个 `CHUNK_HDR_SIZE`。
fn piece_budget(start_block: u64) -> usize {
    let mut b = FILE_HDR_SIZE as usize + CHUNK_HDR_SIZE as usize + 4;
    if start_block > 0 {
        b += CHUNK_HDR_SIZE as usize;
    }
    b
}

/// 组装一个 sparse 分片：文件头 + 起始空洞 DONT_CARE（若非首片）+ 数据 chunk + CRC32 chunk。
///
/// `start_block` 为该片在原始镜像中的起始绝对块号（非首片时 >0，先写一个 DONT_CARE 跳过）；
/// `end_block` 为该片结束的绝对块号，写入文件头 `total_blks`（设备端据此校验写满）。
fn build_piece(
    data: &[u8],
    chunks: &[&ChunkMeta],
    start_block: u64,
    end_block: u64,
    block_size: u32,
) -> Result<Vec<u8>, SparseError> {
    let bs = block_size as u64;
    let hole = if start_block > 0 { 1 } else { 0 };
    let total_chunks = hole + chunks.len() + 1; // +1 CRC

    let mut out = Vec::new();
    out.extend_from_slice(&SPARSE_MAGIC.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // major
    out.extend_from_slice(&0u16.to_le_bytes()); // minor
    out.extend_from_slice(&FILE_HDR_SIZE.to_le_bytes());
    out.extend_from_slice(&CHUNK_HDR_SIZE.to_le_bytes());
    out.extend_from_slice(&block_size.to_le_bytes());
    out.extend_from_slice(&(end_block as u32).to_le_bytes());
    out.extend_from_slice(&(total_chunks as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // checksum

    let mut crc = Crc32::new();
    let mut fbuf = [0u8; 4096];

    // 起始空洞：DONT_CARE 跳过 [0, start_block)
    if hole > 0 {
        let bytes = start_block * bs;
        write_chunk_header(&mut out, CHUNK_DONT_CARE, start_block as u32, 0);
        feed_repeated(&mut crc, &[], bytes);
    }

    for m in chunks {
        let blocks = (m.bytes / bs) as u32;
        match m.ty {
            CHUNK_RAW => {
                write_chunk_header(&mut out, CHUNK_RAW, blocks, m.len as u32);
                let chunk_data = &data[m.offset..m.offset + m.len];
                out.extend_from_slice(chunk_data);
                crc.feed(chunk_data);
            }
            CHUNK_FILL => {
                write_chunk_header(&mut out, CHUNK_FILL, blocks, 4);
                out.extend_from_slice(&m.value.to_le_bytes());
                fill_buf(&mut fbuf, m.value);
                feed_repeated(&mut crc, &fbuf, m.bytes);
            }
            CHUNK_DONT_CARE => {
                write_chunk_header(&mut out, CHUNK_DONT_CARE, blocks, 0);
                feed_repeated(&mut crc, &[], m.bytes);
            }
            _ => {}
        }
    }

    // 末尾 CRC32 chunk
    write_chunk_header(&mut out, CHUNK_CRC32, 0, 4);
    out.extend_from_slice(&crc.finalize().to_le_bytes());
    Ok(out)
}

/// 用 4 字节 `value` 填满 `buf`（按小端字重复）。
fn fill_buf(buf: &mut [u8], value: u32) {
    let w = value.to_le_bytes();
    let mut i = 0;
    while i + 4 <= buf.len() {
        buf[i..i + 4].copy_from_slice(&w);
        i += 4;
    }
}

/// 把 `src` 重复喂给 `crc` 共 `total` 字节（用于 FILL / DONT_CARE 的展开字节）。
/// `src` 为空时表示喂零。
fn feed_repeated(crc: &mut Crc32, src: &[u8], total: u64) {
    if src.is_empty() {
        let zeros = [0u8; 4096];
        let mut remaining = total;
        while remaining > 0 {
            let n = remaining.min(zeros.len() as u64) as usize;
            crc.feed(&zeros[..n]);
            remaining -= n as u64;
        }
        return;
    }
    let mut remaining = total;
    while remaining > 0 {
        let n = remaining.min(src.len() as u64) as usize;
        crc.feed(&src[..n]);
        remaining -= n as u64;
    }
}

/// 解析失败原因。
#[derive(Debug)]
pub enum SparseError {
    /// 不是 sparse 镜像（magic 不匹配），应按原始镜像处理
    NotSparse,
    UnsupportedVersion(u16),
    BadHeader,
    BadBlockSize(u32),
    Truncated,
    BadChunk,
    UnknownChunkType(u16),
    /// CRC-32 校验失败（镜像可能损坏）
    CrcMismatch,
}

impl std::fmt::Display for SparseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SparseError::NotSparse => write!(f, "不是 sparse 镜像"),
            SparseError::UnsupportedVersion(v) => write!(f, "不支持的 sparse 版本 {v}"),
            SparseError::BadHeader => write!(f, "sparse 文件头非法"),
            SparseError::BadBlockSize(b) => write!(f, "sparse 块大小非法: {b}"),
            SparseError::Truncated => write!(f, "sparse 镜像截断"),
            SparseError::BadChunk => write!(f, "sparse chunk 结构非法"),
            SparseError::UnknownChunkType(t) => write!(f, "未知 sparse chunk 类型 {t:#06x}"),
            SparseError::CrcMismatch => write!(f, "sparse 镜像 CRC-32 校验失败（镜像可能损坏）"),
        }
    }
}

impl std::error::Error for SparseError {}

// ==================== CRC-32（IEEE 802.3 / zlib） ====================

/// 标准 CRC-32（反射表算法，多项式 0xEDB88320，初始 0xFFFFFFFF，结果异或 0xFFFFFFFF），
/// 与 Android sparse 的 CRC32 chunk 完全一致。
pub struct Crc32 {
    state: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub fn new() -> Self {
        Crc32 { state: 0xFFFF_FFFF }
    }

    ///  feeding 任意字节序列（AOSP 对展开后的原始数据做 CRC）。
    pub fn feed(&mut self, mut data: &[u8]) {
        let mut crc = self.state;
        while !data.is_empty() {
            // 逐字节查表（小表、L1 友好；无需按 4/8 字节展开）。
            let b = data[0];
            crc = (crc >> 8) ^ CRC_TABLE[((crc ^ b as u32) & 0xFF) as usize];
            data = &data[1..];
        }
        self.state = crc;
    }

    /// 完成校验：异或输出掩码。
    pub fn finalize(self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }
}

/// 编译期生成 CRC-32 查表（零运行时开销）。
const fn build_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC_TABLE: [u32; 256] = build_crc_table();

// ==================== 字节读取辅助 ====================

#[inline]
fn rd_u16(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(d[off..off + 2].try_into().unwrap())
}

#[inline]
fn rd_u32(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(d[off..off + 4].try_into().unwrap())
}

// ==================== 测试 ====================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_zero_and_raw() {
        // 构造：16KiB 非均匀数据 + 16KiB 全零 + 16KiB 均匀填充 + 8KiB 尾部（不足一块，部分填充）。
        let mut raw: Vec<u8> = Vec::new();
        for i in 0..4096u32 {
            raw.extend_from_slice(&i.to_le_bytes());
        }
        raw.resize(raw.len() + 16384, 0); // 全零
        let fill = vec![0xABu8; 16384]; // 均匀填充
        raw.extend_from_slice(&fill);
        let tail = vec![0x12u8; 8192]; // 尾部（不足两块，但按块对齐：8192 = 2*4096）
        raw.extend_from_slice(&tail);

        let mut out = Vec::new();
        SparseImage::write(&raw, 4096, &mut out).unwrap();
        let img = SparseImage::parse(&out).unwrap();
        assert_eq!(img.expanded_size(), raw.len() as u64);

        // 展开并比对
        let mut expanded = Vec::new();
        for c in img.chunks() {
            match c {
                SparseChunk::Raw(d) => expanded.extend_from_slice(d),
                SparseChunk::Fill { value, bytes } => {
                    let w = value.to_le_bytes();
                    let mut n = bytes;
                    while n > 0 {
                        expanded.extend_from_slice(&w);
                        n -= 4;
                    }
                }
                SparseChunk::DontCare(bytes) => {
                    expanded.resize(expanded.len() + bytes as usize, 0)
                }
                SparseChunk::Crc(_) => {}
            }
        }
        assert_eq!(expanded, raw);
        // CRC 自洽
        img.verify_crc().unwrap();
    }

    #[test]
    fn crc_matches_known_vector() {
        // CRC-32("123456789") = 0xCBF43926（标准校验向量）。
        let mut crc = Crc32::new();
        crc.feed(b"123456789");
        assert_eq!(crc.finalize(), 0xCBF4_3926);
    }

    #[test]
    fn rejects_non_sparse() {
        assert!(matches!(
            SparseImage::parse(b"not a sparse image at all, just some bytes"),
            Err(SparseError::NotSparse)
        ));
    }

    #[test]
    fn structure_only_no_dontcare_tail() {
        // format 提速场景：total_size = prefix.len() 时不生成 DONT_CARE 尾，
        // sparse 只含结构块（expanded_size == prefix.len()，不含整个分区）。
        let mut raw = Vec::new();
        for i in 0..64u32 {
            raw.extend_from_slice(&i.to_le_bytes()); // 非零结构块（RAW）
        }
        raw.resize(4096 * 8, 0); // 8 块：前 1 块非零 RAW，其余全零 DONT_CARE
        let mut out = Vec::new();
        // 只写结构：total_size = raw.len()，不覆盖"虚拟分区"剩余
        SparseImage::write_partition_sparse(&raw, 4096, raw.len() as u64, &mut out, true).unwrap();
        let img = SparseImage::parse(&out).unwrap();
        assert_eq!(img.expanded_size(), raw.len() as u64);
        img.verify_crc().unwrap();

        // 展开内容与 raw 一致（DONT_CARE 区域为展开后的零）
        let mut expanded = Vec::new();
        for c in img.chunks() {
            match c {
                SparseChunk::Raw(d) => expanded.extend_from_slice(d),
                SparseChunk::DontCare(b) => expanded.resize(expanded.len() + b as usize, 0),
                SparseChunk::Fill { value, bytes } => {
                    let w = value.to_le_bytes();
                    let mut n = bytes;
                    while n > 0 {
                        expanded.extend_from_slice(&w);
                        n -= 4;
                    }
                }
                SparseChunk::Crc(_) => {}
            }
        }
        assert_eq!(expanded, raw);

        // 对照：覆盖整个分区的版本（total_size 更大）应多出 DONT_CARE 尾
        let mut full = Vec::new();
        SparseImage::write_partition_sparse(&raw, 4096, 4096 * 16, &mut full, true).unwrap();
        let full_img = SparseImage::parse(&full).unwrap();
        assert_eq!(full_img.expanded_size(), 4096 * 16);
        full_img.verify_crc().unwrap();
    }

    #[test]
    fn write_partition_sparse_no_dont_care() {
        // 部分设备（本机 MediaTek LK/fastbootd）拒绝 DONT_CARE 块
        // （"Bogus chunk size for chunk type Dont Care"）。allow_dont_care=false 时
        // 全零块必须改为 FILL(0)，生成的 sparse 不含任何 DONT_CARE chunk。
        let mut raw = Vec::new();
        for i in 0..8u32 {
            if i == 0 {
                for j in 0..1024u32 {
                    raw.extend_from_slice(&(i * 1024 + j).to_le_bytes());
                }
            } else {
                raw.resize(raw.len() + 4096, 0); // 全零块
            }
        }
        let mut out = Vec::new();
        SparseImage::write_partition_sparse(&raw, 4096, raw.len() as u64, &mut out, false).unwrap();
        let img = SparseImage::parse(&out).unwrap();
        // 必须没有任何 DONT_CARE chunk
        for c in img.chunks() {
            assert!(!matches!(c, SparseChunk::DontCare(_)));
        }
        // 展开内容与原数据一致（FILL(0) 写零 == 原零块内容）
        let mut expanded = Vec::new();
        for c in img.chunks() {
            match c {
                SparseChunk::Raw(d) => expanded.extend_from_slice(d),
                SparseChunk::Fill { value, bytes } => {
                    let w = value.to_le_bytes();
                    let mut n = bytes;
                    while n > 0 {
                        expanded.extend_from_slice(&w);
                        n -= 4;
                    }
                }
                SparseChunk::DontCare(_) => panic!("不应出现 DONT_CARE"),
                SparseChunk::Crc(_) => {}
            }
        }
        assert_eq!(expanded, raw);
        img.verify_crc().unwrap();
    }

    #[test]
    fn resparse_pieces_consistent() {
        // 构造 64 块数据：交替非零 RAW 段与全零段（含 FILL），强制 resparse 分片
        let mut raw = Vec::new();
        for i in 0..64u32 {
            // 每块：前 16 块非零（RAW），中间全零，后 16 块均匀填充
            if i < 16 {
                for j in 0..1024u32 {
                    raw.extend_from_slice(&(i * 1024 + j).to_le_bytes());
                }
            } else if i >= 48 {
                raw.extend_from_slice(&vec![0xCDu8; 4096]);
            } else {
                raw.resize(raw.len() + 4096, 0);
            }
        }
        let mut out = Vec::new();
        SparseImage::write(&raw, 4096, &mut out).unwrap();
        let img = SparseImage::parse(&out).unwrap();
        assert_eq!(img.expanded_size(), raw.len() as u64);

        // 用很小的 max_bytes 强制切成多片（64 块 262KB 展开 / 48KB 预算 → 至少 2 片）
        let pieces = img.resparse(48 * 1024).unwrap();
        assert!(pieces.len() >= 2, "期望至少 2 片，实际 {}", pieces.len());

        // 每片都是可解析的独立 sparse
        for (i, piece) in pieces.iter().enumerate() {
            let pimg = SparseImage::parse(piece)
                .unwrap_or_else(|e| panic!("分片 {} 解析失败: {e}", i + 1));
            pimg.verify_crc()
                .unwrap_or_else(|e| panic!("分片 {} CRC 校验失败: {e}", i + 1));
            // 每片 packed 大小不超过预算（允许略超：单 chunk 超过 max 时无法再切）
            assert!(
                piece.len() <= 48 * 1024 + 4096,
                "分片 {} 过大: {}",
                i + 1,
                piece.len()
            );
        }

        // 模拟设备端行为：逐片解析 sparse 并写入分区（DONT_CARE 空洞跳过不写、RAW/FILL 写绝对偏移）
        let mut partition = vec![0u8; raw.len()];
        for piece in &pieces {
            let pimg = SparseImage::parse(piece).unwrap();
            let mut off = 0usize;
            for c in pimg.chunks() {
                match c {
                    SparseChunk::Raw(d) => {
                        partition[off..off + d.len()].copy_from_slice(d);
                        off += d.len();
                    }
                    SparseChunk::DontCare(b) => {
                        off += b as usize; // 空洞：跳过，不写
                    }
                    SparseChunk::Fill { value, bytes } => {
                        let w = value.to_le_bytes();
                        let mut n = bytes;
                        let mut pos = off;
                        while n > 0 {
                            partition[pos..pos + 4].copy_from_slice(&w);
                            pos += 4;
                            n -= 4;
                        }
                        off += bytes as usize;
                    }
                    SparseChunk::Crc(_) => {}
                }
            }
        }
        assert_eq!(partition, raw);
    }
}
