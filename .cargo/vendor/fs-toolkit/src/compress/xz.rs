//! 纯 Rust xz 容器解析 + LZMA2 解压，零外部依赖。
//!
//! xz 流：12 字节流头 → 若干 Block → Index → 12 字节流尾。
//! Block 头含过滤器链，boot ramdisk 只用 LZMA2（filter id 0x21）。
//! LZMA2 chunk：0x00 结束；0x01/0x02 未压缩块；0x80..=0xFF LZMA 压缩块。
//!
//! 当前实现：完整解析 xz 容器与 LZMA2 未压缩块；LZMA 压缩块由
//! [`lzma2_lzma_chunk`] 解码（见同文件 LZMA 解码器）。

use crate::error::{Error, Result};

const STREAM_MAGIC: &[u8; 6] = &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
#[allow(dead_code)] // 预留：流尾校验（当前解析在 Index 处停止，未读 footer）
const FOOTER_MAGIC: &[u8; 2] = b"YZ";

/// 解压 xz 流，返回拼接后的全部 block 数据。
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 24 {
        return Err(Error::msg("xz: 数据过短"));
    }
    if &data[0..6] != STREAM_MAGIC {
        return Err(Error::msg("xz: 流头 magic 错误"));
    }
    // 流标志 CRC 校验（flags 2 字节的 CRC32）
    let flags = &data[6..8];
    let want_flag_crc = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let mut fc = crate::image::sparse::Crc32::new();
    fc.feed(flags);
    if fc.finalize() != want_flag_crc {
        return Err(Error::msg("xz: 流头标志 CRC 错误"));
    }
    let check_type = flags[1] & 0x0F;

    let mut pos = 12usize;
    let mut out = Vec::new();
    // 逐 block 解析，直到遇到 Index（首字节 0x00）。
    while pos < data.len() {
        if data[pos] == 0x00 {
            break; // Index 开始
        }
        let (filters, hdr_end) = parse_block_header(data, pos)?;
        pos = hdr_end;

        let mut dict_size = 1u32 << 23; // 默认 8 MiB；由 LZMA2 props 覆盖
        for f in &filters {
            if f.id == 0x21 {
                dict_size = lzma2_dict_size(f.props.first().copied().unwrap_or(22));
            } else {
                return Err(Error::msg(format!("xz: 不支持的过滤器 id 0x{:X}", f.id)));
            }
        }
        if filters.is_empty() {
            return Err(Error::msg("xz: block 无过滤器"));
        }

        // 压缩数据直到 padding/check；由 block header 中的 size 字段或 Index 决定边界。
        // xz 未压缩块 simplest path：逐 LZMA2 chunk 解析直到 0x00 结束标记。
        let (decoded, consumed) = lzma2_decompress(&data[pos..], dict_size)?;
        out.extend_from_slice(&decoded);
        pos += consumed;

        // block padding 到 4 字节对齐 + check 字段
        pos = align4(pos);
        pos += check_size(check_type);
        if pos > data.len() {
            return Err(Error::msg("xz: block 越界"));
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct Filter {
    id: u32,
    props: Vec<u8>,
}

/// 解析 Block Header，返回 (过滤器列表, 头结束偏移)。
fn parse_block_header(data: &[u8], pos: usize) -> Result<(Vec<Filter>, usize)> {
    let hsize = ((data[pos] as usize) + 1) * 4;
    if pos + hsize > data.len() {
        return Err(Error::msg("xz: block header 越界"));
    }
    let hdr = &data[pos..pos + hsize];
    let flags = hdr[1];
    let nfilters = (flags & 0x03) as usize + 1;
    let mut p = 2usize;
    // 可选 size 字段（本实现不使用，跳过）
    if flags & 0x40 != 0 {
        p = skip_varint(hdr, p)?;
    }
    if flags & 0x80 != 0 {
        p = skip_varint(hdr, p)?;
    }
    let mut filters = Vec::with_capacity(nfilters);
    for _ in 0..nfilters {
        let (id, np) = read_varint(hdr, p)?;
        p = np;
        let (psize, np2) = read_varint(hdr, p)?;
        p = np2;
        let end = p + psize as usize;
        if end > hsize - 4 {
            return Err(Error::msg("xz: filter props 越界"));
        }
        filters.push(Filter { id, props: hdr[p..end].to_vec() });
        p = end;
    }
    // 头部末尾 4 字节 CRC32 之前是 padding（本实现不校验 header CRC）。
    Ok((filters, pos + hsize))
}

fn read_varint(data: &[u8], mut p: usize) -> Result<(u32, usize)> {
    let mut v = 0u32;
    let mut shift = 0;
    loop {
        let b = *data.get(p).ok_or_else(|| Error::msg("xz: varint 截断"))?;
        p += 1;
        v |= ((b & 0x7F) as u32) << shift;
        if b & 0x80 == 0 {
            return Ok((v, p));
        }
        shift += 7;
        if shift >= 28 {
            return Err(Error::msg("xz: varint 溢出"));
        }
    }
}

fn skip_varint(data: &[u8], p: usize) -> Result<usize> {
    Ok(read_varint(data, p)?.1)
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn check_size(check_type: u8) -> usize {
    match check_type {
        0x00 => 0,
        0x01 => 4, // CRC32
        0x04 => 8, // CRC64
        0x0A => 32, // SHA256
        _ => 0,
    }
}

/// LZMA2 props 字节 → 字典大小。
fn lzma2_dict_size(prop: u8) -> u32 {
    if prop >= 40 {
        return 0xFFFF_FFFF;
    }
    (2 | (prop & 1) as u32) << (prop / 2 + 11)
}

/// 解码 LZMA2 数据（到 0x00 结束标记），返回 (输出, 消耗字节数)。
///
/// LZMA2 chunk 语义（AOSP/xz 规范）：
/// - 0x00：结束；0x01：未压缩块；0x02：未压缩块 + 字典重置；
/// - 0x80..=0xFF：LZMA 压缩块，其中 `(ctrl >> 5) & 3` 为 reset 模式：
///   0=延续、1=重置状态、2=重置状态+属性、3=再重置字典。
///
/// 概率状态跨 chunk 延续（除非重置）；字典重置在本实现中不清空历史输出，
/// 因为编码器在重置后不会生成指向重置前数据的 match，保留历史不影响正确性。
fn lzma2_decompress(data: &[u8], _dict_size: u32) -> Result<(Vec<u8>, usize)> {
    use crate::compress::lzma::LzmaState;

    let mut pos = 0usize;
    let mut out = Vec::new();
    // 默认属性 lc=3 lp=0 pb=2；首个压缩块通常带 props reset 覆盖它。
    let mut state = LzmaState::new(3, 0, 2)?;

    loop {
        let ctrl = *data.get(pos).ok_or_else(|| Error::msg("xz: LZMA2 数据缺结束标记"))?;
        pos += 1;
        if ctrl == 0x00 {
            break;
        }
        if ctrl == 0x01 || ctrl == 0x02 {
            // 未压缩块：2 字节大端 (size-1)
            let n = u16::from_be_bytes(
                data.get(pos..pos + 2)
                    .ok_or_else(|| Error::msg("xz: LZMA2 未压缩块长度截断"))?
                    .try_into().unwrap(),
            ) as usize + 1;
            pos += 2;
            let end = pos.checked_add(n).ok_or_else(|| Error::msg("xz: 长度溢出"))?;
            if end > data.len() {
                return Err(Error::msg("xz: LZMA2 未压缩块越界"));
            }
            out.extend_from_slice(&data[pos..end]);
            pos = end;
            continue;
        }
        if ctrl < 0x80 {
            return Err(Error::msg(format!("xz: 非法 LZMA2 控制字节 0x{ctrl:02X}")));
        }

        let reset_mode = (ctrl >> 5) & 0x3;
        let size_lo = u16::from_be_bytes(
            data.get(pos..pos + 2)
                .ok_or_else(|| Error::msg("xz: LZMA2 大小字段截断"))?
                .try_into().unwrap(),
        ) as usize;
        // unpacked_size = ((ctrl & 0x1F) << 16 | size_lo) + 1（+1 作用于整个拼接值）。
        let unpacked_size = ((((ctrl & 0x1F) as usize) << 16) | size_lo) + 1;
        pos += 2;

        // 字段顺序（LZMA2 规范）：ctrl → unpacked_size(2) → packed_size(2)
        // → props 字节（仅 reset_mode>=2）→ 压缩数据。
        let csize = u16::from_be_bytes(
            data.get(pos..pos + 2)
                .ok_or_else(|| Error::msg("xz: LZMA2 压缩块长度截断"))?
                .try_into().unwrap(),
        ) as usize + 1;
        pos += 2;

        // reset_mode>=1 重置概率状态；>=2 附带新属性字节（位于 packed_size 之后）。
        if reset_mode >= 1 {
            let (lc, lp, pb) = if reset_mode >= 2 {
                let props = *data.get(pos).ok_or_else(|| Error::msg("xz: LZMA2 props 截断"))? as u32;
                pos += 1;
                if props >= 9 * 5 * 5 {
                    return Err(Error::msg("xz: LZMA2 props 非法"));
                }
                let lc = props % 9;
                let lp = (props / 9) % 5;
                let pb = props / (9 * 5);
                if lc + lp > 4 {
                    return Err(Error::msg(format!("xz: LZMA2 lc+lp 非法 ({lc}+{lp})")));
                }
                (lc, lp, pb)
            } else {
                state.props()
            };
            state.reset(lc, lp, pb)?;
        }

        let cend = pos.checked_add(csize).ok_or_else(|| Error::msg("xz: 长度溢出"))?;
        if cend > data.len() {
            return Err(Error::msg("xz: LZMA2 压缩块越界"));
        }

        let target = out.len().checked_add(unpacked_size)
            .ok_or_else(|| Error::msg("xz: 解压目标长度溢出"))?;
        state.decode(&data[pos..cend], target, &mut out)?;
        pos = cend;
    }
    Ok((out, pos))
}

/// xz 容器压缩（LZMA2 filter + CRC32 check）。供 boot xz ramdisk 重打包使用。
///
/// 输出为单个 Block 的完整 xz 流（stream header → block → index → footer），
/// 任何标准 xz 实现（xz -d / Python lzma / 7z）均可解。
pub fn compress(data: &[u8]) -> Result<Vec<u8>> {
    use crate::compress::lzma::LzmaEncoder;

    // check type 0x01 = CRC32
    let flags: [u8; 2] = [0x00, 0x01];
    let mut out = Vec::with_capacity(data.len() / 2 + 128);

    // --- stream header ---
    out.extend_from_slice(STREAM_MAGIC);
    out.extend_from_slice(&flags);
    out.extend_from_slice(&crc32(&flags).to_le_bytes());

    // --- block header（size 字节 + flags/filter/props + CRC32）---
    let dict_prop: u8 = 22; // 8 MiB 字典
    let mut bh = Vec::with_capacity(8);
    bh.push(0x00); // block flags：1 filter，无 size 字段
    bh.push(0x21); // filter id = LZMA2
    bh.push(0x01); // props size = 1
    bh.push(dict_prop);
    while (bh.len() + 1) % 4 != 0 {
        bh.push(0x00);
    }
    // 总大小 = size 字节(1) + 内容 + CRC32(4)，且必须是 4 的倍数
    let hsize = bh.len() + 1 + 4;
    let mut hdr = Vec::with_capacity(hsize);
    hdr.push((hsize / 4 - 1) as u8);
    hdr.extend_from_slice(&bh);
    hdr.extend_from_slice(&crc32(&hdr.clone()).to_le_bytes());
    out.extend_from_slice(&hdr);

    // --- block data：LZMA2 chunks ---
    let data_start = out.len();
    const CHUNK: usize = 64 << 10;
    let mut first = true;
    let mut prev_byte = 0u8;
    for chunk in data.chunks(CHUNK) {
        let mut enc = LzmaEncoder::new(3, 0, 2)?;
        let packed = enc.compress_block(chunk, prev_byte)?;
        // LZMA2 的 packed_size 字段是 u16（最大 65536）；超限或压不动时回退未压缩块。
        if packed.len() > 0x1_0000 || packed.len() >= chunk.len() {
            let ctrl = if first { 0x01 } else { 0x02 }; // 0x01 兼字典重置
            out.push(ctrl);
            let n = chunk.len() - 1;
            out.extend_from_slice(&(n as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        } else {
            let unpacked_minus1 = chunk.len() - 1;
            // ctrl bit7=1(LZMA)；bit5=state reset；bit6=新 props。
            // 首个 chunk 还需字典重置（reset mode 3 = 0xE0，此时 prev 字节恒视为 0）；
            // 后续 chunk 用 mode 2（0xC0，不重置字典），prev 字节沿用上一 chunk 末字节，
            // 与 liblzma 的历史视图一致——否则 literal context 会错位。
            let reset_bits: u8 = if first { 0x60 } else { 0x40 };
            let ctrl = 0x80u8 | reset_bits | (((unpacked_minus1 >> 16) & 0x1F) as u8);
            out.push(ctrl);
            out.extend_from_slice(&((unpacked_minus1 & 0xFFFF) as u16).to_be_bytes());
            out.extend_from_slice(&((packed.len() - 1) as u16).to_be_bytes());
            out.push(enc.props_byte());
            out.extend_from_slice(&packed);
        }
        first = false;
        prev_byte = chunk[chunk.len() - 1];
    }
    out.push(0x00); // LZMA2 结束标记
    let compressed_len = out.len() - data_start;

    // block padding 到 4 字节对齐（不计入 unpadded size）
    while out.len() % 4 != 0 {
        out.push(0x00);
    }
    // check：CRC32(原始数据)
    out.extend_from_slice(&crc32(data).to_le_bytes());

    // index 记录的 Unpadded_Size = block header + 压缩数据 + check（不含 padding）
    let unpadded_block_len = hsize + compressed_len + 4;

    // --- index ---
    let index_start = out.len();
    out.push(0x00); // index indicator
    push_varint(&mut out, 1); // 记录数
    push_varint(&mut out, unpadded_block_len as u32);
    push_varint(&mut out, data.len() as u32);
    while out.len() % 4 != 0 {
        out.push(0x00);
    }
    let index_len = out.len() - index_start + 4;
    out.extend_from_slice(&crc32(&out[index_start..]).to_le_bytes());

    // --- footer ---
    // CRC32 覆盖 Backward Size(4) + Stream Flags(2) 共 6 字节（xz spec 5.2.1.2）。
    let backward_size = (index_len / 4 - 1) as u32;
    let mut ftr = Vec::with_capacity(6);
    ftr.extend_from_slice(&backward_size.to_le_bytes());
    ftr.extend_from_slice(&flags);
    out.extend_from_slice(&crc32(&ftr).to_le_bytes());
    out.extend_from_slice(&ftr);
    out.extend_from_slice(b"YZ");
    Ok(out)
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = crate::image::sparse::Crc32::new();
    c.feed(data);
    c.finalize()
}

fn push_varint(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dict_size_table() {
        assert_eq!(lzma2_dict_size(22), 1 << 23);
        assert_eq!(lzma2_dict_size(40), 0xFFFF_FFFF);
    }

    #[test]
    fn lzma2_uncompressed_chunk() {
        // 未压缩块：ctrl=0x01, size-1=4(BE), "abcd", 结束 0x00
        let mut data = vec![0x01];
        data.extend_from_slice(&3u16.to_be_bytes());
        data.extend_from_slice(b"abcd");
        data.push(0x00);
        let (out, used) = lzma2_decompress(&data, 1 << 20).unwrap();
        assert_eq!(out, b"abcd");
        assert_eq!(used, data.len());
    }

    #[test]
    fn xz_container_uncompressed() {
        // 用容器手工构造一个 xz 流（无压缩 LZMA2 块）。
        // 流头：magic + flags(check type=0x01 CRC32) + CRC32(flags)
        let flags: [u8; 2] = [0x00, 0x01];
        let mut fc = crate::image::sparse::Crc32::new();
        fc.feed(&flags);
        let mut stream = Vec::new();
        stream.extend_from_slice(STREAM_MAGIC);
        stream.extend_from_slice(&flags);
        stream.extend_from_slice(&fc.finalize().to_le_bytes());

        // Block header: hsize=12 → 首字节 (12/4-1)=2；flags=0x01（1 filter）；
        // flags=0x00（1 filter）；filter: id=0x21(varint), props_size=1, props=0x16(dict 8MiB)；padding；CRC32 占位。
        let mut bh = vec![0x02, 0x00, 0x21, 0x01, 0x16, 0x00];
        bh.extend_from_slice(&0u32.to_le_bytes()); // header CRC 占位（本实现不校验）
        debug_assert_eq!(bh.len(), 10); // 需要 12
        bh.resize(12, 0);
        stream.extend_from_slice(&bh);

        stream.push(0x01); // LZMA2 未压缩块
        stream.extend_from_slice(&3u16.to_be_bytes());
        stream.extend_from_slice(b"abcd");
        stream.push(0x00); // LZMA2 结束
        // block padding 到 4 + CRC32 check(4)
        while stream.len() % 4 != 0 { stream.push(0); }
        stream.extend_from_slice(&0u32.to_le_bytes());
        // Index + footer 省略解析（本实现在遇到 0x00 即停）

        let out = decompress(&stream).unwrap();
        assert_eq!(out, b"abcd");
    }

    /// Python lzma.compress(..., FORMAT_XZ, CHECK_CRC32, FILTER_LZMA2 preset=6|EXTREME)。
    /// 覆盖真实 LZMA 压缩块（dynamic 概率、match、rep）。
    #[test]
    fn xz_real_lzma2_compressed() {
        let xz: &[u8] = &[
            0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36,
            0x02, 0x00, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3,
            0xe0, 0x03, 0x83, 0x00, 0x38, 0x5d, 0x00, 0x2a, 0x1a, 0x08, 0xa2, 0x03,
            0x25, 0x66, 0xf1, 0x4b, 0x78, 0xc5, 0xa2, 0x05, 0xff, 0x2e, 0xe6, 0xd9,
            0xd2, 0x20, 0x1a, 0xad, 0x34, 0xf8, 0xe2, 0x1d, 0xe8, 0x41, 0x36, 0xfa,
            0xdc, 0x06, 0x69, 0xbb, 0x3c, 0xe4, 0x10, 0x34, 0x27, 0x09, 0xeb, 0xb3,
            0x66, 0xe3, 0xed, 0x37, 0x98, 0xed, 0x92, 0xad, 0xd5, 0x27, 0x3c, 0xc8,
            0x10, 0xc0, 0x00, 0x00, 0xe6, 0x4a, 0x66, 0xb0, 0x00, 0x01, 0x50, 0x84,
            0x07, 0x00, 0x00, 0x00, 0xc1, 0xf2, 0x6a, 0x16, 0x3e, 0x30, 0x0d, 0x8b,
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
        ];
        let expect = b"The quick brown fox jumps over the lazy dog. ".repeat(20);
        let out = decompress(xz).unwrap();
        assert_eq!(out, expect);
    }

    #[test]
    fn xz_compress_roundtrip_short() {
        let data = b"The quick brown fox jumps over the lazy dog. ".repeat(20);
        let xz = compress(&data).unwrap();
        assert_eq!(&xz[0..6], STREAM_MAGIC);
        assert_eq!(&xz[xz.len() - 2..], b"YZ");
        let out = decompress(&xz).unwrap();
        assert_eq!(out, data);
        assert!(xz.len() < data.len(), "重复文本应压缩");
    }

    #[test]
    fn xz_compress_roundtrip_multichunk() {
        // > 64 KiB 触发多 LZMA2 chunk。
        let mut data = Vec::new();
        for i in 0..6000 {
            data.extend_from_slice(format!("line {i}: cpio entry payload text\n").as_bytes());
        }
        let xz = compress(&data).unwrap();
        assert_eq!(decompress(&xz).unwrap(), data);
    }

    #[test]
    fn xz_compress_roundtrip_incompressible() {
        // 高熵数据 → 部分 chunk 回退未压缩块，仍需正确往返。
        let data: Vec<u8> = (0..200_000u64)
            .map(|i| (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8)
            .collect();
        let xz = compress(&data).unwrap();
        assert_eq!(decompress(&xz).unwrap(), data);
    }

    #[test]
    fn xz_compress_empty() {
        let xz = compress(b"").unwrap();
        assert_eq!(&xz[0..6], STREAM_MAGIC);
        assert_eq!(decompress(&xz).unwrap(), b"");
    }

    #[test]
    fn xz_real_lzma2_long_text() {
        let xz: &[u8] = &[
            0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36,
            0x02, 0x00, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3,
            0xe0, 0x0b, 0x21, 0x00, 0x4c, 0x5d, 0x00, 0x26, 0x1b, 0xca, 0x46, 0x67,
            0x5a, 0xf2, 0x77, 0xb8, 0x7d, 0x86, 0xd8, 0x41, 0xdb, 0x05, 0x35, 0xcd,
            0x83, 0xa5, 0x7c, 0x12, 0xa5, 0x05, 0xdb, 0x90, 0xbd, 0x2f, 0x14, 0xd3,
            0x71, 0x72, 0x96, 0xa8, 0x8a, 0x7d, 0x84, 0x56, 0x71, 0x8d, 0x6a, 0x22,
            0x98, 0xab, 0x9e, 0x3d, 0xc3, 0x55, 0xef, 0xcc, 0xa5, 0xc3, 0xdd, 0x76,
            0xd0, 0x2f, 0xcb, 0xa9, 0x9a, 0x11, 0x4b, 0x19, 0x25, 0x59, 0x3c, 0xae,
            0xf4, 0xf9, 0x03, 0x4e, 0xf2, 0x36, 0x3a, 0xf8, 0x28, 0x31, 0x00, 0x00,
            0x7a, 0x60, 0x8b, 0xbb, 0x00, 0x01, 0x64, 0xa2, 0x16, 0x00, 0x00, 0x00,
            0x24, 0x5d, 0xa5, 0x2f, 0x3e, 0x30, 0x0d, 0x8b, 0x02, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x59, 0x5a,
        ];
        let expect = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit.\n".repeat(50);
        let out = decompress(xz).unwrap();
        assert_eq!(out, expect);
    }
}
