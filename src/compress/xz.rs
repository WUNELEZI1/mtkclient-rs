//! 纯 Rust xz 容器解析 + LZMA2 解压，零外部依赖。
//!
//! xz 流：12 字节流头 → 若干 Block → Index → 12 字节流尾。
//! Block 头含过滤器链，boot ramdisk 只用 LZMA2（filter id 0x21）。
//! LZMA2 chunk：0x00 结束；0x01/0x02 未压缩块；0x80..=0xFF LZMA 压缩块。
//!
//! 当前实现：完整解析 xz 容器与 LZMA2 未压缩块；LZMA 压缩块由
//! [`lzma2_lzma_chunk`] 解码（见同文件 LZMA 解码器）。

use crate::compress::{Error, Result};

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
    let mut fc = crate::compress::Crc32::new();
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
        filters.push(Filter {
            id,
            props: hdr[p..end].to_vec(),
        });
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
        0x01 => 4,  // CRC32
        0x04 => 8,  // CRC64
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
        let ctrl = *data
            .get(pos)
            .ok_or_else(|| Error::msg("xz: LZMA2 数据缺结束标记"))?;
        pos += 1;
        if ctrl == 0x00 {
            break;
        }
        if ctrl == 0x01 || ctrl == 0x02 {
            // 未压缩块：2 字节大端 (size-1)
            let n = u16::from_be_bytes(
                data.get(pos..pos + 2)
                    .ok_or_else(|| Error::msg("xz: LZMA2 未压缩块长度截断"))?
                    .try_into()
                    .unwrap(),
            ) as usize
                + 1;
            pos += 2;
            let end = pos
                .checked_add(n)
                .ok_or_else(|| Error::msg("xz: 长度溢出"))?;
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
                .try_into()
                .unwrap(),
        ) as usize;
        // unpacked_size = ((ctrl & 0x1F) << 16 | size_lo) + 1（+1 作用于整个拼接值）。
        let unpacked_size = ((((ctrl & 0x1F) as usize) << 16) | size_lo) + 1;
        pos += 2;

        // 字段顺序（LZMA2 规范）：ctrl → unpacked_size(2) → packed_size(2)
        // → props 字节（仅 reset_mode>=2）→ 压缩数据。
        let csize = u16::from_be_bytes(
            data.get(pos..pos + 2)
                .ok_or_else(|| Error::msg("xz: LZMA2 压缩块长度截断"))?
                .try_into()
                .unwrap(),
        ) as usize
            + 1;
        pos += 2;

        // reset_mode>=1 重置概率状态；>=2 附带新属性字节（位于 packed_size 之后）。
        if reset_mode >= 1 {
            let (lc, lp, pb) = if reset_mode >= 2 {
                let props = *data
                    .get(pos)
                    .ok_or_else(|| Error::msg("xz: LZMA2 props 截断"))?
                    as u32;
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

        let cend = pos
            .checked_add(csize)
            .ok_or_else(|| Error::msg("xz: 长度溢出"))?;
        if cend > data.len() {
            return Err(Error::msg("xz: LZMA2 压缩块越界"));
        }

        let target = out
            .len()
            .checked_add(unpacked_size)
            .ok_or_else(|| Error::msg("xz: 解压目标长度溢出"))?;
        state.decode(&data[pos..cend], target, &mut out)?;
        pos = cend;
    }
    Ok((out, pos))
}
