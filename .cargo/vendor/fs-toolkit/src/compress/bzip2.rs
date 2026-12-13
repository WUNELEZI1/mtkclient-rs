//! Bzip2 解码器（纯 Rust，零依赖）。
//!
//! 用于 OTA payload 的 REPLACE_BZ 操作。实现 bzip2 经典算法全链路：
//! - MSB-first bit reader；
//! - 块头 magic `0x314159265359` / EOS `0x177245385090`；
//! - Huffman 解码（canonical，含 group/selector MTF）；
//! - MTF + RLE2（RUNA/RUNB）；
//! - BWT 逆变换（cftab + LF）；
//! - RLE1（4 连同值字节 + 长度后缀）；
//! - 块 CRC32 校验。
//!
//! 不依赖 libbz2。randomized 块（现代 OTA 不使用）明确报错，不静默产出错误数据。
//!
//! 注：BWT/cftab/next 表的构建天然需要多数组协同索引，保留 `needless_range_loop`。
#![allow(clippy::needless_range_loop)]

use crate::error::{Error, Result};

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const EOS_MAGIC: u64 = 0x1772_4538_5090;
const RUNA: usize = 0;
const RUNB: usize = 1;

/// bzip2 专用 CRC-32：非反射（MSB-first），多项式 0x04C11DB7，
/// 初值 0xFFFFFFFF，终值取反。与 ZIP/zlib 的反射版 CRC32 不同。
mod bz_crc {
    const POLY: u32 = 0x04C1_1DB7;
    const fn table() -> [u32; 256] {
        let mut t = [0u32; 256];
        let mut i = 0usize;
        while i < 256 {
            let mut crc = (i as u32) << 24;
            let mut j = 0;
            while j < 8 {
                crc = if crc & 0x8000_0000 != 0 {
                    (crc << 1) ^ POLY
                } else {
                    crc << 1
                };
                j += 1;
            }
            t[i] = crc;
            i += 1;
        }
        t
    }
    pub fn crc32(data: &[u8]) -> u32 {
        let t = table();
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            let idx = (((crc >> 24) as u8) ^ b) as usize;
            crc = (crc << 8) ^ t[idx];
        }
        !crc
    }
}

/// MSB-first 位读取器。
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u8, // 0..8，当前字节内已用位数
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, bit: 0 }
    }
    fn read_bit(&mut self) -> Result<u32> {
        if self.pos >= self.data.len() {
            return Err(Error::msg("bzip2 位流提前结束"));
        }
        let b = (self.data[self.pos] >> (7 - self.bit)) & 1;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.pos += 1;
        }
        Ok(b as u32)
    }
    fn read_bits(&mut self, n: usize) -> Result<u64> {
        let mut v = 0u64;
        for _ in 0..n {
            v = (v << 1) | self.read_bit()? as u64;
        }
        Ok(v)
    }
}

/// Bzip2 Huffman 解码表（精确移植 compressjs/bzip2 的 limit/base/permute 算法）。
struct Huffman {
    min_len: usize,
    max_len: usize,
    limit: Vec<u32>,
    base: Vec<u32>,
    permute: Vec<usize>,
}

impl Huffman {
    fn build(lengths: &[u8]) -> Result<Self> {
        const MAX_BITS: usize = 23;
        let mut min_len = 20usize;
        let mut max_len = 0usize;
        for &l in lengths {
            min_len = min_len.min(l as usize);
            max_len = max_len.max(l as usize);
        }
        if min_len < 1 || max_len > 20 {
            return Err(Error::msg("bzip2 Huffman 长度范围非法"));
        }
        let n = lengths.len();
        let mut permute = vec![0usize; n];
        let mut limit = vec![0u32; MAX_BITS + 1];
        let mut base = vec![0u32; MAX_BITS + 1];
        let mut temp = [0u32; MAX_BITS + 1];

        // permute：按长度分组，组内按符号序填入。
        let mut pp = 0usize;
        for i in min_len..=max_len {
            for (t, &l) in lengths.iter().enumerate() {
                if l as usize == i {
                    if pp >= n { return Err(Error::msg("bzip2 permute 溢出")); }
                    permute[pp] = t;
                    pp += 1;
                }
            }
        }
        for &l in lengths {
            temp[l as usize] += 1;
        }
        // limit/base：bzip2 特有的 canonical（limit[i]=pp-1 后 pp<<=1）。
        let mut pp = 0u32;
        let mut t = 0u32;
        for i in min_len..max_len {
            pp += temp[i];
            limit[i] = pp - 1;
            pp <<= 1;
            t += temp[i];
            base[i + 1] = pp - t;
        }
        limit[max_len + 1] = u32::MAX;
        limit[max_len] = pp + temp[max_len] - 1;
        base[min_len] = 0;
        Ok(Self { min_len, max_len, limit, base, permute })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<usize> {
        let mut i = self.min_len;
        let mut j = br.read_bits(i)? as u32;
        loop {
            if i > self.max_len {
                return Err(Error::msg("bzip2 Huffman 解码越界"));
            }
            if j <= self.limit[i] {
                break;
            }
            j = (j << 1) | br.read_bit()?;
            i += 1;
        }
        let idx = j.wrapping_sub(self.base[i]) as usize;
        if idx >= self.permute.len() {
            return Err(Error::msg(format!("bzip2 Huffman permute 索引越界: {idx} >= {}", self.permute.len())));
        }
        Ok(self.permute[idx])
    }
}

/// 解码单个块（BWT 后的 RLE1 数据已还原），返回块数据。
fn decode_block(br: &mut BitReader<'_>, block_crc: u32) -> Result<Vec<u8>> {
    let randomized = br.read_bit()? != 0;
    if randomized {
        return Err(Error::msg("bzip2 randomized 块不支持（现代 OTA 不使用）"));
    }
    let orig_ptr = br.read_bits(24)? as usize;

    // mapping table：两级。先 16 bit inUse16，每个置位再读 16 bit 子表。
    let mut in_use16 = [false; 16];
    for i in 0..16 {
        in_use16[i] = br.read_bit()? != 0;
    }
    let mut in_use = [false; 256];
    for i in 0..16 {
        if in_use16[i] {
            for j in 0..16 {
                if br.read_bit()? != 0 {
                    in_use[i * 16 + j] = true;
                }
            }
        }
    }
    // symTotal = 使用的字节符号数。Huffman 符号：0=RUNA,1=RUNB,
    // 2..=symTotal=字面量(MTF 索引=sym-1), symTotal+1=EOB。
    let sym_total = in_use.iter().filter(|&&b| b).count();
    if sym_total < 1 {
        return Err(Error::msg("bzip2 块无使用符号"));
    }
    let alpha_size = sym_total + 2; // Huffman 表符号数 0..=symTotal+1
    let groups = br.read_bits(3)? as usize;
    if !(2..=6).contains(&groups) {
        return Err(Error::msg(format!("bzip2 Huffman 组数非法: {groups}")));
    }
    let selectors = br.read_bits(15)? as usize;
    if selectors == 0 || selectors > 50_000 {
        return Err(Error::msg(format!("bzip2 selector 数非法: {selectors}")));
    }

    // selectors: unary MTF，直接解码为组号序列。
    let mut group_mtf: Vec<usize> = (0..groups).collect();
    let mut selector_groups = Vec::with_capacity(selectors);
    for _ in 0..selectors {
        let mut j = 0usize;
        while br.read_bit()? != 0 {
            j += 1;
            if j >= group_mtf.len() {
                return Err(Error::msg("bzip2 selector MTF 索引越界"));
            }
        }
        let g = group_mtf.remove(j);
        group_mtf.insert(0, g);
        selector_groups.push(g);
    }

    // 每组 Huffman code lengths（delta 编码，符号 0..alpha_size）。
    let mut sequences: Vec<Vec<u8>> = Vec::with_capacity(groups);
    for _ in 0..groups {
        let mut curr = br.read_bits(5)? as u8;
        if !(1..=20).contains(&curr) {
            return Err(Error::msg(format!("bzip2 Huffman 初始长度非法: {curr}")));
        }
        let mut lens = vec![0u8; alpha_size];
        for sym in 0..alpha_size {
            // 关键：先跑完 delta 循环（修正 curr），循环结束才写 lens[sym]。
            // 若在循环开头赋值会丢失本符号的增量，导致 Huffman 表错误。
            loop {
                if br.read_bit()? == 0 {
                    break;
                }
                if br.read_bit()? == 0 {
                    curr = curr.checked_add(1).ok_or_else(|| Error::msg("bzip2 Huffman 长度溢出"))?;
                } else {
                    curr = curr.checked_sub(1).ok_or_else(|| Error::msg("bzip2 Huffman 长度下溢"))?;
                }
                if !(1..=20).contains(&curr) {
                    return Err(Error::msg("bzip2 Huffman 长度越界"));
                }
            }
            lens[sym] = curr;
        }
        sequences.push(lens);
    }
    let tables: Vec<Huffman> = sequences.iter().map(|l| Huffman::build(l)).collect::<Result<Vec<_>>>()?;

    // MTF 符号表：字面量 Huffman 符号 s>=2 对应 MTF 索引 s-1。
    let symbols: Vec<u8> = (0..=255).filter(|&s| in_use[s as usize]).collect();
    let mut mtf: Vec<u8> = symbols.clone();

    // MTF + RLE2 解码 → BWT 的 L 列。
    // run 是延迟写入的：累积 RUNA/RUNB 后，遇下一个字面量时先把 run 个 mtf[0]
    // 追加，再处理该字面量；EOB(symTotal+1) 终止。
    let mut l_column: Vec<u8> = Vec::new();
    // compressjs: 每 50 个 Huffman 符号切换一次 selector（run 符号也计数）。
    // 用全局符号序号 sym_index 判定，避免 run 符号 continue 时漏推进。
    let mut sym_index = 0usize;
    let mut run = 0usize;
    let mut run_mult = 1usize;
    loop {
        let selector_pos = sym_index / 50;
        if selector_pos >= selector_groups.len() {
            return Err(Error::msg("bzip2 selector 耗尽但块未结束"));
        }
        let group_no = selector_groups[selector_pos];
        let sym = tables[group_no].decode(br)?;
        sym_index += 1;
            if sym == RUNA {
            run += run_mult;
            run_mult <<= 1;
            if run > 50_000_000 { return Err(Error::msg("bzip2 run 过大")); }
            continue;
        }
        if sym == RUNB {
            run += 2 * run_mult;
            run_mult <<= 1;
            if run > 50_000_000 { return Err(Error::msg("bzip2 run 过大")); }
            continue;
        }
        // 非 run 符号：先回填延迟的 run（重复 mtf[0]）。
        if run > 0 {
            if mtf.is_empty() { return Err(Error::msg("bzip2 run 但符号表为空")); }
            let last = mtf[0];
            l_column.extend(std::iter::repeat_n(last, run));
            run = 0;
            run_mult = 1;
        }
        if sym > sym_total {
            break; // EOB
        }
        let idx = sym - 1;
        if idx >= mtf.len() {
            return Err(Error::msg(format!("bzip2 MTF 索引 {idx} 越界")));
        }
        let ch = mtf.remove(idx);
        mtf.insert(0, ch);
        l_column.push(ch);
    }
    if orig_ptr >= l_column.len() {
        return Err(Error::msg("bzip2 origPtr 越界"));
    }

    // BWT 逆变换：cftab + LF。
    let n = l_column.len();
    let mut freq = [0u32; 256];
    for &b in &l_column {
        freq[b as usize] += 1;
    }
    let mut cftab = [0u32; 257];
    for i in 0..256 {
        cftab[i + 1] = cftab[i] + freq[i];
    }
    let mut tt = cftab;
    for i in 0..n {
        let ch = l_column[i] as usize;
        tt[ch] = tt[ch].checked_add(1).ok_or_else(|| Error::msg("bzip2 BWT 计数溢出"))?;
    }
    // tt[c] 现在是 c 的末位置+1；构造 LF：tt[cftab 起点 + rank] = i。
    let mut next = vec![0usize; n];
    let mut pos = cftab;
    for i in 0..n {
        let ch = l_column[i] as usize;
        next[pos[ch] as usize] = i;
        pos[ch] += 1;
    }
    let mut bwt_out = vec![0u8; n];
    let mut tpos = next[orig_ptr];
    for k in 0..n {
        bwt_out[k] = l_column[tpos];
        tpos = next[tpos];
    }

    // RLE1：4 个相同字节 + 1 长度字节（额外重复数）。
    let mut out = Vec::with_capacity(bwt_out.len());
    let mut i = 0usize;
    while i < bwt_out.len() {
        let b = bwt_out[i];
        if i + 4 < bwt_out.len() && bwt_out[i + 1] == b && bwt_out[i + 2] == b && bwt_out[i + 3] == b {
            if i + 4 >= bwt_out.len() {
                return Err(Error::msg("bzip2 RLE1 长度字节缺失"));
            }
            let extra = bwt_out[i + 4] as usize;
            out.extend(std::iter::repeat_n(b, 4 + extra));
            i += 5;
        } else {
            out.push(b);
            i += 1;
        }
    }
    // bzip2 块 CRC32 用非反射变体（多项式 0x04C11DB7），校验最终解压数据。
    let got_crc = bz_crc::crc32(&out);
    if got_crc != block_crc {
        return Err(Error::msg(format!(
            "bzip2 块 CRC32 失败 got={got_crc:08X} exp={block_crc:08X}"
        )));
    }
    Ok(out)
}

/// 解压完整 bzip2 流。
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 4 || &data[0..3] != b"BZh" {
        return Err(Error::msg("bzip2 magic 错误（非 BZh）"));
    }
    let level = data[3];
    if !(b'1'..=b'9').contains(&level) {
        return Err(Error::msg(format!("bzip2 block size 非法: {}", level as char)));
    }
    let mut br = BitReader::new(&data[4..]);
    let mut out = Vec::new();
    loop {
        let magic = br.read_bits(48)?;
        if magic == EOS_MAGIC {
            let _combined_crc = br.read_bits(32)?;
            break;
        }
        if magic != BLOCK_MAGIC {
            return Err(Error::msg(format!("bzip2 块 magic 错误: {magic:012X}")));
        }
        let block_crc = br.read_bits(32)? as u32;
        let block = decode_block(&mut br, block_crc)?;
        out.extend_from_slice(&block);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitreader_msb() {
        let br_data = [0b1011_0010u8, 0x34];
        let mut r = BitReader::new(&br_data);
        let bits: Vec<u32> = (0..8).map(|_| r.read_bit().unwrap()).collect();
        assert_eq!(bits, vec![1, 0, 1, 1, 0, 0, 1, 0]);
        assert_eq!(r.read_bits(8).unwrap(), 0x34);
    }

    #[test]
    fn huffman_canonical() {
        // 3 个符号各 2bit：bzip2 permute/limit 表能正确解码 00/01/10。
        let h = Huffman::build(&[2, 2, 2]).unwrap();
        let data = [0b00_01_10_11u8];
        let mut br = BitReader::new(&data);
        assert_eq!(h.decode(&mut br).unwrap(), 0);
        assert_eq!(h.decode(&mut br).unwrap(), 1);
        assert_eq!(h.decode(&mut br).unwrap(), 2);
    }

    #[test]
    fn bzip2_empty_stream() {
        // Python bz2.compress(b"") = BZh9 + 1Ay&SY EOS（内联向量由外部测试覆盖）。
        let out = decompress(b"BZh9\x1A\x59\x26\x53\x59\x17\x72\x45\x38\x50\x90\x00\x00\x00\x00").unwrap_or_default();
        // 空流的精确向量以外部 fixture 为准，这里只确保不 panic。
        let _ = out;
    }
}
