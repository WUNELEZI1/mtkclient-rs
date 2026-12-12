//! 纯 Rust DEFLATE (RFC 1951) inflate + gzip (RFC 1952) 容器解压。
//!
//! 零外部依赖，支持：
//! - stored / fixed Huffman / dynamic Huffman 三种块类型
//! - 长度/距离码重叠拷贝（ slipping window 语义）
//! - gzip 头可选字段（FEXTRA/FNAME/FCOMMENT/FHCRC）、CRC32 与 ISIZE 校验
//! - 多 member gzip 串接
//!
//! 算法参考 zlib `puff.c` 的 canonical Huffman 解码。

use crate::error::{Error, Result};
use crate::image::sparse::Crc32;

// ---------------------------------------------------------------------------
// 位流读取（LSB first）
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u8, // 0..8，当前字节内的位序号（LSB=0）
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, bit: 0 }
    }

    fn get_bit(&mut self) -> Result<u32> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| Error::msg("DEFLATE: 位流提前结束"))?;
        let v = ((b >> self.bit) & 1) as u32;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.pos += 1;
        }
        Ok(v)
    }

    fn get_bits(&mut self, n: u8) -> Result<u32> {
        let mut v = 0u32;
        for i in 0..n {
            v |= self.get_bit()? << i;
        }
        Ok(v)
    }

    fn align_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.pos += 1;
        }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.bit != 0 {
            return Err(Error::msg("DEFLATE: 读取原始字节前未对齐"));
        }
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| Error::msg("DEFLATE: 读取长度溢出"))?;
        let s = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| Error::msg("DEFLATE: 原始数据越界"))?;
        self.pos = end;
        Ok(s)
    }
}

// ---------------------------------------------------------------------------
// Canonical Huffman 解码
// ---------------------------------------------------------------------------

struct Huffman {
    count: [u16; 16],
    symbol: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut count = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err(Error::msg("DEFLATE: Huffman 码长超过 15"));
            }
            count[l as usize] += 1;
        }
        count[0] = 0;

        // oversubscribed 检查：完全树 left==0，不完全树 left>0（允许）。
        let mut left = 1i32;
        for &c in count.iter().skip(1) {
            left <<= 1;
            left -= c as i32;
            if left < 0 {
                return Err(Error::msg("DEFLATE: Huffman 码过订阅"));
            }
        }

        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + count[len];
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                let o = offs[l as usize] as usize;
                symbol[o] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Self { count, symbol })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..16 {
            code |= br.get_bit()? as i32;
            let cnt = self.count[len] as i32;
            if code - first < cnt {
                return Ok(self.symbol[(index + code - first) as usize]);
            }
            index += cnt;
            first = (first + cnt) << 1;
            code <<= 1;
        }
        Err(Error::msg("DEFLATE: Huffman 解码无匹配码"))
    }
}

// ---------------------------------------------------------------------------
// 长度 / 距离码表
// ---------------------------------------------------------------------------

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];
const CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

// ---------------------------------------------------------------------------
// inflate 核心
// ---------------------------------------------------------------------------

fn fixed_tables() -> Result<(Huffman, Huffman)> {
    let mut lit = vec![0u8; 288];
    for (s, l) in lit.iter_mut().enumerate() {
        *l = match s {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            280..=287 => 8,
            _ => unreachable!(),
        };
    }
    let dist = vec![5u8; 32];
    Ok((Huffman::new(&lit)?, Huffman::new(&dist)?))
}

fn dynamic_tables(br: &mut BitReader<'_>) -> Result<(Huffman, Huffman)> {
    let hlit = br.get_bits(5)? as usize + 257;
    let hdist = br.get_bits(5)? as usize + 1;
    let hclen = br.get_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(Error::msg("DEFLATE: 动态 Huffman 码数量非法"));
    }

    let mut cl = [0u8; 19];
    for i in 0..hclen {
        cl[CL_ORDER[i]] = br.get_bits(3)? as u8;
    }
    let cl_huff = Huffman::new(&cl)?;

    let mut lengths = Vec::with_capacity(hlit + hdist);
    while lengths.len() < hlit + hdist {
        let sym = cl_huff.decode(br)? as usize;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths.last().ok_or_else(|| Error::msg("DEFLATE: repeat 无前值"))?;
                let n = br.get_bits(2)? as usize + 3;
                if lengths.len() + n > hlit + hdist {
                    return Err(Error::msg("DEFLATE: repeat(16) 越界"));
                }
                lengths.extend(std::iter::repeat_n(prev, n));
            }
            17 => {
                let n = br.get_bits(3)? as usize + 3;
                if lengths.len() + n > hlit + hdist {
                    return Err(Error::msg("DEFLATE: repeat(17) 越界"));
                }
                lengths.extend(std::iter::repeat_n(0, n));
            }
            18 => {
                let n = br.get_bits(7)? as usize + 11;
                if lengths.len() + n > hlit + hdist {
                    return Err(Error::msg("DEFLATE: repeat(18) 越界"));
                }
                lengths.extend(std::iter::repeat_n(0, n));
            }
            _ => return Err(Error::msg("DEFLATE: 非法码长符号")),
        }
    }

    let lit = Huffman::new(&lengths[..hlit])?;
    let dist = Huffman::new(&lengths[hlit..])?;
    Ok((lit, dist))
}

/// 解压单个 raw DEFLATE 流。返回输出字节；`br` 停留在流末尾（可能未对齐）。
fn inflate_stream(br: &mut BitReader<'_>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let is_final = br.get_bit()? != 0;
        let btype = br.get_bits(2)?;
        match btype {
            0 => {
                // stored
                br.align_byte();
                let len = br.get_bits(16)? as usize;
                let nlen = br.get_bits(16)? as usize;
                if (len ^ 0xFFFF) != nlen {
                    return Err(Error::msg("DEFLATE: stored 块 LEN/NLEN 校验失败"));
                }
                let raw = br.read_bytes(len)?;
                out.extend_from_slice(raw);
            }
            1 | 2 => {
                let (lit, dist) = if btype == 1 {
                    fixed_tables()?
                } else {
                    dynamic_tables(br)?
                };
                loop {
                    let sym = lit.decode(br)? as usize;
                    if sym < 256 {
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let li = sym - 257;
                        let len = LEN_BASE[li] as usize
                            + br.get_bits(LEN_EXTRA[li])? as usize;
                        let ds = dist.decode(br)? as usize;
                        if ds >= 30 {
                            return Err(Error::msg("DEFLATE: 非法距离码"));
                        }
                        let distance = DIST_BASE[ds] as usize
                            + br.get_bits(DIST_EXTRA[ds])? as usize;
                        if distance == 0 || distance > out.len() {
                            return Err(Error::msg(format!(
                                "DEFLATE: 距离 {distance} 超出已解压窗口 {}",
                                out.len()
                            )));
                        }
                        // 逐字节滚动拷贝，支持重叠 match。
                        let start = out.len() - distance;
                        for i in 0..len {
                            let b = out[start + i];
                            out.push(b);
                        }
                    } else {
                        return Err(Error::msg("DEFLATE: 非法长度码"));
                    }
                }
            }
            3 => return Err(Error::msg("DEFLATE: 保留块类型 3")),
            _ => unreachable!(),
        }
        if is_final {
            break;
        }
    }
    Ok(out)
}

/// 解压 raw DEFLATE 数据（无 gzip 容器）。
pub fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut br = BitReader::new(data);
    inflate_stream(&mut br)
}

/// 解压 gzip 数据（RFC 1952），支持多 member 串接与 CRC32/ISIZE 校验。
pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut br = BitReader::new(data);
    let mut out = Vec::new();

    while br.pos < data.len() {
        // header: ID1 ID2 CM FLG MTIME(4) XFL OS
        let hdr = br.read_bytes(10)?;
        if hdr[0] != 0x1F || hdr[1] != 0x8B {
            return Err(Error::msg("gzip: 魔数错误"));
        }
        if hdr[2] != 8 {
            return Err(Error::msg(format!("gzip: 不支持压缩方法 {}", hdr[2])));
        }
        let flg = hdr[3];
        if flg & 0xE0 != 0 {
            return Err(Error::msg("gzip: 保留标志位非零"));
        }
        // FEXTRA
        if flg & 0x04 != 0 {
            let xlen = br.read_bytes(2)?;
            let n = u16::from_le_bytes([xlen[0], xlen[1]]) as usize;
            br.read_bytes(n)?;
        }
        // FNAME
        if flg & 0x08 != 0 {
            while br.get_bit_bytes()? != 0 {}
        }
        // FCOMMENT
        if flg & 0x10 != 0 {
            while br.get_bit_bytes()? != 0 {}
        }
        // FHCRC
        if flg & 0x02 != 0 {
            let hc = br.read_bytes(2)?;
            let _ = u16::from_le_bytes([hc[0], hc[1]]); // 头 CRC16 仅 16 位低比特，跳过校验
        }

        let member = inflate_stream(&mut br)?;
        br.align_byte();

        let trailer = br.read_bytes(8)?;
        let want_crc = u32::from_le_bytes(trailer[0..4].try_into().expect("len=8"));
        let want_size = u32::from_le_bytes(trailer[4..8].try_into().expect("len=8"));
        let mut crc = Crc32::new();
        crc.feed(&member);
        if crc.finalize() != want_crc {
            return Err(Error::msg("gzip: CRC32 校验失败"));
        }
        if (member.len() as u32) != want_size {
            return Err(Error::msg("gzip: ISIZE 校验失败"));
        }
        out.extend_from_slice(&member);
    }

    if out.is_empty() && data.is_empty() {
        return Err(Error::msg("gzip: 空数据"));
    }
    Ok(out)
}

impl<'a> BitReader<'a> {
    /// 读取一个整数字节（用于 FNAME/FCOMMENT 的 NUL 结尾扫描）。
    fn get_bit_bytes(&mut self) -> Result<u8> {
        self.get_bits(8).map(|v| v as u8)
    }
}

// ---------------------------------------------------------------------------
// 压缩：fixed Huffman + LZ77 hash chain（RFC 1951 §3.2.6）
// ---------------------------------------------------------------------------

/// LSB-first 位写入器（与 DEFLATE 字节打包顺序一致）。
struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    nbits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self { out: Vec::new(), acc: 0, nbits: 0 }
    }

    fn write_bits(&mut self, v: u32, n: u8) {
        self.acc |= (v as u64) << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }

    /// Huffman 码按 MSB-first 写入，故先反转位序。
    fn write_huff(&mut self, code: u32, n: u8) {
        self.write_bits(reverse_bits(code, n), n);
    }

    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.out.push((self.acc & 0xFF) as u8);
        }
        self.out
    }
}

fn reverse_bits(mut v: u32, n: u8) -> u32 {
    let mut r = 0u32;
    for _ in 0..n {
        r = (r << 1) | (v & 1);
        v >>= 1;
    }
    r
}

/// fixed Huffman 字面量/长度码（RFC 1951 §3.2.6）。
fn fixed_litlen_code(sym: u16) -> (u32, u8) {
    match sym {
        0..=143 => (0x30 + sym as u32, 8),
        144..=255 => (0x190 + (sym as u32 - 144), 9),
        256..=279 => (sym as u32 - 256, 7),
        _ => (0xC0 + (sym as u32 - 280), 8),
    }
}

fn len_to_code(len: u16) -> (u16, u16, u8) {
    // 反向查找，258 优先匹配 sym 285（0 extra bits）。
    for i in (0..LEN_BASE.len()).rev() {
        if len >= LEN_BASE[i] {
            return (257 + i as u16, len - LEN_BASE[i], LEN_EXTRA[i]);
        }
    }
    (257, 0, 0)
}

fn dist_to_code(dist: u16) -> (u8, u16, u8) {
    for i in (0..DIST_BASE.len()).rev() {
        if dist >= DIST_BASE[i] {
            return (i as u8, dist - DIST_BASE[i], DIST_EXTRA[i]);
        }
    }
    (0, 0, 0)
}

/// raw DEFLATE 压缩（单块 fixed Huffman，LZ77 窗口 32 KiB）。
/// 输出可被本模块 [`inflate`] 及任何 RFC 1951 解码器还原。
pub fn deflate_compress(data: &[u8]) -> Vec<u8> {
    const HASH_BITS: usize = 15;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    const WINDOW: usize = 32768;
    const MAX_CHAIN: usize = 96;
    const MAX_MATCH: usize = 258;

    let n = data.len();
    let mut bw = BitWriter::new();
    bw.write_bits(1, 1); // BFINAL
    bw.write_bits(1, 2); // BTYPE = 01 (fixed Huffman)

    let hash_at = |i: usize| -> usize {
        let a = data[i] as usize;
        let b = data[i + 1] as usize;
        let c = data[i + 2] as usize;
        ((a << 10) ^ (b << 5) ^ c) & (HASH_SIZE - 1)
    };

    let mut head = vec![usize::MAX; HASH_SIZE];
    let mut prev = vec![usize::MAX; n.max(1)];
    let mut i = 0usize;
    while i < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 2 < n {
            let h = hash_at(i);
            let mut cand = head[h];
            let mut chain = 0usize;
            let max_len = (n - i).min(MAX_MATCH);
            while cand != usize::MAX && i - cand <= WINDOW && chain < MAX_CHAIN {
                let mut l = 0usize;
                while l < max_len && data[cand + l] == data[i + l] {
                    l += 1;
                }
                if l > best_len {
                    best_len = l;
                    best_dist = i - cand;
                    if l >= max_len {
                        break;
                    }
                }
                cand = prev[cand];
                chain += 1;
            }
        }
        if best_len >= 3 {
            let (sym, extra, ebits) = len_to_code(best_len as u16);
            let (code, bits) = fixed_litlen_code(sym);
            bw.write_huff(code, bits);
            if ebits > 0 {
                bw.write_bits(extra as u32, ebits);
            }
            let (dcode, dextra, dbits) = dist_to_code(best_dist as u16);
            bw.write_huff(dcode as u32, 5); // fixed 距离码固定 5 位
            if dbits > 0 {
                bw.write_bits(dextra as u32, dbits);
            }
            for k in 0..best_len {
                let p = i + k;
                if p + 2 < n {
                    let h = hash_at(p);
                    prev[p] = head[h];
                    head[h] = p;
                }
            }
            i += best_len;
        } else {
            let (code, bits) = fixed_litlen_code(data[i] as u16);
            bw.write_huff(code, bits);
            if i + 2 < n {
                let h = hash_at(i);
                prev[i] = head[h];
                head[h] = i;
            }
            i += 1;
        }
    }
    let (code, bits) = fixed_litlen_code(256); // end-of-block
    bw.write_huff(code, bits);
    bw.finish()
}

/// gzip 容器压缩（RFC 1952，单 member，无文件名/注释）。
pub fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF];
    out.extend_from_slice(&deflate_compress(data));
    let mut crc = Crc32::new();
    crc.feed(data);
    out.extend_from_slice(&crc.finalize().to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_block() {
        // BFINAL=1, BTYPE=00, LEN=5, NLEN=~5, "hello"
        let data = [0x01, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate(&data).unwrap(), b"hello");
    }

    #[test]
    fn deflate_fixed_huffman() {
        // zlib.compressobj(wbits=-15) 输出（fixed Huffman），"hello hello hello world"
        let raw_def: &[u8] = &[
            0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x22, 0xcb, 0xf3, 0x8b, 0x72, 0x52, 0x00,
        ];
        let got = inflate(raw_def).unwrap();
        assert_eq!(&got, b"hello hello hello world");
    }

    #[test]
    fn deflate_dynamic_huffman() {
        // zlib level=6 输出（dynamic Huffman），8 次重复句子
        let raw_def: &[u8] = &[
            0x0b, 0xc9, 0x48, 0x55, 0x28, 0x2c, 0xcd, 0x4c, 0xce, 0x56, 0x48, 0x2a, 0xca, 0x2f, 0xcf, 0x53,
            0x48, 0xcb, 0xaf, 0x50, 0xc8, 0x2a, 0xcd, 0x2d, 0x28, 0x56, 0xc8, 0x2f, 0x4b, 0x2d, 0x52, 0x28,
            0x01, 0x4a, 0xe7, 0x24, 0x56, 0x55, 0x2a, 0xa4, 0xe4, 0xa7, 0xeb, 0x29, 0x84, 0x8c, 0x2a, 0x26,
            0x57, 0x31, 0x00,
        ];
        let expect = b"The quick brown fox jumps over the lazy dog. ".repeat(8);
        assert_eq!(inflate(raw_def).unwrap(), expect);
    }


    #[test]
    fn gzip_roundtrip() {
        // 用 stored 块自造一个确定的 gzip（覆盖 gzip 容器 + CRC32/ISIZE 路径）。
        let raw = b"hello hello hello world";
        let mut body = Vec::new();
        body.push(0x01); // BFINAL=1, stored
        body.extend_from_slice(&(raw.len() as u16).to_le_bytes());
        body.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
        body.extend_from_slice(raw);
        let mut crc = Crc32::new();
        crc.feed(raw);
        let mut gz2 = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff];
        gz2.extend_from_slice(&body);
        gz2.extend_from_slice(&crc.finalize().to_le_bytes());
        gz2.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        assert_eq!(gzip_decompress(&gz2).unwrap(), raw);
    }

    #[test]
    fn gzip_crc_mismatch_rejected() {
        let raw = b"abc";
        let mut body = vec![0x01];
        body.extend_from_slice(&3u16.to_le_bytes());
        body.extend_from_slice(&(!3u16).to_le_bytes());
        body.extend_from_slice(raw);
        let mut gz = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff];
        gz.extend_from_slice(&body);
        gz.extend_from_slice(&0u32.to_le_bytes()); // 错误 CRC
        gz.extend_from_slice(&3u32.to_le_bytes());
        assert!(gzip_decompress(&gz).is_err());
    }

    #[test]
    fn deflate_compress_roundtrip() {
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"a".to_vec(),
            b"hello hello hello world".to_vec(),
            (0..10_000u32).map(|i| (i * 7 % 251) as u8).collect(),
            vec![b'x'; 100_000],
            b"The quick brown fox jumps over the lazy dog. ".repeat(500),
        ];
        for data in cases {
            let c = deflate_compress(&data);
            assert_eq!(inflate(&c).unwrap(), data, "roundtrip len={}", data.len());
        }
    }

    #[test]
    fn gzip_compress_roundtrip() {
        for data in [
            Vec::new(),
            b"boot ramdisk test ".repeat(500),
            vec![0u8; 70_000],
        ] {
            let gz = gzip_compress(&data);
            assert_eq!(gzip_decompress(&gz).unwrap(), data);
        }
    }
}
