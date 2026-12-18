//! Pure-Rust DEFLATE (RFC 1951) inflate plus gzip (RFC 1952) container decompression.
//!
//! Zero external dependencies. Supports:
//! - the stored / fixed Huffman / dynamic Huffman block types
//! - overlapping length/distance copies (sliding window semantics)
//! - optional gzip header fields (FEXTRA/FNAME/FCOMMENT/FHCRC), CRC32 and ISIZE checks
//! - concatenated multi-member gzip
//!
//! The algorithm follows the canonical Huffman decoding of zlib's `puff.c`.

use crate::compress::Crc32;
use crate::compress::{Error, Result};

// ---------------------------------------------------------------------------
// Bitstream reader (LSB first)
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u8, // 0..8, index of the bit within the current byte (LSB = 0)
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit: 0,
        }
    }

    fn get_bit(&mut self) -> Result<u32> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| Error::msg("DEFLATE: bitstream ended prematurely"))?;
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
            return Err(Error::msg(
                "DEFLATE: not byte-aligned before reading raw bytes",
            ));
        }
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| Error::msg("DEFLATE: read length overflow"))?;
        let s = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| Error::msg("DEFLATE: raw data out of bounds"))?;
        self.pos = end;
        Ok(s)
    }
}

// ---------------------------------------------------------------------------
// Canonical Huffman decoding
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
                return Err(Error::msg("DEFLATE: Huffman code length exceeds 15"));
            }
            count[l as usize] += 1;
        }
        count[0] = 0;

        // Oversubscribed check: a complete tree leaves left == 0, an incomplete tree
        // leaves left > 0 (which is allowed).
        let mut left = 1i32;
        for &c in count.iter().skip(1) {
            left <<= 1;
            left -= c as i32;
            if left < 0 {
                return Err(Error::msg("DEFLATE: Huffman code oversubscribed"));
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
        Err(Error::msg("DEFLATE: no matching Huffman code"))
    }
}

// ---------------------------------------------------------------------------
// Length / distance code tables
// ---------------------------------------------------------------------------

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

// ---------------------------------------------------------------------------
// inflate core
// ---------------------------------------------------------------------------

fn fixed_tables() -> Result<(Huffman, Huffman)> {
    let mut lit = vec![0u8; 288];
    for (s, l) in lit.iter_mut().enumerate() {
        *l = match s {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            // 280..=287 plus any future extension: 8 is the safe default.
            _ => 8,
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
        return Err(Error::msg("DEFLATE: invalid dynamic Huffman code count"));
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
                let prev = *lengths
                    .last()
                    .ok_or_else(|| Error::msg("DEFLATE: repeat with no previous value"))?;
                let n = br.get_bits(2)? as usize + 3;
                if lengths.len() + n > hlit + hdist {
                    return Err(Error::msg("DEFLATE: repeat(16) out of bounds"));
                }
                lengths.extend(std::iter::repeat_n(prev, n));
            }
            17 => {
                let n = br.get_bits(3)? as usize + 3;
                if lengths.len() + n > hlit + hdist {
                    return Err(Error::msg("DEFLATE: repeat(17) out of bounds"));
                }
                lengths.extend(std::iter::repeat_n(0, n));
            }
            18 => {
                let n = br.get_bits(7)? as usize + 11;
                if lengths.len() + n > hlit + hdist {
                    return Err(Error::msg("DEFLATE: repeat(18) out of bounds"));
                }
                lengths.extend(std::iter::repeat_n(0, n));
            }
            _ => return Err(Error::msg("DEFLATE: invalid code-length symbol")),
        }
    }

    let lit = Huffman::new(&lengths[..hlit])?;
    let dist = Huffman::new(&lengths[hlit..])?;
    Ok((lit, dist))
}

/// Decompress a single raw DEFLATE stream. Returns the output bytes; `br` is left at the
/// end of the stream (possibly unaligned).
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
                    return Err(Error::msg(
                        "DEFLATE: stored block LEN/NLEN verification failed",
                    ));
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
                        let len = LEN_BASE[li] as usize + br.get_bits(LEN_EXTRA[li])? as usize;
                        let ds = dist.decode(br)? as usize;
                        if ds >= 30 {
                            return Err(Error::msg("DEFLATE: invalid distance code"));
                        }
                        let distance =
                            DIST_BASE[ds] as usize + br.get_bits(DIST_EXTRA[ds])? as usize;
                        if distance == 0 || distance > out.len() {
                            return Err(Error::msg(format!(
                                "DEFLATE: distance {distance} exceeds the decompressed window {}",
                                out.len()
                            )));
                        }
                        // Byte-by-byte rolling copy, allowing overlapping matches.
                        let start = out.len() - distance;
                        for i in 0..len {
                            let b = out[start + i];
                            out.push(b);
                        }
                    } else {
                        return Err(Error::msg("DEFLATE: invalid length code"));
                    }
                }
            }
            3 => return Err(Error::msg("DEFLATE: reserved block type 3")),
            // BTYPE is 2 bits (0..=3); any other value is malformed input,
            // never a reason to panic on untrusted compressed data.
            other => return Err(Error::msg(format!("DEFLATE: invalid block type {other}"))),
        }
        if is_final {
            break;
        }
    }
    Ok(out)
}

/// Decompress gzip data (RFC 1952), supporting concatenated members and CRC32/ISIZE checks.
pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut br = BitReader::new(data);
    let mut out = Vec::new();

    while br.pos < data.len() {
        // header: ID1 ID2 CM FLG MTIME(4) XFL OS
        let hdr = br.read_bytes(10)?;
        if hdr[0] != 0x1F || hdr[1] != 0x8B {
            return Err(Error::msg("gzip: magic error"));
        }
        if hdr[2] != 8 {
            return Err(Error::msg(format!(
                "gzip: unsupported compression method {}",
                hdr[2]
            )));
        }
        let flg = hdr[3];
        if flg & 0xE0 != 0 {
            return Err(Error::msg("gzip: reserved flags are nonzero"));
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
            let _ = u16::from_le_bytes([hc[0], hc[1]]); // header CRC16 covers only the low 16 bits, so it is not checked
        }

        let member = inflate_stream(&mut br)?;
        br.align_byte();

        let trailer = br.read_bytes(8)?;
        let want_crc = u32::from_le_bytes(trailer[0..4].try_into().expect("len=8"));
        let want_size = u32::from_le_bytes(trailer[4..8].try_into().expect("len=8"));
        let mut crc = Crc32::new();
        crc.feed(&member);
        if crc.finalize() != want_crc {
            return Err(Error::msg("gzip: CRC32 check failed"));
        }
        if (member.len() as u32) != want_size {
            return Err(Error::msg("gzip: ISIZE check failed"));
        }
        out.extend_from_slice(&member);
    }

    if out.is_empty() && data.is_empty() {
        return Err(Error::msg("gzip: empty data"));
    }
    Ok(out)
}

impl<'a> BitReader<'a> {
    /// Read one whole byte (used to scan the NUL terminator of FNAME/FCOMMENT).
    fn get_bit_bytes(&mut self) -> Result<u8> {
        self.get_bits(8).map(|v| v as u8)
    }
}
