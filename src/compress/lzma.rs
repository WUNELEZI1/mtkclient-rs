//! A pure-Rust LZMA1 decoder (range coder + adaptive probabilities + LZ77 matching)
//! with zero external dependencies.
//!
//! Used by the LZMA2 / xz decompressor. The algorithm follows the published principles of
//! the LZMA SDK and lzma-rs, rewritten independently.
//! The state (probability tables, rep distances, state) can carry over across chunks,
//! satisfying the multi-block semantics of LZMA2.

use crate::compress::{Error, Result};

// ---------------------------------------------------------------------------
// Range decoder (MSB-first bitstream, range initialised to 0xFFFFFFFF)
// ---------------------------------------------------------------------------

struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        if data.len() < 5 {
            return Err(Error::msg("LZMA: range decoder input shorter than 5 bytes"));
        }
        // Byte 0 is normally zero; `code` is the following 4 bytes read big-endian.
        let code = u32::from_be_bytes(data[1..5].try_into().expect("len>=5"));
        Ok(Self {
            data,
            pos: 5,
            range: 0xFFFF_FFFF,
            code,
        })
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range < 0x0100_0000 {
            // Pad with zero past the end so normalizing the final symbol cannot
            // report a spurious out-of-bounds error.
            let b = self.data.get(self.pos).copied().unwrap_or(0);
            self.pos += 1;
            self.range <<= 8;
            self.code = (self.code << 8) ^ (b as u32);
        }
    }

    #[inline]
    fn get_bit(&mut self) -> bool {
        self.range >>= 1;
        let bit = self.code >= self.range;
        if bit {
            self.code -= self.range;
        }
        self.normalize();
        bit
    }

    #[inline]
    fn get(&mut self, count: usize) -> u32 {
        let mut r = 0u32;
        for _ in 0..count {
            r = (r << 1) | (self.get_bit() as u32);
        }
        r
    }

    #[inline]
    fn decode_bit(&mut self, prob: &mut u16) -> bool {
        let bound = (self.range >> 11) * (*prob as u32);
        let bit = if self.code < bound {
            *prob += (0x800u16 - *prob) >> 5;
            self.range = bound;
            false
        } else {
            *prob -= *prob >> 5;
            self.code -= bound;
            self.range -= bound;
            true
        };
        self.normalize();
        bit
    }

    /// Forward bit tree: walk `num_bits` levels starting from root node 1.
    /// `probs` length must be >= 1<<num_bits.
    #[inline]
    fn bit_tree(&mut self, probs: &mut [u16], num_bits: usize) -> Result<u32> {
        let mut node = 1usize;
        for _ in 0..num_bits {
            let bit = self.decode_bit(&mut probs[node]) as usize;
            node = (node << 1) | bit;
        }
        Ok((node - (1 << num_bits)) as u32)
    }

    /// Reverse bit tree (low bits are emitted first).
    #[inline]
    fn reverse_bit_tree(&mut self, probs: &mut [u16], offset: usize, num_bits: usize) -> u32 {
        let mut result = 0u32;
        let mut node = 1usize;
        for i in 0..num_bits {
            let bit = self.decode_bit(&mut probs[offset + node]) as usize;
            node = (node << 1) | bit;
            result |= (bit as u32) << i;
        }
        result
    }
}

// ---------------------------------------------------------------------------
// Length decoder
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; 16], // one 3-bit tree per pos_state (probs[1..8])
    mid: [[u16; 8]; 16],
    high: [u16; 256], // 8-bit tree
}

impl LenDecoder {
    fn new() -> Self {
        Self {
            choice: 0x400,
            choice2: 0x400,
            low: [[0x400; 8]; 16],
            mid: [[0x400; 8]; 16],
            high: [0x400; 256],
        }
    }

    /// Returns the length component *before* the min length (2) is added
    /// (0..7 / 8..15 / 16..271).
    fn decode(&mut self, rd: &mut RangeDecoder<'_>, pos_state: usize) -> Result<usize> {
        if !rd.decode_bit(&mut self.choice) {
            Ok(rd.bit_tree(&mut self.low[pos_state], 3)? as usize)
        } else if !rd.decode_bit(&mut self.choice2) {
            Ok(rd.bit_tree(&mut self.mid[pos_state], 3)? as usize + 8)
        } else {
            Ok(rd.bit_tree(&mut self.high, 8)? as usize + 16)
        }
    }
}

// ---------------------------------------------------------------------------
// LZMA decode state (carries over across chunks)
// ---------------------------------------------------------------------------

/// LZMA decoder state. Holds a probability model and distance history that
/// carry over across chunks.
pub(crate) struct LzmaState {
    lc: u32,
    lp: u32,
    pb: u32,
    literal_probs: Vec<u16>,  // (1 << (lc+lp)) groups, 0x300 entries each
    pos_slot: [[u16; 64]; 4], // 4 six-bit trees
    align: [u16; 16],         // 4-bit reverse tree
    pos_decoders: [u16; 115],
    is_match: [u16; 192],
    is_rep: [u16; 12],
    is_rep_g0: [u16; 12],
    is_rep_g1: [u16; 12],
    is_rep_g2: [u16; 12],
    is_rep0_long: [u16; 192],
    state: usize,
    rep: [usize; 4],
    len_dec: LenDecoder,
    rep_len_dec: LenDecoder,
}

impl LzmaState {
    pub(crate) fn new(lc: u32, lp: u32, pb: u32) -> Result<Self> {
        if lc > 8 || lp > 4 || pb > 4 || lc + lp > 4 {
            return Err(Error::msg(format!(
                "Invalid LZMA properties: lc={lc} lp={lp} pb={pb} (require lc<=8,lp<=4,pb<=4,lc+lp<=4)"
            )));
        }
        let mut s = Self {
            lc,
            lp,
            pb,
            literal_probs: vec![0x400; (1usize << (lc + lp)) * 0x300],
            pos_slot: [[0x400; 64]; 4],
            align: [0x400; 16],
            pos_decoders: [0x400; 115],
            is_match: [0x400; 192],
            is_rep: [0x400; 12],
            is_rep_g0: [0x400; 12],
            is_rep_g1: [0x400; 12],
            is_rep_g2: [0x400; 12],
            is_rep0_long: [0x400; 192],
            state: 0,
            rep: [0; 4],
            len_dec: LenDecoder::new(),
            rep_len_dec: LenDecoder::new(),
        };
        let _ = &mut s; // make ownership explicit
        Ok(s)
    }

    /// Reset the probability model and state (the properties may change).
    pub(crate) fn reset(&mut self, lc: u32, lp: u32, pb: u32) -> Result<()> {
        if lc > 8 || lp > 4 || pb > 4 || lc + lp > 4 {
            return Err(Error::msg("Invalid LZMA reset properties"));
        }
        self.lc = lc;
        self.lp = lp;
        self.pb = pb;
        self.literal_probs.fill(0x400);
        if self.literal_probs.len() != (1usize << (lc + lp)) * 0x300 {
            self.literal_probs = vec![0x400; (1usize << (lc + lp)) * 0x300];
        }
        self.pos_slot = [[0x400; 64]; 4];
        self.align = [0x400; 16];
        self.pos_decoders = [0x400; 115];
        self.is_match = [0x400; 192];
        self.is_rep = [0x400; 12];
        self.is_rep_g0 = [0x400; 12];
        self.is_rep_g1 = [0x400; 12];
        self.is_rep_g2 = [0x400; 12];
        self.is_rep0_long = [0x400; 192];
        self.state = 0;
        self.rep = [0; 4];
        self.len_dec = LenDecoder::new();
        self.rep_len_dec = LenDecoder::new();
        Ok(())
    }

    pub(crate) fn props(&self) -> (u32, u32, u32) {
        (self.lc, self.lp, self.pb)
    }

    /// Decode one LZMA1 stream, appending to `out` until `out.len() == target_len`.
    /// `out` also serves as the dictionary history (a match may reference any position in it).
    pub(crate) fn decode(
        &mut self,
        data: &[u8],
        target_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let mut rd = RangeDecoder::new(data)?;
        while out.len() < target_len {
            let pos_state = out.len() & ((1usize << self.pb) - 1);

            // literal or match
            if !rd.decode_bit(&mut self.is_match[(self.state << 4) + pos_state]) {
                let b = self.decode_literal(&mut rd, out)?;
                out.push(b);
                self.state = if self.state < 4 {
                    0
                } else if self.state < 10 {
                    self.state - 3
                } else {
                    self.state - 6
                };
                continue;
            }

            let len: usize;
            if rd.decode_bit(&mut self.is_rep[self.state]) {
                // repeated distance
                if !rd.decode_bit(&mut self.is_rep_g0[self.state]) {
                    if !rd.decode_bit(&mut self.is_rep0_long[(self.state << 4) + pos_state]) {
                        // short rep: length 1
                        self.state = if self.state < 7 { 9 } else { 11 };
                        let dist = self.rep[0] + 1;
                        append_lz(out, 1, dist)?;
                        continue;
                    }
                    // rep0
                } else {
                    let idx = if !rd.decode_bit(&mut self.is_rep_g1[self.state]) {
                        1
                    } else if !rd.decode_bit(&mut self.is_rep_g2[self.state]) {
                        2
                    } else {
                        3
                    };
                    let d = self.rep[idx];
                    for i in (0..idx).rev() {
                        self.rep[i + 1] = self.rep[i];
                    }
                    self.rep[0] = d;
                }
                len = self.rep_len_dec.decode(&mut rd, pos_state)?;
                self.state = if self.state < 7 { 8 } else { 11 };
            } else {
                // new distance
                self.rep[3] = self.rep[2];
                self.rep[2] = self.rep[1];
                self.rep[1] = self.rep[0];
                len = self.len_dec.decode(&mut rd, pos_state)?;
                self.state = if self.state < 7 { 7 } else { 10 };
                let d = self.decode_distance(&mut rd, len)?;
                self.rep[0] = d;
                if d == 0xFFFF_FFFF {
                    // EOS marker
                    break;
                }
            }

            let full_len = len + 2;
            let dist = self.rep[0] + 1;
            append_lz(out, full_len, dist)?;
        }

        if out.len() < target_len {
            return Err(Error::msg(format!(
                "Insufficient LZMA decompression: {} < {}",
                out.len(),
                target_len
            )));
        }
        Ok(())
    }

    fn decode_literal(&mut self, rd: &mut RangeDecoder<'_>, out: &[u8]) -> Result<u8> {
        let prev = out.last().copied().unwrap_or(0) as usize;
        let lit_state =
            ((out.len() & ((1usize << self.lp) - 1)) << self.lc) + (prev >> (8 - self.lc));
        let base = lit_state * 0x300;
        let mut result = 1usize;

        if self.state >= 7 {
            // matched literal: use the history byte referenced by rep[0] as context
            let mpos = out
                .len()
                .checked_sub(self.rep[0] + 1)
                .ok_or_else(|| Error::msg("LZMA matched literal history out of bounds"))?;
            let mut match_byte = *out
                .get(mpos)
                .ok_or_else(|| Error::msg("LZMA matched literal history out of bounds"))?
                as usize;
            while result < 0x100 {
                let match_bit = (match_byte >> 7) & 1;
                match_byte <<= 1;
                let bit = rd
                    .decode_bit(&mut self.literal_probs[base + ((1 + match_bit) << 8) + result])
                    as usize;
                result = (result << 1) | bit;
                if match_bit != bit {
                    break;
                }
            }
        }
        while result < 0x100 {
            let bit = rd.decode_bit(&mut self.literal_probs[base + result]) as usize;
            result = (result << 1) | bit;
        }
        Ok((result - 0x100) as u8)
    }

    fn decode_distance(&mut self, rd: &mut RangeDecoder<'_>, len: usize) -> Result<usize> {
        let len_state = if len > 3 { 3 } else { len };
        let pos_slot = rd.bit_tree(&mut self.pos_slot[len_state], 6)? as usize;
        if pos_slot < 4 {
            return Ok(pos_slot);
        }
        let num_direct = (pos_slot >> 1) - 1;
        // Canonical form is `(2 | (pos_slot & 1)) << num_direct`; `2 ^ x` gives the
        // same result for 0/1 but does not express the intent.
        let mut dist = (2 | (pos_slot & 1)) << num_direct;
        if pos_slot < 14 {
            let off = dist - pos_slot;
            dist += rd.reverse_bit_tree(&mut self.pos_decoders, off, num_direct) as usize;
        } else {
            dist += (rd.get(num_direct - 4) as usize) << 4;
            dist += rd.reverse_bit_tree(&mut self.align, 0, 4) as usize;
        }
        Ok(dist)
    }
}

/// Rolling LZ copy: `dist` is 1-based (1 = previous byte), overlaps allowed.
fn append_lz(out: &mut Vec<u8>, len: usize, dist: usize) -> Result<()> {
    if dist == 0 || dist > out.len() {
        return Err(Error::msg(format!(
            "LZMA distance out of bounds: dist={dist}, history={}",
            out.len()
        )));
    }
    let start = out.len() - dist;
    for i in 0..len {
        let b = out[start + i];
        out.push(b);
    }
    Ok(())
}
