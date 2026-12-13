//! 纯 Rust LZMA1 解码器（range coder + 自适应概率 + LZ77 匹配），零外部依赖。
//!
//! 供 LZMA2 / xz 解压使用。算法参考 LZMA SDK 与 lzma-rs 的公开原理，独立重写。
//! 状态（概率表、rep 距离、state）可跨 chunk 延续，满足 LZMA2 多块语义。

use crate::error::{Error, Result};

// ---------------------------------------------------------------------------
// Range decoder（MSB-first 位流，range=0xFFFFFFFF 初始化）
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
            return Err(Error::msg("LZMA: range decoder 输入少于 5 字节"));
        }
        // 第 0 字节通常为 0；code 取随后 4 字节大端。
        let code = u32::from_be_bytes(data[1..5].try_into().expect("len>=5"));
        Ok(Self { data, pos: 5, range: 0xFFFF_FFFF, code })
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range < 0x0100_0000 {
            // 末尾之后补 0，避免末符号 normalize 越界误报。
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

    /// 正向 bit tree：从根节点 1 走 num_bits 层。probs 长度 >= 1<<num_bits。
    #[inline]
    fn bit_tree(&mut self, probs: &mut [u16], num_bits: usize) -> Result<u32> {
        let mut node = 1usize;
        for _ in 0..num_bits {
            let bit = self.decode_bit(&mut probs[node]) as usize;
            node = (node << 1) | bit;
        }
        Ok((node - (1 << num_bits)) as u32)
    }

    /// 反向 bit tree（低位先出）。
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
// 长度解码器
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; 16], // 每 pos_state 一棵 3 位树（probs[1..8]）
    mid: [[u16; 8]; 16],
    high: [u16; 256], // 8 位树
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

    /// 返回「去掉 min length(2) 之前」的长度分量（0..7 / 8..15 / 16..271）。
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
// LZMA 解码状态（可跨 chunk 延续）
// ---------------------------------------------------------------------------

/// LZMA 解码器状态。持有一份可跨 chunk 延续的概率模型与距离历史。
pub(crate) struct LzmaState {
    lc: u32,
    lp: u32,
    pb: u32,
    literal_probs: Vec<u16>, // (1 << (lc+lp)) 组，每组 0x300
    pos_slot: [[u16; 64]; 4], // 4 棵 6 位树
    align: [u16; 16], // 4 位反向树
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
                "LZMA 属性非法: lc={lc} lp={lp} pb={pb}（要求 lc<=8,lp<=4,pb<=4,lc+lp<=4）"
            )));
        }
        let mut s = Self {
            lc, lp, pb,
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
        let _ = &mut s; // 明确所有权
        Ok(s)
    }

    /// 重置概率模型与状态（属性可变化）。
    pub(crate) fn reset(&mut self, lc: u32, lp: u32, pb: u32) -> Result<()> {
        if lc > 8 || lp > 4 || pb > 4 || lc + lp > 4 {
            return Err(Error::msg("LZMA reset 属性非法"));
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

    /// 解码一段 LZMA1 流，追加到 `out`，直到 `out.len() == target_len`。
    /// `out` 同时充当字典历史（match 可引用其中任意位置）。
    pub(crate) fn decode(
        &mut self,
        data: &[u8],
        target_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let mut rd = RangeDecoder::new(data)?;
        while out.len() < target_len {
            let pos_state = out.len() & ((1usize << self.pb) - 1);

            // 字面量 or match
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
                // 重复距离
                if !rd.decode_bit(&mut self.is_rep_g0[self.state]) {
                    if !rd.decode_bit(&mut self.is_rep0_long[(self.state << 4) + pos_state]) {
                        // short rep：长度 1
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
                // 新距离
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
                "LZMA 解压不足: {} < {}",
                out.len(),
                target_len
            )));
        }
        Ok(())
    }

    fn decode_literal(&mut self, rd: &mut RangeDecoder<'_>, out: &[u8]) -> Result<u8> {
        let prev = out.last().copied().unwrap_or(0) as usize;
        let lit_state = ((out.len() & ((1usize << self.lp) - 1)) << self.lc)
            + (prev >> (8 - self.lc));
        let base = lit_state * 0x300;
        let mut result = 1usize;

        if self.state >= 7 {
            // matched literal：用 rep[0] 指向的历史字节做上下文
            let mpos = out.len().checked_sub(self.rep[0] + 1)
                .ok_or_else(|| Error::msg("LZMA matched literal 历史越界"))?;
            let mut match_byte = *out.get(mpos)
                .ok_or_else(|| Error::msg("LZMA matched literal 历史越界"))? as usize;
            while result < 0x100 {
                let match_bit = (match_byte >> 7) & 1;
                match_byte <<= 1;
                let bit = rd.decode_bit(&mut self.literal_probs[base + ((1 + match_bit) << 8) + result]) as usize;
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
        // 规范为 `(2 | (pos_slot & 1)) << num_direct`；`2 ^ x` 对 0/1 结果相同但不表意。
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

// ---------------------------------------------------------------------------
// Range encoder + LZMA1 编码器（LZMA2 / xz 压缩写侧）
// ---------------------------------------------------------------------------

/// LZMA 二进制范围编码器（与 [`RangeDecoder`] 严格对称）。
struct RangeEncoder {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    out: Vec<u8>,
}

impl RangeEncoder {
    fn new() -> Self {
        Self { low: 0, range: 0xFFFF_FFFF, cache: 0, cache_size: 1, out: Vec::new() }
    }

    #[inline]
    fn shift_low(&mut self) {
        // low 高 32 位为进位；低 32 位 < 0xFF000000 或存在进位时才输出 cache。
        if (self.low as u32) < 0xFF00_0000 || (self.low >> 32) != 0 {
            let carry = (self.low >> 32) as u8;
            let mut temp = self.cache;
            loop {
                self.out.push(temp.wrapping_add(carry));
                temp = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = (self.low >> 24) as u8;
        }
        self.cache_size += 1;
        // 规范语义：`low = (UInt32)low << 8` —— 必须按 32 位截断左移（高 8 位已存入 cache），
        // 写成 u64 左移会多保留 8 位导致整个位流错位。
        self.low = (self.low as u32).wrapping_shl(8) as u64;
    }

    #[inline]
    fn encode_bit(&mut self, prob: &mut u16, bit: bool) {
        let bound = (self.range >> 11) * (*prob as u32);
        if bit {
            self.low += bound as u64;
            self.range -= bound;
            *prob -= *prob >> 5;
        } else {
            self.range = bound;
            *prob += (0x800u16 - *prob) >> 5;
        }
        while self.range < 0x0100_0000 {
            self.range <<= 8;
            self.shift_low();
        }
    }

    /// 直接位（概率固定 1/2），用于大距离的高位。
    #[inline]
    fn encode_direct(&mut self, value: u32, nbits: usize) {
        for i in (0..nbits).rev() {
            self.range >>= 1;
            if (value >> i) & 1 != 0 {
                self.low += self.range as u64;
            }
            while self.range < 0x0100_0000 {
                self.range <<= 8;
                self.shift_low();
            }
        }
    }

    /// 正向 bit tree 编码（高位先出，与 `bit_tree` 解码对称）。
    #[inline]
    fn bit_tree(&mut self, probs: &mut [u16], num_bits: usize, value: u32) {
        let mut node = 1usize;
        for i in (0..num_bits).rev() {
            let bit = (value >> i) & 1 != 0;
            self.encode_bit(&mut probs[node], bit);
            node = (node << 1) | bit as usize;
        }
    }

    /// 反向 bit tree 编码（低位先出，与 `reverse_bit_tree` 解码对称）。
    #[inline]
    fn reverse_bit_tree(&mut self, probs: &mut [u16], offset: usize, num_bits: usize, value: u32) {
        let mut node = 1usize;
        for i in 0..num_bits {
            let bit = (value >> i) & 1 != 0;
            self.encode_bit(&mut probs[offset + node], bit);
            node = (node << 1) | bit as usize;
        }
    }

    /// 冲刷 5 字节并取输出。
    fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.out
    }
}

#[derive(Clone)]
struct LenEncoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; 16],
    mid: [[u16; 8]; 16],
    high: [u16; 256],
}

impl LenEncoder {
    fn new() -> Self {
        Self {
            choice: 0x400,
            choice2: 0x400,
            low: [[0x400; 8]; 16],
            mid: [[0x400; 8]; 16],
            high: [0x400; 256],
        }
    }

    fn encode(&mut self, rc: &mut RangeEncoder, len: usize, pos_state: usize) {
        if len < 8 {
            rc.encode_bit(&mut self.choice, false);
            rc.bit_tree(&mut self.low[pos_state], 3, len as u32);
        } else if len < 16 {
            rc.encode_bit(&mut self.choice, true);
            rc.encode_bit(&mut self.choice2, false);
            rc.bit_tree(&mut self.mid[pos_state], 3, (len - 8) as u32);
        } else {
            rc.encode_bit(&mut self.choice, true);
            rc.encode_bit(&mut self.choice2, true);
            rc.bit_tree(&mut self.high, 8, (len - 16) as u32);
        }
    }
}

/// LZMA1 编码状态。与 [`LzmaState`] 的概率表布局逐字段一致。
pub(crate) struct LzmaEncoder {
    lc: u32,
    lp: u32,
    pb: u32,
    literal_probs: Vec<u16>,
    pos_slot: [[u16; 64]; 4],
    align: [u16; 16],
    pos_decoders: [u16; 115],
    is_match: [u16; 192],
    is_rep: [u16; 12],
    // 编码器当前只产出新距离 match（不产 rep match）；保留字段以与解码器布局一致，
    // 后续加 rep 匹配优化时直接可用。
    #[allow(dead_code)]
    is_rep_g0: [u16; 12],
    #[allow(dead_code)]
    is_rep_g1: [u16; 12],
    #[allow(dead_code)]
    is_rep_g2: [u16; 12],
    #[allow(dead_code)]
    is_rep0_long: [u16; 192],
    state: usize,
    rep: [usize; 4],
    len_enc: LenEncoder,
}

impl LzmaEncoder {
    pub(crate) fn new(lc: u32, lp: u32, pb: u32) -> Result<Self> {
        if lc > 8 || lp > 4 || pb > 4 || lc + lp > 4 {
            return Err(Error::msg(format!(
                "LZMA 编码属性非法: lc={lc} lp={lp} pb={pb}"
            )));
        }
        Ok(Self {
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
            len_enc: LenEncoder::new(),
        })
    }

    /// LZMA props 字节（lc/lp/pb 编码）。
    pub(crate) fn props_byte(&self) -> u8 {
        ((self.pb * 5 + self.lp) * 9 + self.lc) as u8
    }

    fn encode_literal(
        &mut self,
        rc: &mut RangeEncoder,
        out: &[u8],
        prev_byte: u8,
        b: u8,
    ) -> Result<()> {
        // chunk 内 out 为空时，literal context 必须用上一 chunk 的末字节，
        // 否则与解码器的全局历史视图不一致（LZMA2 多 chunk 语义）。
        let prev = if out.is_empty() { prev_byte } else { out[out.len() - 1] } as usize;
        let lit_state = ((out.len() & ((1usize << self.lp) - 1)) << self.lc)
            + (prev >> (8 - self.lc));
        let base = lit_state * 0x300;
        let byte = b as usize;
        let mut node = 1usize;
        let mut bitpos: i32 = 7;

        if self.state >= 7 {
            // matched literal：上下文与解码器一致（用 rep[0] 指向的历史字节）。
            // 注意 match_byte 保持 usize 不截断——与解码器 `match_byte <<= 1` 行为一致，
            // 因此 `>> 7` 依次取出原始字节的 bit7..bit0。
            let mpos = out
                .len()
                .checked_sub(self.rep[0] + 1)
                .ok_or_else(|| Error::msg("LZMA 编码 matched literal 历史越界"))?;
            let mut match_byte = *out
                .get(mpos)
                .ok_or_else(|| Error::msg("LZMA 编码 matched literal 历史越界"))? as usize;
            while node < 0x100 {
                let match_bit = (match_byte >> 7) & 1;
                match_byte <<= 1;
                let bit = (byte >> bitpos) & 1;
                rc.encode_bit(
                    &mut self.literal_probs[base + ((1 + match_bit) << 8) + node],
                    bit != 0,
                );
                node = (node << 1) | bit;
                bitpos -= 1;
                if match_bit != bit {
                    break;
                }
            }
        }
        while node < 0x100 {
            let bit = (byte >> bitpos) & 1;
            rc.encode_bit(&mut self.literal_probs[base + node], bit != 0);
            node = (node << 1) | bit;
            bitpos -= 1;
        }
        Ok(())
    }

    /// 编码一个符号为字面量。
    fn sym_literal(
        &mut self,
        rc: &mut RangeEncoder,
        out: &[u8],
        prev_byte: u8,
        b: u8,
    ) -> Result<()> {
        let pos_state = out.len() & ((1usize << self.pb) - 1);
        rc.encode_bit(&mut self.is_match[(self.state << 4) + pos_state], false);
        self.encode_literal(rc, out, prev_byte, b)?;
        self.state = if self.state < 4 {
            0
        } else if self.state < 10 {
            self.state - 3
        } else {
            self.state - 6
        };
        Ok(())
    }

    /// 编码一个「新距离」匹配（dist0 为 0-based 距离）。
    fn sym_match(&mut self, rc: &mut RangeEncoder, out: &[u8], len: usize, dist0: usize) -> Result<()> {
        let pos_state = out.len() & ((1usize << self.pb) - 1);
        rc.encode_bit(&mut self.is_match[(self.state << 4) + pos_state], true);
        rc.encode_bit(&mut self.is_rep[self.state], false);

        self.rep[3] = self.rep[2];
        self.rep[2] = self.rep[1];
        self.rep[1] = self.rep[0];
        self.rep[0] = dist0;

        let len0 = len - 2;
        self.len_enc.encode(rc, len0, pos_state);
        self.encode_distance(rc, dist0, len0);
        self.state = if self.state < 7 { 7 } else { 10 };
        Ok(())
    }

    fn encode_distance(&mut self, rc: &mut RangeEncoder, dist0: usize, len0: usize) {
        let len_state = len0.min(3);
        let (slot, num_direct) = pos_slot_of(dist0);
        rc.bit_tree(&mut self.pos_slot[len_state], 6, slot as u32);
        if slot < 4 {
            return;
        }
        let base = (2 | (slot & 1)) << num_direct;
        let rem = dist0 - base;
        if slot < 14 {
            rc.reverse_bit_tree(
                &mut self.pos_decoders,
                base - slot,
                num_direct,
                rem as u32,
            );
        } else {
            rc.encode_direct((rem >> 4) as u32, num_direct - 4);
            rc.reverse_bit_tree(&mut self.align, 0, 4, (rem & 0xF) as u32);
        }
    }

    /// 压缩整块数据（单 chunk，不引用 chunk 外历史），返回 LZMA1 流。
    /// `prev_byte` 为 chunk 起点之前的最后一字节（首个 chunk 传 0），用于 literal context。
    pub(crate) fn compress_block(&mut self, data: &[u8], prev_byte: u8) -> Result<Vec<u8>> {
        const HASH_BITS: u32 = 15;
        const HASH_SIZE: usize = 1 << HASH_BITS;
        const MIN_MATCH: usize = 3;
        const MAX_MATCH: usize = 273;
        const MAX_CHAIN: usize = 48;

        let mut rc = RangeEncoder::new();
        let mut head = vec![u32::MAX; HASH_SIZE];
        let mut prev = vec![u32::MAX; data.len().max(1)];

        let hash_at = |p: usize| -> usize {
            let v = (data[p] as u32)
                | ((data[p + 1] as u32) << 8)
                | ((data[p + 2] as u32) << 16);
            (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
        };

        let mut pos = 0usize;
        while pos < data.len() {
            let mut best_len = 0usize;
            let mut best_dist = 0usize;
            if pos + MIN_MATCH <= data.len() {
                let h = hash_at(pos);
                let mut cand = head[h];
                let mut chain = 0usize;
                while cand != u32::MAX && chain < MAX_CHAIN {
                    let c = cand as usize;
                    if c >= pos {
                        break;
                    }
                    let dist0 = pos - c - 1;
                    if dist0 >= (1usize << 21) {
                        break; // 超出本实现字典范围
                    }
                    let max = MAX_MATCH.min(data.len() - pos);
                    let mut ml = 0usize;
                    while ml < max && data[c + ml] == data[pos + ml] {
                        ml += 1;
                    }
                    if ml > best_len {
                        best_len = ml;
                        best_dist = dist0;
                        if ml >= MAX_MATCH {
                            break;
                        }
                    }
                    cand = prev[c];
                    chain += 1;
                }
            }

            if best_len >= MIN_MATCH {
                self.sym_match(&mut rc, &data[..pos], best_len, best_dist)?;
                let end = (pos + best_len).min(data.len());
                let mut q = pos;
                while q < end {
                    if q + MIN_MATCH <= data.len() {
                        let h = hash_at(q);
                        prev[q] = head[h];
                        head[h] = q as u32;
                    }
                    q += 1;
                }
                pos += best_len;
            } else {
                self.sym_literal(&mut rc, &data[..pos], prev_byte, data[pos])?;
                if pos + MIN_MATCH <= data.len() {
                    let h = hash_at(pos);
                    prev[pos] = head[h];
                    head[h] = pos as u32;
                }
                pos += 1;
            }
        }
        Ok(rc.finish())
    }
}

/// 由 0-based 距离计算 pos_slot 与直接位数量。
fn pos_slot_of(dist0: usize) -> (usize, usize) {
    if dist0 < 4 {
        return (dist0, 0);
    }
    let n = (usize::BITS - 1 - dist0.leading_zeros()) as usize; // floor(log2)
    let slot = (n << 1) | ((dist0 >> (n - 1)) & 1);
    let num_direct = (slot >> 1) - 1;
    (slot, num_direct)
}

/// 滚动拷贝 LZ 匹配：dist 为 1-based 距离（1=上一字节），支持重叠。
fn append_lz(out: &mut Vec<u8>, len: usize, dist: usize) -> Result<()> {    if dist == 0 || dist > out.len() {
        return Err(Error::msg(format!(
            "LZMA 距离越界: dist={dist}, 历史={}",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_init_and_reset() {
        let mut s = LzmaState::new(3, 0, 2).unwrap();
        assert_eq!(s.props(), (3, 0, 2));
        s.reset(2, 1, 2).unwrap();
        assert_eq!(s.props(), (2, 1, 2));
        assert!(LzmaState::new(5, 0, 2).is_err(), "lc+lp>4 应拒绝");
    }

    #[test]
    fn append_lz_overlap() {
        let mut out = b"abc".to_vec();
        append_lz(&mut out, 6, 1).unwrap();
        assert_eq!(out, b"abccccccc");
    }

    #[test]
    fn append_lz_rejects_bad_dist() {
        let mut out = b"a".to_vec();
        assert!(append_lz(&mut out, 1, 5).is_err());
    }
}
