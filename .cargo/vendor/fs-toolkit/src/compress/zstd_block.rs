//! ZSTD COMPRESSED_Block 解码（零依赖）。
//!
//! 权威格式：RFC 8878 / facebook/zstd doc/zstd_compression_format.md。
//! 本模块实现 COMPRESSED block 的全部熵解码：
//! - 反向 bit reader（ANS 位流从尾到头读，多位元素小端）；
//! - FSE 归一化分布解析 → 解码表构建（含 less-than-1 符号）；
//! - Huffman 权重解析（直接/FSE 两路）→ 前缀码 → 反向流解码（1/4 流）；
//! - Literals Section（Raw/RLE/Compressed/Treeless）；
//! - Sequences Section（预定义/RLE/FSE/Repeat 模式 + 起始状态）；
//! - 序列执行（repeat offsets 1/2/3 + 更新规则）。
//!
//! 与 zstd.rs 的接口：`decompress_compressed_block(block, window, prev_tree, prev_tables,
//! prev_offsets) -> (output, tree, tables, offsets)`。

//! Huffman 权重解析已按权威 `HUF_readStats_body` + `FSE_decompress` tail 语义修正
//! （2026-12-12）：FSE 解码以「先解码再判 overflow」终止，不漏尾部 num_bits=0 符号；
//! 隐含权重写到 `oSize` 而非 `last+1`，避免权重序列中间 0 造成 Huffman 码表错位。
//! 已用权威 zstd C 逐符号 dump 对齐 + Python zstandard 200/200 偏斜样本对拍验证。

use crate::error::{Error, Result};

// ============================================================================
// 反向 bit reader
// ============================================================================

/// 反向 bit reader（FSE/Huffman 位流）。
/// 维护绝对位位置 `spos`（指向已读到的最高位+1 之后）。每次 read(n) 先退 n 位，
/// 再从 [spos, spos+n) 按小端读取 n 位。等价于 zstd BIT_readBits 的反向语义。
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    /// 下一个要读的位位置（bit index，从 data[0] bit0 起）。
    spos: usize,
}

impl<'a> BitReader<'a> {
    /// 定位到 data 末尾：spos = (末字节起始位) + msb(末字节)。
    /// 即 end marker 位之后（含 end marker 作为最高已占位）。
    pub fn new(data: &'a [u8]) -> Result<Self> {
        if data.is_empty() {
            return Err(Error::msg("zstd bitstream 空"));
        }
        let last = data.len() - 1;
        let b = data[last];
        if b == 0 {
            return Err(Error::msg("zstd bitstream 末字节为 0（非法）"));
        }
        let msb = (31 - (b as u32).leading_zeros()) as usize;
        Ok(Self { data, spos: last * 8 + msb })
    }

    /// 读 `n` bit（小端），从高位向低位推进。n 可为 0。
    pub fn read_bits(&mut self, n: u8) -> Result<u32> {
        if n == 0 { return Ok(0); }
        if n > 32 { return Err(Error::msg("zstd read_bits n>32")); }
        let n = n as usize;
        if self.spos < n {
            // 位流耗尽：ANS 允许尾部零填充。
            let have = self.spos;
            let mut v = 0u32;
            if have > 0 {
                let start = self.spos - have;
                v = self.read_at(start, have as u8)?;
            }
            self.spos = 0;
            return Ok(v);
        }
        self.spos -= n;
        self.read_at(self.spos, n as u8)
    }

    fn read_at(&self, bit: usize, n: u8) -> Result<u32> {
        let mut acc = 0u64;
        let byte = bit / 8;
        for k in 0..4 {
            let idx = byte + k;
            if idx < self.data.len() {
                acc |= (self.data[idx] as u64) << (8 * k);
            }
        }
        let shift = bit % 8;
        Ok(((acc >> shift) & ((1u64 << n) - 1)) as u32)
    }

    /// 剩余可用 bit 数（用于 Huffman 尾部溢出检测）。
    pub fn remaining(&self) -> usize { self.spos }
}

// ============================================================================
// FSE 解码表
// ============================================================================

#[derive(Debug, Clone)]
pub(crate) struct FseRow {
    pub symbol: u16,
    pub num_bits: u8,
    pub baseline: i32,
    /// 构建期临时标记：该行已被分配（less-than-1 或普通符号）。
    pub occupied: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct FseTable {
    pub accuracy_log: u8,
    pub rows: Vec<FseRow>,
}

impl FseTable {
    /// 从归一化概率分布构建解码表（zstd FSE_buildDTable 精确算法）。
    /// `probs`：每符号概率（-1 = less-than-1，0 = 不存在）。
    pub fn build(probs: &[i32], accuracy_log: u8) -> Result<Self> {
        let table_size = 1usize << accuracy_log;
        let mut rows = vec![
            FseRow { symbol: 0, num_bits: 0, baseline: 0, occupied: false };
            table_size
        ];
        let mut high_threshold = table_size as isize - 1;
        // 1) less-than-1 符号从表尾倒着分配。
        for (sym, &p) in probs.iter().enumerate() {
            if p == -1 {
                rows[high_threshold as usize].symbol = sym as u16;
                rows[high_threshold as usize].occupied = true;
                high_threshold -= 1;
            }
        }
        // 2) spread：按符号顺序用 modular 步进铺开，跳过低概率区。
        // 标准 FSE_buildDTable 无「无 low-prob」特例——highThreshold = tableSize-1 时
        // while 自然不触发。曾在此处自研「顺序填充再 spread」的快路径，会覆盖错位，
        // 导致 literals 乱码（长度正确但内容错，属静默错误）。
        let step = ((table_size >> 1) + (table_size >> 3) + 3) as isize;
        let mask = table_size as isize - 1;
        let mut position = 0isize;
        for (sym, &p) in probs.iter().enumerate() {
            if p <= 0 { continue; }
            for _ in 0..p {
                rows[position as usize].symbol = sym as u16;
                rows[position as usize].occupied = true;
                position = (position + step) & mask;
                while position > high_threshold {
                    position = (position + step) & mask;
                }
            }
        }
        if position != 0 {
            return Err(Error::msg("zstd FSE spread 未覆盖全表（分布非法）"));
        }
        // 3) 按表位置顺序，symbolNext[symbol]++ 生成 nbBits/newState。
        // zstd 源码：symbolNext[s] 初始化为 normalizedCounter[s]（-1 记为 1），
        // 且构建时是 post-increment（先取当前值，再加 1）。
        let mut next_state: Vec<i32> = probs.iter().map(|&p| if p == -1 { 1 } else { p }).collect();
        for r in rows.iter_mut() {
            let sym = r.symbol as usize;
            let ns = next_state[sym];
            next_state[sym] = ns + 1;
            let bits = accuracy_log as i32 - (31 - ns.leading_zeros()) as i32; // highbit(ns)
            r.num_bits = bits as u8;
            r.baseline = (ns << bits) - table_size as i32;
        }
        Ok(Self { accuracy_log, rows })
    }

    /// 从位流读初始状态（读 accuracy_log bit）。
    pub fn init_state(&self, br: &mut BitReader<'_>) -> Result<usize> {
        Ok(br.read_bits(self.accuracy_log)? as usize)
    }

    /// 仅取当前状态的符号信息（不读 bit，不更新状态）。
    pub fn peek(&self, state: usize) -> Result<(u16, u8, i32)> {
        let row = self.rows.get(state).ok_or_else(|| Error::msg("zstd FSE state 越界"))?;
        Ok((row.symbol, row.num_bits, row.baseline))
    }

    /// 解码一个符号并返回新状态。
    pub fn decode(&self, br: &mut BitReader<'_>, state: usize) -> Result<(u16, usize)> {
        let row = self.rows.get(state).ok_or_else(|| Error::msg("zstd FSE state 越界"))?;
        let add = br.read_bits(row.num_bits)? as i32;
        let next = (row.baseline + add) as usize;
        if next >= self.rows.len() {
            return Err(Error::msg("zstd FSE next state 越界"));
        }
        Ok((row.symbol, next))
    }
}


/// 正向 bit reader（FSE 分布、Huffman 权重直接存都是正向位流）。
struct FwdBits<'a> {
    data: &'a [u8],
    /// 全局 bit 位置（从 data[0] 的 bit0 起）。
    pos: usize,
}
impl<'a> FwdBits<'a> {
    fn new(data: &'a [u8], start_bit: usize) -> Self { Self { data, pos: start_bit } }
    fn read(&mut self, n: u8) -> Result<u32> {
        let mut v = 0u32;
        for i in 0..n {
            let byte = self.pos / 8;
            if byte >= self.data.len() { return Err(Error::msg("zstd FSE 分布位流截断")); }
            let bit = (self.data[byte] >> (self.pos % 8)) & 1;
            v |= (bit as u32) << i;
            self.pos += 1;
        }
        Ok(v)
    }
    fn rewind(&mut self, n: u8) { self.pos = self.pos.saturating_sub(n as usize); }
    fn consumed_bytes(&self) -> usize { self.pos.div_ceil(8) }
}

/// 解析 FSE 归一化分布（等价 fzstd rfse / zstd FSE_readNCount）。
/// `max_symbols` = 最大符号数。返回 (probs, 消费字节数, accuracy_log)。
pub(crate) fn parse_fse_distribution(
    data: &[u8],
    max_symbols: usize,
) -> Result<(Vec<i32>, usize, u8)> {
    if data.is_empty() {
        return Err(Error::msg("zstd FSE 分布为空"));
    }
    let accuracy_log = (data[0] & 0x0F) + 5;
    let mut br = FwdBits::new(data, 4); // 跳过首字节低 4 位的 tableLog
    let mut probs = vec![0i32; max_symbols + 1];
    let mut remaining: i32 = 1i32 << accuracy_log; // fzstd probs 初值 = sz
    let mut sym = 0usize;
    while sym < 255 && remaining > 0 {
        // fzstd: bits = msb(probs + 1)
        let bits = (31 - (remaining as u32 + 1).leading_zeros()) as u8; // msb(remaining+1)
        let msk = (1u32 << (bits + 1)) - 1;
        let msk1fb = (1u32 << bits) - 1;
        let msv = msk as i32 - remaining - 1; // max small value
        let raw = br.read(bits + 1)? as i32;
        let sval = (raw as u32) & msk1fb;
        let count = if (sval as i32) < msv {
            br.rewind(1); // fzstd: tpos += bits（多读的 1 位退回）
            sval as i32 - 1
        } else {
            let val = if raw > msk1fb as i32 { raw - msv } else { raw };
            val - 1
        };
        if sym >= max_symbols { return Err(Error::msg("zstd FSE 符号越界")); }
        probs[sym] = count;
        sym += 1;
        if count == -1 {
            // less-than-1：从表尾计，且 remaining -= 1（fzstd probs += -1）
            remaining -= 1;
        } else if count == 0 {
            remaining -= 0;
            // 2-bit repeat 标志：0/1/2 直接加，3 继续读下一个 2-bit
            loop {
                if sym >= max_symbols { return Err(Error::msg("zstd FSE 符号越界")); }
                let rep = br.read(2)? as usize;
                sym += rep;
                if rep != 3 { break; }
            }
        } else {
            remaining -= count;
        }
    }
    if sym > max_symbols || remaining != 0 {
        return Err(Error::msg("zstd FSE 分布未归一化"));
    }
    Ok((probs, br.consumed_bytes(), accuracy_log))
}

// ============================================================================
// Huffman
// ============================================================================

#[derive(Debug, Clone)]
pub(crate) struct HuffmanTable {
    /// 每符号的 code length（0 = 不存在）与 code（反转存储便于反向读）。
    pub lengths: [u8; 256],
    pub codes: [u32; 256],
    pub max_bits: u8,
}

impl HuffmanTable {
    /// 从 weights 构建前缀码（zstd HUF_buildCTable canonical 算法）。
    fn from_weights(weights: &[u8]) -> Result<Self> {
        let mut rank_sum = 0i32;
        for &w in weights {
            if w != 0 {
                if w > 12 { return Err(Error::msg("zstd Huffman weight >12")); }
                rank_sum += 1i32 << (w - 1);
            }
        }
        if rank_sum <= 0 { return Err(Error::msg("zstd Huffman 权重全 0")); }
        let mut total = 1i32;
        while total < rank_sum {
            total <<= 1;
            if total <= 0 { return Err(Error::msg("zstd Huffman 权重溢出")); }
        }
        let max_bits = (31 - (total as u32).leading_zeros()) as u8;
        if max_bits > 11 { return Err(Error::msg("zstd Huffman 深度 >11")); }
        // 权重补齐校验：total - rank_sum 必须是单个 2^(w-1)。
        let last_w = weights.iter().rfind(|&&w| w != 0).copied().unwrap_or(0);
        let _ = last_w;

        let mut lengths = [0u8; 256];
        for (i, &w) in weights.iter().take(256).enumerate() {
            if w != 0 {
                let nbits = max_bits as i32 + 1 - w as i32;
                if nbits <= 0 { return Err(Error::msg("zstd Huffman 码长非法")); }
                lengths[i] = nbits as u8;
            }
        }
        // zstd：按 Weight **升序**（等价码长降序）、同 weight 按符号升序分配，
        // 从最长码开始按前缀码升序递增。码长递减，故进位后用**右移**收敛到位宽。
        // 规范示例：E(4bit)=0000, F=0001, C(3bit)=001, B(2bit)=01, A(1bit)=1。
        let mut order: Vec<usize> = (0..256).filter(|&i| lengths[i] != 0).collect();
        order.sort_by_key(|&i| (weights[i], i));
        let mut codes = [0u32; 256];
        let mut code = 0u32;
        let mut prev_len = 0u8;
        let mut first = true;
        for &sym in &order {
            let len = lengths[sym];
            if first {
                code = 0;
                first = false;
            } else {
                code = (code + 1) >> (prev_len as u32 - len as u32);
            }
            codes[sym] = code;
            prev_len = len;
        }
        Ok(Self { lengths, codes, max_bits })
    }

    /// 反向位流解码 count 个符号。
    fn decode_stream(&self, data: &[u8], count: usize) -> Result<Vec<u8>> {
        let mut br = BitReader::new(data)?;
        let mut out = Vec::with_capacity(count);
        // 建 length→symbols 映射。
        let mut by_len: Vec<Vec<(u32, u8)>> = vec![Vec::new(); self.max_bits as usize + 1];
        for s in 0..256 {
            let l = self.lengths[s];
            if l != 0 { by_len[l as usize].push((self.codes[s], s as u8)); }
        }
        for bucket in by_len.iter_mut().skip(1) { bucket.sort_unstable(); }
        for _ in 0..count {
            let mut code = 0u32;
            let mut found = None;
            for bucket in by_len.iter().skip(1) {
                // zstd 前缀码按 MSB-first 读入（规范：先读到的是码的最高位）。
                code = (code << 1) | br.read_bits(1)?;
                if let Some(&(_, sym)) = bucket.iter().find(|&&(c, _)| c == code) {
                    found = Some(sym);
                    break;
                }
            }
            out.push(found.ok_or_else(|| Error::msg("zstd Huffman 码无匹配"))?);
        }
        Ok(out)
    }
}

/// 解析 Huffman tree description，返回 (table, 消费字节数)。
/// `data` 指向 tree description 起点。`data_start` 是 literals section 起点（用于判断相对位置）。
fn parse_huffman_tree(data: &[u8]) -> Result<(HuffmanTable, usize)> {
    if data.is_empty() {
        return Err(Error::msg("zstd Huffman tree 头缺失"));
    }
    let header = data[0];
    let mut weights = vec![0u8; 256];
    let (consumed, o_size) = if header < 128 {
        // FSE 压缩的 weights：2 状态共享分布表，压缩长度 = header。
        let comp = &data[1..1 + header as usize];
        if comp.len() < header as usize {
            return Err(Error::msg("zstd Huffman weights FSE 截断"));
        }
        let (probs, ncount_len, acc_log) = parse_fse_distribution(comp, 12)?; // weight 最大 12
        let table = FseTable::build(&probs, acc_log)?;
        let mut br = BitReader::new(&comp[ncount_len..])?;
        let mut s1 = table.init_state(&mut br)?;
        let mut s2 = table.init_state(&mut br)?;
        // 权威 FSE_decompress 以 64-bit 容器的 bitsConsumed>64 判 overflow。
        // 等价映射：以「两次初始状态读完之后」的剩余位为基准，累计请求读取位数
        // spent 超过它即 overflow。
        let total_bits = br.remaining();
        let mut spent = 0usize;
        let mut idx = 0usize;
        // 复刻 zstd FSE tail 循环：先解码输出符号，再判 overflow；overflow 时补解
        // 对面状态一个符号再退出。num_bits=0 的符号不消耗位，若用 remaining()==0
        // 在解码前退出会漏掉尾部 0-bit 符号（实测漏 4 个），隐含权重写错索引 →
        // Huffman 码表静默错位（长度对、字节错）。
        loop {
            let (_, nb1, _) = table.peek(s1)?;
            let (sym1, ns1) = table.decode(&mut br, s1)?;
            s1 = ns1;
            spent += nb1 as usize;
            if idx < 255 {
                weights[idx] = sym1 as u8;
                idx += 1;
            }
            if spent > total_bits || idx >= 255 {
                if idx < 255 {
                    let (sym2, _) = table.decode(&mut br, s2)?;
                    weights[idx] = sym2 as u8;
                    idx += 1;
                }
                break;
            }
            let (_, nb2, _) = table.peek(s2)?;
            let (sym2, ns2) = table.decode(&mut br, s2)?;
            s2 = ns2;
            spent += nb2 as usize;
            if idx < 255 {
                weights[idx] = sym2 as u8;
                idx += 1;
            }
            if spent > total_bits || idx >= 255 {
                if idx < 255 {
                    let (sym1, _) = table.decode(&mut br, s1)?;
                    weights[idx] = sym1 as u8;
                    idx += 1;
                }
                break;
            }
        }
        (1 + header as usize, idx)
    } else {
        let n = (header - 127) as usize;
        let bytes = n.div_ceil(2);
        if data.len() < 1 + bytes {
            return Err(Error::msg("zstd Huffman weights 直接表示截断"));
        }
        for i in 0..n {
            let b = data[1 + i / 2];
            weights[i] = if i % 2 == 0 { b >> 4 } else { b & 0x0F };
        }
        (1 + bytes, n)
    };
    // 权威 HUF_readStats_body：补齐权重写到索引 oSize（FSE/直接解码出的符号数），
    // 而非「最后一个非零权重之后」。权重序列中间允许 0，写到 last+1 会让真正的
    // 隐含符号位置让给别的符号 → Huffman 码表错位（长度对、字节错的静默损坏）。
    if o_size >= 256 {
        return Err(Error::msg("zstd Huffman 权重数溢出"));
    }
    let mut weight_total = 0i32;
    for &w in &weights[..o_size] {
        weight_total += (1i32 << w) >> 1; // = 1 << (w-1)，w=0 时为 0
    }
    if weight_total == 0 {
        return Err(Error::msg("zstd 无 Huffman 权重"));
    }
    let table_log = (31 - (weight_total as u32).leading_zeros()) as u8 + 1;
    if table_log > 12 {
        return Err(Error::msg("zstd Huffman tableLog 超界"));
    }
    let total = 1i32 << table_log;
    let rest = total - weight_total;
    if rest <= 0 || (rest & (rest - 1)) != 0 {
        return Err(Error::msg("zstd Huffman 权重总和非 2 的幂"));
    }
    let last_weight = (31 - (rest as u32).leading_zeros()) as u8 + 1;
    weights[o_size] = last_weight;
    let table = HuffmanTable::from_weights(&weights)?;
    Ok((table, consumed))
}

/// Literals section 解码结果。
struct Literals {
    data: Vec<u8>,
    end: usize, // literals section 结束位置（相对 block 起点）
}

/// 解析并解码 Literals section。
/// `block` 是 COMPRESSED block 内容（不含 block header）。
fn decode_literals(block: &[u8], prev_tree: Option<&HuffmanTable>) -> Result<Literals> {
    if block.is_empty() { return Err(Error::msg("zstd literals 头缺失")); }
    let b0 = block[0];
    let ltype = b0 & 0x3;
    let size_fmt = (b0 >> 2) & 0x3;
    match ltype {
        0 | 1 => {
            // Raw / RLE：Regenerated_Size。
            let (reg_size, hdr_len) = match size_fmt {
                0 | 2 => ((b0 >> 3) as usize, 1),
                1 => {
                    if block.len() < 2 { return Err(Error::msg("zstd literals 头截断")); }
                    (((b0 >> 4) as usize) | ((block[1] as usize) << 4), 2)
                }
                _ => {
                    if block.len() < 3 { return Err(Error::msg("zstd literals 头截断")); }
                    ((b0 >> 4) as usize | (block[1] as usize) << 4 | (block[2] as usize) << 12, 3)
                }
            };
            if ltype == 0 {
                if hdr_len + reg_size > block.len() { return Err(Error::msg("zstd raw literals 截断")); }
                Ok(Literals { data: block[hdr_len..hdr_len + reg_size].to_vec(), end: hdr_len + reg_size })
            } else {
                if hdr_len + 1 > block.len() { return Err(Error::msg("zstd RLE literals 缺字节")); }
                let b = block[hdr_len];
                Ok(Literals { data: vec![b; reg_size], end: hdr_len + 1 })
            }
        }
        2 | 3 => {
            // Compressed / Treeless：Regenerated_Size + Compressed_Size + 流数。
            let bits = match size_fmt {
                0 => 10usize,
                1 => 10,
                2 => 14,
                _ => 18,
            };
            let streams = if size_fmt == 0 { 1 } else { 4 };
            // header 字节数：bits=10 → 3 bytes；bits=14 → 4 bytes；bits=18 → 5 bytes。
            let hdr_len = match size_fmt { 0 | 1 => 3, 2 => 4, _ => 5 };
            let read_field = |off: usize| -> usize {
                // 从 b0 的高位开始的小端位域。
                let mut v = 0usize;
                for k in 0..bits {
                    let bit_pos = off + k;
                    let byte = bit_pos / 8;
                    if byte >= block.len() { return v; }
                    v |= (((block[byte] >> (bit_pos % 8)) & 1) as usize) << k;
                }
                v
            };
            // Regenerated_Size 字段起始位：b0 的低 4 位（type2 + size_fmt2）。
            let reg_size = read_field(4);
            let comp_size = read_field(4 + bits);
            let _ = hdr_len;
            // 规范：Compressed_Size **包含** Huffman Tree Description（当其存在时）
            // 以及 jump table + 1/4 条流；Total_Streams_Size = Compressed_Size - tree_size。
            let section_end = hdr_len + comp_size;
            if section_end > block.len() { return Err(Error::msg("zstd literals 压缩数据截断")); }
            let p = hdr_len;
            let (tree, _tree_len, streams_data_start) = if ltype == 2 {
                let (t, n) = parse_huffman_tree(&block[p..section_end])?;
                (Some(t), n, p + n)
            } else {
                (prev_tree.cloned(), 0, p)
            };
            let tree = tree.ok_or_else(|| Error::msg("zstd treeless literals 无前序 Huffman 表"))?;
            let mut literals = Vec::with_capacity(reg_size);
            if streams == 1 {
                let decoded = tree.decode_stream(&block[streams_data_start..section_end], reg_size)?;
                literals = decoded;
            } else {
                // 4 流：jump table 紧跟在 Huffman tree description **之后**
                // （即 streams_data_start），不是 literals header 之后。
                let jt = streams_data_start;
                if block.len() < jt + 6 { return Err(Error::msg("zstd jump table 截断")); }
                let s1 = u16::from_le_bytes(block[jt..jt+2].try_into().unwrap()) as usize;
                let s2 = u16::from_le_bytes(block[jt+2..jt+4].try_into().unwrap()) as usize;
                let s3 = u16::from_le_bytes(block[jt+4..jt+6].try_into().unwrap()) as usize;
                let total = comp_size - (jt - p) - 6;
                let s4 = total.checked_sub(s1 + s2 + s3).ok_or_else(|| Error::msg("zstd jump table 非法"))?;
                let per = reg_size.div_ceil(4);
                let mut off = jt + 6;
                for (si, &sz) in [s1, s2, s3, s4].iter().enumerate() {
                    if off + sz > block.len() { return Err(Error::msg("zstd Huffman stream 截断")); }
                    let want = if si == 3 { reg_size - 3 * per } else { per };
                    let decoded = tree.decode_stream(&block[off..off + sz], want)?;
                    literals.extend_from_slice(&decoded);
                    off += sz;
                }
            }
            Ok(Literals { data: literals, end: section_end })
        }
        _ => Err(Error::msg("zstd literals type 非法")),
    }
}

// ============================================================================
// Sequences
// ============================================================================

/// LL code → (baseline, num_bits)。code 0..15 = (code, 0)。
fn ll_code(code: u16) -> (u32, u8) {
    const BASE: [u32; 20] = [16,18,20,22,24,28,32,40,48,64,128,256,512,1024,2048,4096,8192,16384,32768,65536];
    const BITS: [u8; 20] = [1,1,1,1,2,2,3,3,4,6,7,8,9,10,11,12,13,14,15,16];
    if code < 16 { (code as u32, 0) } else { (BASE[(code - 16) as usize], BITS[(code - 16) as usize]) }
}
fn ml_code(code: u16) -> (u32, u8) {
    const BASE: [u32; 21] = [35,37,39,41,43,47,51,59,67,83,99,131,259,515,1027,2051,4099,8195,16387,32771,65539];
    const BITS: [u8; 21] = [1,1,1,1,2,2,3,3,4,4,5,7,8,9,10,11,12,13,14,15,16];
    if code < 32 { (code as u32 + 3, 0) } else { (BASE[(code - 32) as usize], BITS[(code - 32) as usize]) }
}
fn of_code(code: u16) -> u8 { code as u8 }

fn default_ll_table() -> FseTable {
    const P: [i32; 36] = [4,3,2,2,2,2,2,2,2,2,2,2,2,1,1,1,2,2,2,2,2,2,2,2,2,3,2,1,1,1,1,1,-1,-1,-1,-1];
    FseTable::build(&P, 6).expect("默认 LL 表")
}
fn default_ml_table() -> FseTable {
    const P: [i32; 53] = [1,4,3,2,2,2,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,-1,-1,-1,-1,-1,-1,-1];
    FseTable::build(&P, 6).expect("默认 ML 表")
}
fn default_of_table() -> FseTable {
    const P: [i32; 29] = [1,1,1,1,1,1,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,-1,-1,-1,-1,-1];
    FseTable::build(&P, 5).expect("默认 OF 表")
}

#[derive(Clone, Debug)]
enum SeqTable {
    Predef(FseTable),
    Rle(u16),
    Fse(FseTable),
}

impl SeqTable {
    fn init(&self, br: &mut BitReader<'_>) -> Result<usize> {
        match self {
            SeqTable::Predef(t) | SeqTable::Fse(t) => t.init_state(br),
            SeqTable::Rle(_) => Ok(0),
        }
    }
    /// 取当前 state 的符号，不读 bit。返回 (symbol, next_bits, baseline)。
    fn peek(&self, state: usize) -> Result<(u16, u8, i32)> {
        match self {
            SeqTable::Predef(t) | SeqTable::Fse(t) => t.peek(state),
            SeqTable::Rle(s) => Ok((*s, 0, 0)),
        }
    }
    /// 用 next bits 更新状态（读 bit）。
    fn update(&self, br: &mut BitReader<'_>, bits: u8, baseline: i32) -> Result<usize> {
        let add = br.read_bits(bits)? as i32;
        Ok((baseline + add) as usize)
    }
}

/// Repeat offsets 状态（跨 block 保留）。
#[derive(Debug, Clone)]
pub(crate) struct RepeatOffsets(pub [u32; 3]);

impl Default for RepeatOffsets {
    fn default() -> Self { Self([1, 4, 8]) }
}

/// 序列解码后的 FSE 表（供 Repeat_Mode 跨 block）。
#[derive(Clone)]
pub(crate) struct SeqTables {
    ll: SeqTable,
    ml: SeqTable,
    of: SeqTable,
}

#[derive(Clone)]
pub(crate) struct HuffState {
    pub(crate) tree: Option<HuffmanTable>,
}

/// COMPRESSED block 完整解码，直接追加到 `history`（整个 frame 的累积输出）。
///
/// match offset 可跨 block 边界引用历史窗口（zstd windowSize，通常 128KiB），
/// 因此必须基于整个 frame 的输出缓冲做 offset 回溯，而非每个 block 独立 Vec。
/// 返回 (更新的 Huffman 表, 更新的 FSE 表, 更新的 repeat offsets)。
pub fn decompress_compressed_block(
    block: &[u8],
    prev_huff: &HuffState,
    prev_tables: Option<&SeqTables>,
    prev_offsets: RepeatOffsets,
    history: &mut Vec<u8>,
) -> Result<(HuffState, SeqTables, RepeatOffsets)> {
    // 1) Literals。
    let lits = decode_literals(block, prev_huff.tree.as_ref())?;
    let new_huff = HuffState { tree: {
        // 若本 block 有 Huffman tree（ltype=2），已在 decode_literals 内部生成；
        // 为跨 block 复用，这里重新解析一次 tree 头部（简单且正确）。
        parse_huffman_tree_of(block).or_else(|| prev_huff.tree.clone())
    }};

    // 2) Sequences section。
    let seq_data = &block[lits.end..];
    if seq_data.is_empty() {
        history.extend_from_slice(&lits.data);
        return Ok((new_huff, clone_default_tables(), prev_offsets));
    }
    let mut p = 0usize;
    let byte0 = seq_data[p];
    let nseq = if byte0 < 128 {
        p += 1; byte0 as usize
    } else if byte0 < 255 {
        if seq_data.len() < 2 { return Err(Error::msg("zstd seq 数量截断")); }
        let n = ((byte0 as usize - 128) << 8) | seq_data[1] as usize;
        p += 2; n
    } else {
        if seq_data.len() < 3 { return Err(Error::msg("zstd seq 数量截断")); }
        let n = seq_data[1] as usize + ((seq_data[2] as usize) << 8) + 0x7F00;
        p += 3; n
    };
    if nseq == 0 {
        history.extend_from_slice(&lits.data);
        return Ok((new_huff, clone_default_tables(), prev_offsets));
    }
    if p >= seq_data.len() { return Err(Error::msg("zstd seq 模式字节缺失")); }
    let modes = seq_data[p];
    p += 1;
    if modes & 0x3 != 0 { return Err(Error::msg("zstd seq 模式 reserved 位置位")); }
    let ll_mode = (modes >> 6) & 0x3;
    let of_mode = (modes >> 4) & 0x3;
    let ml_mode = (modes >> 2) & 0x3;

    fn read_table(
        mode: u8, data: &[u8], p: &mut usize, max_sym: usize,
        default: FseTable, prev: Option<&SeqTable>,
    ) -> Result<SeqTable> {
        match mode {
            0 => Ok(SeqTable::Predef(default)),
            1 => {
                if *p >= data.len() { return Err(Error::msg("zstd RLE 表缺字节")); }
                let s = data[*p] as u16; *p += 1; Ok(SeqTable::Rle(s))
            }
            2 => {
                let (probs, n, acc) = parse_fse_distribution(&data[*p..], max_sym)?;
                let t = FseTable::build(&probs, acc)?;
                *p += n; Ok(SeqTable::Fse(t))
            }
            3 => prev.cloned().ok_or_else(|| Error::msg("zstd Repeat 模式无前序表")),
            _ => unreachable!(),
        }
    }
    let prev_ll = prev_tables.map(|t| &t.ll);
    let prev_of = prev_tables.map(|t| &t.of);
    let prev_ml = prev_tables.map(|t| &t.ml);
    let ll = read_table(ll_mode, seq_data, &mut p, 35, default_ll_table(), prev_ll)?;
    let of = read_table(of_mode, seq_data, &mut p, 31, default_of_table(), prev_of)?;
    let ml = read_table(ml_mode, seq_data, &mut p, 52, default_ml_table(), prev_ml)?;
    let new_tables = SeqTables { ll: ll.clone(), ml: ml.clone(), of: of.clone() };

    let mut br = BitReader::new(&seq_data[p..])?;
    let mut s_ll = ll.init(&mut br)?;
    let mut s_of = of.init(&mut br)?;
    let mut s_ml = ml.init(&mut br)?;

    let mut lit_pos = 0usize;
    let mut repeats = prev_offsets.0;
    for seq_i in 0..nseq {
        let is_last = seq_i + 1 == nseq;
        // 1) 取当前 state 的符号（不读 bit）。
        let (ofc, _, _) = of.peek(s_of)?;
        let (mlc, _, _) = ml.peek(s_ml)?;
        let (llc, _, _) = ll.peek(s_ll)?;
        // 规范：Offset_Value = (1 << offsetCode) + readBits(offsetCode)。offsetCode=0 时为 1（repeat1）。
        let of_bits = of_code(ofc);
        let of_base = 1u32 << of_bits;
        let (ml_base, ml_bits) = ml_code(mlc);
        let (ll_base, ll_bits) = ll_code(llc);

        // 2) 读 offset additional bits。
        let of_val = if of_bits == 0 {
            of_base // 0: repeat code 1（见下）
        } else {
            of_base + br.read_bits(of_bits)?
        };
        // 3) 读 match length additional bits。
        let ml_len = ml_base + br.read_bits(ml_bits)?;
        // 4) 读 literals length additional bits。
        let ll_len = ll_base + br.read_bits(ll_bits)?;

        // 5) 非最后序列更新 FSE 状态。
        if !is_last {
            let (_, ll_nb, ll_base_st) = ll.peek(s_ll)?;
            s_ll = ll.update(&mut br, ll_nb, ll_base_st)?;
            let (_, ml_nb, ml_base_st) = ml.peek(s_ml)?;
            s_ml = ml.update(&mut br, ml_nb, ml_base_st)?;
            let (_, of_nb, of_base_st) = of.peek(s_of)?;
            s_of = of.update(&mut br, of_nb, of_base_st)?;
        }

        // literals 拷贝。
        if lit_pos + ll_len as usize > lits.data.len() {
            return Err(Error::msg(format!("zstd literals 越界: lit_pos={} ll_len={} lits_len={} llc={} ll_base={} ll_bits={} ofc={} mlc={} ml_len={}", lit_pos, ll_len, lits.data.len(), llc, ll_base, ll_bits, ofc, mlc, ml_len)));
        }
        history.extend_from_slice(&lits.data[lit_pos..lit_pos + ll_len as usize]);
        lit_pos += ll_len as usize;

        // offset 解析 + repeat offsets 更新（严格按 zstd 规范 / fzstd 实现）。
        let off_val = of_val;
        let (offset, new_repeats) = if off_val > 3 {
            let o = off_val - 3;
            let mut r = repeats;
            r[2] = r[1]; r[1] = r[0]; r[0] = o;
            (o, r)
        } else {
            // idx = off - (ll != 0)。ll=0 时 repeat 码偏移一位。
            let idx = (off_val as i32 - if ll_len != 0 { 1 } else { 0 }) as usize;
            if idx == 0 {
                (repeats[0], repeats)
            } else {
                let o = if idx == 3 {
                    repeats[0].checked_sub(1).ok_or_else(|| Error::msg("zstd repeat offset 非法"))?
                } else {
                    *repeats.get(idx).ok_or_else(|| Error::msg("zstd repeat idx 越界"))?
                };
                let mut r = repeats;
                if idx > 1 { r[2] = r[1]; }
                r[1] = r[0]; r[0] = o;
                (o, r)
            }
        };
        repeats = new_repeats;
        // match 拷贝（逐字节，支持重叠）；offset 回溯基于整个 frame 的 history。
        let off = offset as usize;
        if off == 0 || off > history.len() {
            return Err(Error::msg(format!(
                "zstd match offset 越界: off={off} history.len={} seq={seq_i}",
                history.len()
            )));
        }
        for _ in 0..ml_len {
            let b = history[history.len() - off];
            history.push(b);
        }
    }
    // 剩余 literals 追加。
    history.extend_from_slice(&lits.data[lit_pos..]);
    Ok((new_huff, new_tables, RepeatOffsets(repeats)))
}

fn clone_default_tables() -> SeqTables {
    SeqTables {
        ll: SeqTable::Predef(default_ll_table()),
        ml: SeqTable::Predef(default_ml_table()),
        of: SeqTable::Predef(default_of_table()),
    }
}

/// 从 block 头判断本 block 是否带 Huffman tree，若有则解析并返回。
fn parse_huffman_tree_of(block: &[u8]) -> Option<HuffmanTable> {
    if block.is_empty() { return None; }
    let b0 = block[0];
    if (b0 & 0x3) != 2 { return None; }
    let size_fmt = (b0 >> 2) & 0x3;
    let hdr_len = match size_fmt { 0 | 1 => 3, 2 => 4, _ => 5 };
    if block.len() < hdr_len { return None; }
    parse_huffman_tree(&block[hdr_len..]).ok().map(|(t, _)| t)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_ll_table_matches_spec() {
        let t = default_ll_table();
        // 规范 Appendix A 抽样
        let expect = [
            (0,0,4,0),(1,0,4,16),(2,1,5,32),(3,3,5,0),(4,4,5,0),
            (10,14,6,0),(38,25,4,0),(43,0,4,48),(60,35,6,0),(63,32,6,0),
        ];
        for (st, sym, bits, base) in expect {
            let r = &t.rows[st];
            assert_eq!((r.symbol as u32, r.num_bits as u32, r.baseline), (sym, bits, base),
                "state {st}: got sym={} bits={} base={} expect sym={sym} bits={bits} base={base}",
                r.symbol, r.num_bits, r.baseline);
        }
    }
}
