//! 固定容量环形缓冲（Phase 3 fail_trace 的基础数据结构）。
//!
//! 设计约束（来自总蓝图 Phase 3）：
//! - **内存上限固定**：5MB 预算下，缓冲在构造时一次性分配，运行中不再增长；
//! - **序号连续**：即使被覆盖，序号仍单调递增，便于检测"漏记/回放缺口"；
//! - **绝不截断静默**：写入失败（容量 0）返回错误，不假装成功。

/// 环形缓冲中的一条带序号记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sequenced<T> {
    pub seq: u64,
    pub value: T,
}

/// 固定容量环形缓冲。
///
/// `capacity == 0` 是合法配置（表示"不记录"），此时 `push` 返回错误而不会静默丢弃。
#[derive(Debug, Clone)]
pub struct RingBuffer<T> {
    slots: Vec<Option<T>>,
    capacity: usize,
    write_pos: usize,
    next_seq: u64,
    len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingError {
    /// 容量为零，无法写入
    ZeroCapacity,
}

impl std::fmt::Display for RingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RingError::ZeroCapacity => write!(f, "环形缓冲容量为 0，无法写入"),
        }
    }
}

#[allow(dead_code)] // Phase 3 骨架 API：fail_trace/回放命令尚未接线，接口先行
impl<T> RingBuffer<T> {
    /// 创建一个容量为 `capacity` 的环形缓冲（一次性分配）。
    pub fn new(capacity: usize) -> Self {
        Self {
            slots: (0..capacity).map(|_| None).collect(),
            capacity,
            write_pos: 0,
            next_seq: 0,
            len: 0,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 写入一条记录，返回其序号。写满后覆盖最旧的一条。
    pub fn push(&mut self, value: T) -> Result<u64, RingError> {
        if self.capacity == 0 {
            return Err(RingError::ZeroCapacity);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.slots[self.write_pos] = Some(value);
        self.write_pos = (self.write_pos + 1) % self.capacity;
        if self.len < self.capacity {
            self.len += 1;
        }
        Ok(seq)
    }

    /// 按写入顺序导出当前保留的记录（最旧 → 最新），每条带原始序号。
    pub fn drain_ordered(&self) -> Vec<Sequenced<&T>> {
        if self.len == 0 {
            return Vec::new();
        }
        let start = if self.len == self.capacity {
            self.write_pos // 写满时最旧的就是 write_pos
        } else {
            0
        };
        // 序号 = next_seq - len + i，覆盖后仍连续
        let base = self.next_seq - self.len as u64;
        (0..self.len)
            .filter_map(|i| {
                let idx = (start + i) % self.capacity;
                self.slots[idx].as_ref().map(|v| Sequenced {
                    seq: base + i as u64,
                    value: v,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_and_order_within_capacity() {
        let mut r = RingBuffer::new(3);
        assert_eq!(r.push("a"), Ok(0));
        assert_eq!(r.push("b"), Ok(1));
        assert_eq!(r.push("c"), Ok(2));
        let got: Vec<_> = r
            .drain_ordered()
            .into_iter()
            .map(|s| (s.seq, *s.value))
            .collect();
        assert_eq!(got, vec![(0, "a"), (1, "b"), (2, "c")]);
    }

    #[test]
    fn overwrite_keeps_recent_and_sequence_monotonic() {
        let mut r = RingBuffer::new(3);
        for x in ["a", "b", "c", "d", "e"] {
            r.push(x).unwrap();
        }
        assert_eq!(r.len(), 3);
        let got: Vec<_> = r
            .drain_ordered()
            .into_iter()
            .map(|s| (s.seq, *s.value))
            .collect();
        assert_eq!(
            got,
            vec![(2, "c"), (3, "d"), (4, "e")],
            "最旧两条被覆盖，序号连续"
        );
    }

    #[test]
    fn zero_capacity_is_explicit_error_not_silent_drop() {
        let mut r: RingBuffer<u8> = RingBuffer::new(0);
        assert_eq!(r.push(1), Err(RingError::ZeroCapacity));
        assert!(r.is_empty());
    }

    #[test]
    fn fixed_memory_regardless_of_writes() {
        let mut r = RingBuffer::new(4);
        for i in 0..10_000u64 {
            r.push(i).unwrap();
        }
        assert_eq!(r.len(), 4);
        assert_eq!(r.slots.len(), 4, "槽位数恒定，不随写入增长");
        let got = r.drain_ordered();
        assert_eq!(got.len(), 4);
        assert_eq!(got.first().unwrap().seq, 9996);
        assert_eq!(got.last().unwrap().seq, 9999);
    }
}
