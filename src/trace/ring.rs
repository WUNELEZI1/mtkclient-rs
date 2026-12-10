//! Fixed-capacity ring buffer (base data structure for Phase 3 fail_trace).
//!
//! Design constraints (from the Phase 3 roadmap):
//! - **Fixed memory ceiling**: under a 5MB budget, allocated once at construction, never grows;
//! - **Continuous sequence**: even when overwritten, seq keeps increasing (detects missed/replay gaps);
//! - **Never truncate silently**: a failed write (capacity 0) returns an error, never fakes success.

/// A sequence-numbered record in the ring buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sequenced<T> {
    pub seq: u64,
    pub value: T,
}

/// Fixed-capacity ring buffer.
///
/// `capacity == 0` is valid (means "no recording"); `push` returns an error instead of silently dropping.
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
    /// Zero capacity, cannot write
    ZeroCapacity,
}

impl std::fmt::Display for RingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RingError::ZeroCapacity => write!(f, "Ring-buffer capacity is 0; cannot write"),
        }
    }
}

#[allow(dead_code)] // Phase 3 skeleton API: fail_trace/replay not wired yet, interface first
impl<T> RingBuffer<T> {
    /// Create a ring buffer of `capacity` (single allocation).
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

    /// Push a record, returning its sequence number; overwrites the oldest when full.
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

    /// Export retained records in write order (oldest -> newest), each with its original seq.
    pub fn drain_ordered(&self) -> Vec<Sequenced<&T>> {
        if self.len == 0 {
            return Vec::new();
        }
        let start = if self.len == self.capacity {
            self.write_pos // when full, the oldest is at write_pos
        } else {
            0
        };
        // seq = next_seq - len + i, still continuous after overwrite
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
            "The two oldest were overwritten; sequence is continuous"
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
        assert_eq!(
            r.slots.len(),
            4,
            "The slot count is constant and does not grow with writes"
        );
        let got = r.drain_ordered();
        assert_eq!(got.len(), 4);
        assert_eq!(got.first().unwrap().seq, 9996);
        assert_eq!(got.last().unwrap().seq, 9999);
    }
}
