//! Process-wide fixed-capacity ring log (Phase 3.1).
//!
//! Goal: constant memory regardless of runtime; on failure export the last N structured logs for diagnosis/replay.
//! - Single global buffer; the logger writes one `LogEntry` per record;
//! - Capacity set before first write (default ~5MB: ~256B/entry -> 20,000 entries);
//! - Continuous seq (monotonic after overwrite), detects missed/replay gaps;
//! - Capacity 0 disables ring recording (terminal/file logs unaffected), never silently fakes success.

use crate::trace::log_entry::{EntryLevel, LogEntry};
use crate::trace::ring::RingBuffer;
use std::sync::Mutex;

/// Default ring capacity: ~5MB budget (~256B per entry).
pub const DEFAULT_RING_CAPACITY: usize = 20_000;

/// Global ring log. Capacity fixed at init, never changes afterwards.
static RING: Mutex<Option<RingBuffer<LogEntry>>> = Mutex::new(None);

/// Initialize ring capacity. Only the first call takes effect (idempotent), avoiding mid-run reset that breaks seq.
///
/// Return whether the set succeeded. If already initialized, ignore the new capacity and return false.
pub fn init(capacity: usize) -> bool {
    match RING.lock() {
        Ok(mut guard) => {
            if guard.is_some() {
                return false;
            }
            *guard = Some(RingBuffer::new(capacity));
            true
        }
        Err(_) => false, // lock poisoned: degrade to no-recording, never affect the main flow
    }
}

/// Write a log entry. If ring uninitialized, capacity 0, or lock poisoned, skip silently (terminal/file logs unaffected).
///
/// Note: this "silent skip" applies to the **optional in-memory ring**, not to disk/erase actions covered by absolute defense;
/// when the ring itself is unavailable the main flow continues, per "auxiliary observability must not affect core function".
pub fn record(timestamp: String, level: EntryLevel, target: String, message: String) {
    let Ok(mut guard) = RING.lock() else {
        return;
    };
    let Some(ring) = guard.as_mut() else {
        return;
    };
    // seq filled with 0 placeholder; overwritten by RingBuffer's real monotonic seq on export (see snapshot).
    let _ = ring.push(LogEntry {
        seq: 0,
        timestamp,
        level,
        target,
        message,
    });
}

/// Currently retained logs (structured, seq already guaranteed continuous by RingBuffer).
pub fn snapshot() -> Vec<LogEntry> {
    let Ok(guard) = RING.lock() else {
        return Vec::new();
    };
    let Some(ring) = guard.as_ref() else {
        return Vec::new();
    };
    ring.drain_ordered()
        .into_iter()
        .map(|s| {
            let mut e = s.value.clone();
            e.seq = s.seq; // overwrite with the ring real seq (still continuous)
            e
        })
        .collect()
}

/// Export as JSONL text (one `LogEntry` per line).
pub fn to_jsonl() -> String {
    let mut out = String::new();
    for e in snapshot() {
        out.push_str(&e.to_json_line());
        out.push('\n');
    }
    out
}

/// Current retained log count and capacity.
#[allow(dead_code)] // for diagnostics / future --trace-stats; current export uses to_jsonl
pub fn stats() -> (usize, usize) {
    let Ok(guard) = RING.lock() else {
        return (0, 0);
    };
    match guard.as_ref() {
        Some(r) => (r.len(), r.capacity()),
        None => (0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Note: RING is a global singleton shared across tests. Use a unique target to tag this test's writes,
    // assert only on those entries to avoid interference from parallel tests.
    fn record_tagged(msg: &str, level: EntryLevel) {
        record(
            "12:00:00.000".into(),
            level,
            "log_ring_test".into(),
            msg.into(),
        );
    }

    #[test]
    fn stats_and_snapshot_work() {
        init(64);
        let (_, cap) = stats();
        assert!(cap >= 64, "Capacity initialized");
        record_tagged("alpha", EntryLevel::Info);
        let snap = snapshot();
        assert!(
            snap.iter()
                .any(|e| e.message == "alpha" && e.target == "log_ring_test")
        );
    }

    #[test]
    fn jsonl_is_parseable() {
        init(64);
        record_tagged("beta \"quoted\"", EntryLevel::Error);
        let jsonl = to_jsonl();
        let line = jsonl
            .lines()
            .find(|l| l.contains("beta"))
            .expect("Should contain the just-written entry");
        let parsed = crate::trace::log_entry::LogEntry::from_json_line(line).unwrap();
        assert_eq!(parsed.message, "beta \"quoted\"");
    }
}
