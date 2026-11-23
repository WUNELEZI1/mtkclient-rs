//! 进程级固定容量环形日志（Phase 3.1）。
//!
//! 目标：无论运行多久，内存占用恒定；失败时可导出最近 N 条结构化日志供诊断/回放。
//! - 单例全局缓冲，logger 每次记录时写入一条 `LogEntry`；
//! - 容量在首次写入前设定（默认约等价 5MB：按每条约 256B 估算 → 20,000 条）；
//! - 序号连续（覆盖后仍单调递增），可检测"漏记/回放缺口"；
//! - 容量 0 表示禁用环记录（不影响终端/文件日志），绝不静默假装写入成功。

use crate::trace::log_entry::{EntryLevel, LogEntry};
use crate::trace::ring::RingBuffer;
use std::sync::Mutex;

/// 默认环形容量：约 5MB 预算（每条约 256B）。
pub const DEFAULT_RING_CAPACITY: usize = 20_000;

/// 全局环形日志。容量在初始化时固定，之后不再变化。
static RING: Mutex<Option<RingBuffer<LogEntry>>> = Mutex::new(None);

/// 初始化环形日志容量。仅首次调用生效（幂等），避免日志中途重置导致序号断裂。
///
/// 返回是否成功设置。若已初始化则忽略新容量并返回 false。
pub fn init(capacity: usize) -> bool {
    match RING.lock() {
        Ok(mut guard) => {
            if guard.is_some() {
                return false;
            }
            *guard = Some(RingBuffer::new(capacity));
            true
        }
        Err(_) => false, // 锁中毒：降级为不记录，绝不影响主流程
    }
}

/// 写入一条日志。若环形日志未初始化、容量 0 或锁中毒，静默跳过（终端/文件日志不受影响）。
///
/// 注意：这里的"静默跳过"是针对**可选的内存环**，不是绝对防御覆盖的写盘/擦除动作；
/// 环本身不可用时主流程照常，符合"辅助可观测性不得影响主功能"的原则。
pub fn record(timestamp: String, level: EntryLevel, target: String, message: String) {
    let Ok(mut guard) = RING.lock() else {
        return;
    };
    let Some(ring) = guard.as_mut() else {
        return;
    };
    // seq 填 0 占位；导出时由 RingBuffer 的真实单调序号覆盖（见 snapshot）。
    let _ = ring.push(LogEntry {
        seq: 0,
        timestamp,
        level,
        target,
        message,
    });
}

/// 当前环内保留的日志（结构化，序号已由 RingBuffer 保证连续）。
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
            e.seq = s.seq; // 用环的真实序号覆盖（覆盖后仍连续）
            e
        })
        .collect()
}

/// 导出为 JSONL 文本（每行一条 `LogEntry`）。
pub fn to_jsonl() -> String {
    let mut out = String::new();
    for e in snapshot() {
        out.push_str(&e.to_json_line());
        out.push('\n');
    }
    out
}

/// 当前环内日志条数与容量。
#[allow(dead_code)] // 诊断/未来 --trace-stats 使用；当前导出走 to_jsonl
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

    // 注意：RING 是全局单例，测试间共享。用唯一 target 标识本测试的写入，
    // 断言只针对这些条目，避免与其他测试并行干扰。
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
        assert!(cap >= 64, "容量已初始化");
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
            .expect("应含刚写入的条目");
        let parsed = crate::trace::log_entry::LogEntry::from_json_line(line).unwrap();
        assert_eq!(parsed.message, "beta \"quoted\"");
    }
}
