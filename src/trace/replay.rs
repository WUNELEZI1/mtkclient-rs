//! `--replay`：离线回放/分析 JSONL 轨迹（Phase 3.2）。
//!
//! 输入：`--dump-trace` 导出的 JSONL（每行一条 `LogEntry`），或手工构造的轨迹。
//! 能力（全部纯函数、零设备依赖）：
//! - 严格解析：任何非法行即结构化报错，不静默跳过（绝对防御）；
//! - 序号缺口检测：覆盖后仍应连续，检测"漏记/拼接错误"；
//! - 级别统计 + 错误事件提取：失败现场定位；
//! - 关键字/阶段过滤：按 target 或消息子串筛选。
//!
//! 不重放设备动作（那是仿真器的职责），只回放"日志现场"用于诊断。

use crate::trace::log_entry::{EntryLevel, EntryParseError, LogEntry};

/// 单行解析失败的位置信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayLineError {
    pub line_no: usize,
    pub err: EntryParseError,
}

impl std::fmt::Display for ReplayLineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "第 {} 行解析失败: {}", self.line_no, self.err)
    }
}

/// 序号缺口：期望 seq 与实际 seq 不符。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqGap {
    pub after_seq: u64,
    pub expected: u64,
    pub actual: u64,
}

/// 回放分析结果。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReplayReport {
    pub total: usize,
    pub errors: usize,
    pub warns: usize,
    pub infos: usize,
    pub debugs: usize,
    pub traces: usize,
    /// 序号缺口（空表示连续）。
    pub gaps: Vec<SeqGap>,
    /// 所有 ERROR 事件（按轨迹顺序）。
    pub error_events: Vec<LogEntry>,
    /// 所有 WARN 事件。
    pub warn_events: Vec<LogEntry>,
}

/// 严格解析整个 JSONL 文本。空白行跳过；任何非空非法行返回带行号的错误。
pub fn parse_jsonl(text: &str) -> Result<Vec<LogEntry>, ReplayLineError> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let entry = LogEntry::from_json_line(line).map_err(|err| ReplayLineError {
            line_no: idx + 1,
            err,
        })?;
        out.push(entry);
    }
    Ok(out)
}

/// 基于已解析条目生成分析报告（序号缺口 + 级别统计 + 错误事件）。
pub fn analyze(entries: &[LogEntry]) -> ReplayReport {
    let mut report = ReplayReport {
        total: entries.len(),
        ..Default::default()
    };
    let mut prev_seq: Option<u64> = None;

    for e in entries {
        match e.level {
            EntryLevel::Error => {
                report.errors += 1;
                report.error_events.push(e.clone());
            }
            EntryLevel::Warn => {
                report.warns += 1;
                report.warn_events.push(e.clone());
            }
            EntryLevel::Info => report.infos += 1,
            EntryLevel::Debug => report.debugs += 1,
            EntryLevel::Trace => report.traces += 1,
        }
        if let Some(prev) = prev_seq {
            let expected = prev + 1;
            if e.seq != expected {
                report.gaps.push(SeqGap {
                    after_seq: prev,
                    expected,
                    actual: e.seq,
                });
            }
        }
        prev_seq = Some(e.seq);
    }
    report
}

/// 一步到位：解析 + 分析。
pub fn replay(text: &str) -> Result<ReplayReport, ReplayLineError> {
    Ok(analyze(&parse_jsonl(text)?))
}

/// 按 target 或消息子串过滤（任一命中即保留），大小写敏感。
pub fn filter<'a>(entries: &'a [LogEntry], needle: &str) -> Vec<&'a LogEntry> {
    entries
        .iter()
        .filter(|e| e.target.contains(needle) || e.message.contains(needle))
        .collect()
}

/// 生成人类可读摘要（用于 CLI 输出，不带颜色，便于脚本解析）。
pub fn format_report(report: &ReplayReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("轨迹回放分析：共 {} 条事件\n", report.total));
    out.push_str(&format!(
        "  ERROR {} | WARN {} | INFO {} | DEBUG {} | TRACE {}\n",
        report.errors, report.warns, report.infos, report.debugs, report.traces
    ));
    if report.gaps.is_empty() {
        out.push_str("  序号连续性：OK（无缺口）\n");
    } else {
        out.push_str(&format!("  序号缺口：{} 处\n", report.gaps.len()));
        for g in report.gaps.iter().take(10) {
            out.push_str(&format!(
                "    seq {} 之后：期望 {}，实际 {}（可能漏记或拼接错误）\n",
                g.after_seq, g.expected, g.actual
            ));
        }
    }
    if !report.error_events.is_empty() {
        out.push_str("  ERROR 事件：\n");
        for e in report.error_events.iter().take(20) {
            out.push_str(&format!(
                "    [{}] [{}] {}: {}\n",
                e.seq, e.timestamp, e.target, e.message
            ));
        }
    }
    if !report.warn_events.is_empty() {
        out.push_str("  WARN 事件：\n");
        for e in report.warn_events.iter().take(20) {
            out.push_str(&format!(
                "    [{}] [{}] {}: {}\n",
                e.seq, e.timestamp, e.target, e.message
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::log_entry::EntryParseError;

    fn line(seq: u64, level: &str, target: &str, msg: &str) -> String {
        format!(
            "{{\"seq\":{},\"timestamp\":\"12:00:00.000\",\"level\":\"{}\",\"target\":\"{}\",\"message\":\"{}\"}}",
            seq, level, target, msg
        )
    }

    #[test]
    fn parse_and_analyze_clean_trace() {
        let text = format!(
            "{}\n{}\n{}\n",
            line(0, "INFO", "main", "start"),
            line(1, "WARN", "nusb", "retry"),
            line(2, "ERROR", "da", "boot_to failed"),
        );
        let report = replay(&text).unwrap();
        assert_eq!(report.total, 3);
        assert_eq!(report.errors, 1);
        assert_eq!(report.warns, 1);
        assert_eq!(report.infos, 1);
        assert!(report.gaps.is_empty());
        assert_eq!(report.error_events[0].message, "boot_to failed");
    }

    #[test]
    fn detects_seq_gap() {
        let text = format!(
            "{}\n{}\n",
            line(0, "INFO", "a", "x"),
            line(5, "INFO", "a", "y")
        );
        let report = replay(&text).unwrap();
        assert_eq!(report.gaps.len(), 1);
        assert_eq!(report.gaps[0].expected, 1);
        assert_eq!(report.gaps[0].actual, 5);
    }

    #[test]
    fn malformed_line_reports_line_number() {
        let text = format!("{}\nGARBAGE\n", line(0, "INFO", "a", "x"));
        let err = replay(&text).unwrap_err();
        assert_eq!(err.line_no, 2);
        assert_eq!(err.err, EntryParseError::Malformed);
    }

    #[test]
    fn filter_by_target_or_message() {
        let entries = parse_jsonl(&format!(
            "{}\n{}\n",
            line(0, "INFO", "nusb", "hello"),
            line(1, "INFO", "da", "world"),
        ))
        .unwrap();
        assert_eq!(filter(&entries, "nusb").len(), 1);
        assert_eq!(filter(&entries, "hello").len(), 1);
        assert_eq!(filter(&entries, "zzz").len(), 0);
    }

    #[test]
    fn blank_lines_skipped() {
        let text = format!(
            "\n{}\n\n{}\n",
            line(0, "INFO", "a", "x"),
            line(1, "INFO", "a", "y")
        );
        assert_eq!(replay(&text).unwrap().total, 2);
    }

    #[test]
    fn format_report_contains_summary() {
        let report = replay(&format!("{}\n", line(0, "ERROR", "da", "boom"))).unwrap();
        let text = format_report(&report);
        assert!(text.contains("ERROR 1"));
        assert!(text.contains("序号连续性：OK"));
        assert!(text.contains("boom"));
    }
}
