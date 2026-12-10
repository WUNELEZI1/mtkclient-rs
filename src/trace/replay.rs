//! `--replay`: offline replay/analysis of JSONL traces (Phase 3.2).
//!
//! Input: JSONL exported by `--dump-trace` (one `LogEntry` per line), or a hand-built trace.
//! Capabilities (all pure functions, zero device dependency):
//! - Strict parsing: any invalid line is a structured error, never silently skipped (absolute defense);
//! - Sequence-gap detection: seq should stay continuous, detects missed/spliced records;
//! - Level statistics + error-event extraction: locate failure scenes;
//! - Keyword/stage filter: select by target or message substring.
//!
//! Does not replay device actions (that is the simulator's job), only replays the "log scene" for diagnosis.

use crate::trace::log_entry::{EntryLevel, EntryParseError, LogEntry};

/// Location info for a single-line parse failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayLineError {
    pub line_no: usize,
    pub err: EntryParseError,
}

impl std::fmt::Display for ReplayLineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Line {} parse failed: {}", self.line_no, self.err)
    }
}

/// Sequence gap: expected seq differs from actual seq.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqGap {
    pub after_seq: u64,
    pub expected: u64,
    pub actual: u64,
}

/// Replay analysis result.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReplayReport {
    pub total: usize,
    pub errors: usize,
    pub warns: usize,
    pub infos: usize,
    pub debugs: usize,
    pub traces: usize,
    /// Sequence gaps (empty means continuous).
    pub gaps: Vec<SeqGap>,
    /// All ERROR events (in trace order).
    pub error_events: Vec<LogEntry>,
    /// All WARN events.
    pub warn_events: Vec<LogEntry>,
}

/// Strictly parse the whole JSONL text. Blank lines skipped; any non-blank invalid line returns an error with line number.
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

/// Build an analysis report from parsed entries (seq gaps + level stats + error events).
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

/// One step: parse + analyze.
pub fn replay(text: &str) -> Result<ReplayReport, ReplayLineError> {
    Ok(analyze(&parse_jsonl(text)?))
}

/// Filter by target or message substring (keep on any hit), case-sensitive.
pub fn filter<'a>(entries: &'a [LogEntry], needle: &str) -> Vec<&'a LogEntry> {
    entries
        .iter()
        .filter(|e| e.target.contains(needle) || e.message.contains(needle))
        .collect()
}

/// Generate a human-readable summary (for CLI output, no color, easy to script-parse).
pub fn format_report(report: &ReplayReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Trace replay analysis: {} events total\n",
        report.total
    ));
    out.push_str(&format!(
        "  ERROR {} | WARN {} | INFO {} | DEBUG {} | TRACE {}\n",
        report.errors, report.warns, report.infos, report.debugs, report.traces
    ));
    if report.gaps.is_empty() {
        out.push_str("  sequence continuity: OK (no gaps)\n");
    } else {
        out.push_str(&format!(
            "  sequence gaps: {} locations\n",
            report.gaps.len()
        ));
        for g in report.gaps.iter().take(10) {
            out.push_str(&format!(
                "    after seq {}: expected {}, got {} (possibly a missed entry or a splice error)\n",
                g.after_seq, g.expected, g.actual
            ));
        }
    }
    if !report.error_events.is_empty() {
        out.push_str("  ERROR event:\n");
        for e in report.error_events.iter().take(20) {
            out.push_str(&format!(
                "    [{}] [{}] {}: {}\n",
                e.seq, e.timestamp, e.target, e.message
            ));
        }
    }
    if !report.warn_events.is_empty() {
        out.push_str("  WARN event:\n");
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
        assert!(text.contains("sequence continuity: OK"));
        assert!(text.contains("boom"));
    }
}
