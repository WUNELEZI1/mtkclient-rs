//! Failure fingerprinting: turn a structured trace into a stable signature and
//! an actionable recommendation (no device access, no secret leakage).
//!
//! Normalizes paths, hex words and decimal numbers out of the error text before
//! hashing, so different chips/files that hit the same failure produce one
//! signature. The recommendation is advisory only; it never bypasses M0.

use crate::output::exit;
use crate::trace::{EntryLevel, LogEntry};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// Stable 8-hex-digit signature of the normalized failure.
    pub signature: String,
    /// Failure class code from `output::exit`.
    pub code: &'static str,
    /// Pipeline stage where the failure occurred (best-effort label).
    pub stage: String,
    /// Original error message (already from the local trace).
    pub message: String,
    /// Actionable recommendation.
    pub hint: String,
    /// Whether retrying is worthwhile.
    pub retryable: bool,
    /// Number of ERROR/WARN trace entries inspected.
    pub events: usize,
}

/// Normalize volatile data (paths, hex, decimal numbers, separators) out of an
/// error message so the signature is stable across devices and file names.
pub fn normalize(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let chars: Vec<char> = message.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_digit() {
            // Consume hex words (0x...) and numbers as a single placeholder.
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == 'x' || chars[i] == 'X')
            {
                i += 1;
            }
            out.push('#');
            continue;
        }
        // Strip paths up to the next whitespace.
        if c == '/' || c == '\\' || (c.is_ascii_alphabetic() && chars.get(i + 1) == Some(&':')) {
            while i < chars.len() && !chars[i].is_whitespace() {
                i += 1;
            }
            out.push('<');
            continue;
        }
        out.push(c.to_ascii_lowercase());
        i += 1;
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Derive a recommendation from known failure patterns (heuristics, advisory).
fn hint_for(message: &str, code: &'static str) -> String {
    let m = message.to_ascii_lowercase();
    if m.contains("handshake") || m.contains("0xc0") || m.contains("jump_da") {
        "Verify the device is in BROM/Preloader mode; reseat the USB cable and try `--mode brom` or `--mode preloader`.".into()
    } else if m.contains("sla") || m.contains("bypass_security") || m.contains("kamakiri") {
        "SLA/DAA protection blocked the bypass: supply a matching `--preloader <file>` or retry the exploit with `--log 2` diagnostics.".into()
    } else if m.contains("da load") || m.contains("send_da") || m.contains("emi load") {
        "DA/EMI upload failed: confirm the DA and preloader match this chip (`--da`, `--preloader`), or retry the USB connection.".into()
    } else if m.contains("timeout") || m.contains("timed out") {
        "Transfer timed out: check cable quality and retry; increase `--max-retries` for transient USB stalls.".into()
    } else if m.contains("readback") || m.contains("checksum") || m.contains("mismatch") {
        "Data integrity check failed: verify the image and DA extensions; a bad cable or active chaos injection can corrupt transfers.".into()
    } else if m.contains("unknown command") || m.contains("usage:") {
        "Run `mtkclient-rs --capabilities` or `mtkclient-rs help` to check command syntax.".into()
    } else {
        exit::by_code(code)
            .map(|f| f.hint.to_string())
            .unwrap_or_else(|| {
                "Inspect the trace with `--dump_trace` and `diagpack` for a reproducible report."
                    .into()
            })
    }
}

fn stage_for(message: &str) -> &'static str {
    let m = message.to_ascii_lowercase();
    if m.contains("handshake") || m.contains("[engine]") || m.contains("brom") {
        "brom"
    } else if m.contains("bypass") || m.contains("kamakiri") || m.contains("preloader") {
        "preloader"
    } else if m.contains("da") || m.contains("emi") || m.contains("xflash") {
        "da"
    } else if m.contains("readback") || m.contains("verify") || m.contains("checksum") {
        "verify"
    } else if m.contains("auth") || m.contains("confirm") || m.contains("security") {
        "authorization"
    } else {
        "command"
    }
}

/// Fingerprint the first ERROR entry in a JSONL trace (or WARN if no ERROR).
pub fn from_jsonl(text: &str) -> Option<Fingerprint> {
    let mut events = 0usize;
    let mut first_error: Option<String> = None;
    let mut first_warn: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(entry) = LogEntry::from_json_line(line) else {
            continue;
        };
        if matches!(entry.level, EntryLevel::Error) {
            events += 1;
            if first_error.is_none() {
                first_error = Some(entry.message);
            }
        } else if matches!(entry.level, EntryLevel::Warn) {
            events += 1;
            if first_warn.is_none() {
                first_warn = Some(entry.message);
            }
        }
    }
    let message = first_error.or(first_warn)?;
    let message = message.as_str();
    let info = exit::classify(message);
    let norm = normalize(message);
    let mut crc = fs_toolkit::crc32::Crc32::new();
    crc.feed(norm.as_bytes());
    Some(Fingerprint {
        signature: format!("{:08x}", crc.finalize()),
        code: info.code,
        stage: stage_for(message).to_string(),
        message: message.to_string(),
        hint: hint_for(message, info.code),
        retryable: info.retryable,
        events,
    })
}

/// Read a trace file and fingerprint it.
pub fn from_trace_file(path: &str) -> Result<Option<Fingerprint>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read trace {path}: {e}"))?;
    Ok(from_jsonl(&text))
}

impl Fingerprint {
    pub fn render_text(&self) -> String {
        format!(
            "signature={} code={} stage={} retryable={} events={}\n  error: {}\n  hint:  {}\n",
            self.signature,
            self.code,
            self.stage,
            if self.retryable { "yes" } else { "no" },
            self.events,
            self.message,
            self.hint
        )
    }

    pub fn render_json(&self) -> String {
        let j = |s: &str| crate::output::json_escape(s);
        format!(
            "{{\"signature\":\"{}\",\"code\":\"{}\",\"stage\":\"{}\",\"retryable\":{},\"events\":{},\"message\":\"{}\",\"hint\":\"{}\"}}",
            self.signature,
            self.code,
            j(&self.stage),
            self.retryable,
            self.events,
            j(&self.message),
            j(&self.hint)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::{EntryLevel, LogEntry};

    fn trace(levels: &[EntryLevel], messages: &[&str]) -> String {
        levels
            .iter()
            .zip(messages.iter())
            .enumerate()
            .map(|(i, (lvl, msg))| {
                LogEntry {
                    seq: i as u64 + 1,
                    timestamp: "2026-01-01T00:00:00Z".into(),
                    level: *lvl,
                    target: "test".into(),
                    message: (*msg).into(),
                }
                .to_json_line()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn normalizes_paths_and_numbers_for_stable_signatures() {
        let a = normalize("[engine] SEND_DA failed at 0x201000 of C:\\fw\\da.bin (1234 bytes)");
        let b = normalize("[engine] SEND_DA failed at 0x40000000 of /tmp/other.img (99999 bytes)");
        assert_eq!(
            a, b,
            "same failure on different data must share a signature"
        );
    }

    #[test]
    fn fingerprints_first_error_and_provides_actionable_hint() {
        let text = trace(
            &[EntryLevel::Warn, EntryLevel::Error, EntryLevel::Info],
            &[
                "transient stall",
                "Handshake failed: sent 0xA0, expected 0x5F, received 0x00",
                "continuing",
            ],
        );
        let fp = from_jsonl(&text).unwrap();
        assert_eq!(fp.stage, "brom");
        assert_eq!(fp.events, 2);
        assert!(fp.hint.contains("BROM/Preloader"), "{}", fp.hint);
        assert_eq!(fp.signature.len(), 8);
        let json = fp.render_json();
        assert!(json.starts_with('{') && json.contains("\"stage\":\"brom\""));
    }
}
