//! Machine-readable progress events (`--progress json`, NDJSON on stderr).

use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};

/// Output mode for progress reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressMode {
    /// Classic ANSI bar on a TTY, silent when redirected.
    Text,
    /// Machine-readable NDJSON events on stderr (one object per line).
    Json,
    /// No progress output at all.
    None,
}

static PROGRESS_MODE: AtomicU8 = AtomicU8::new(0);

/// Set the process-wide progress mode (`--progress text|json|none`).
pub fn set_progress_mode(mode: ProgressMode) {
    PROGRESS_MODE.store(
        match mode {
            ProgressMode::Text => 0,
            ProgressMode::Json => 1,
            ProgressMode::None => 2,
        },
        Ordering::Relaxed,
    );
}

/// Progress bar style (replaces `indicatif::ProgressStyle`).
///
/// `with_template` returns `Result` to keep the call-site chain working
/// (`ProgressStyle::with_template(t).unwrap().progress_chars("█▓░")`).
pub struct ProgressStyle {
    pub(crate) template: String,
    pub(crate) pchars: [char; 3],
}

impl ProgressStyle {
    pub fn with_template(template: &str) -> Result<Self, &'static str> {
        Ok(Self {
            template: template.to_string(),
            pchars: ['█', '▓', '░'],
        })
    }

    /// Safe fallback for callers using a static template. `with_template`
    /// currently never fails, so this is only a defensive default that keeps
    /// call sites panic-free if validation is introduced later.
    pub fn default_bar() -> Self {
        Self {
            template: String::new(),
            pchars: ['█', '▓', '░'],
        }
    }

    pub fn progress_chars(mut self, chars: &str) -> Self {
        let mut it = chars.chars();
        if let (Some(a), Some(b), Some(c)) = (it.next(), it.next(), it.next()) {
            self.pchars = [a, b, c];
        }
        self
    }
}

/// Parse `--progress text|json|none` (case-insensitive).
pub fn parse_progress_mode(raw: &str) -> Result<ProgressMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "text" => Ok(ProgressMode::Text),
        "json" | "jsonl" | "ndjson" => Ok(ProgressMode::Json),
        "none" | "off" | "quiet" => Ok(ProgressMode::None),
        other => Err(format!("unknown progress mode '{other}' (text|json|none)")),
    }
}

pub fn current_mode() -> ProgressMode {
    match PROGRESS_MODE.load(Ordering::Relaxed) {
        1 => ProgressMode::Json,
        2 => ProgressMode::None,
        _ => ProgressMode::Text,
    }
}

/// Render one NDJSON progress event. Pure function (unit-testable).
pub fn format_progress_event(
    kind: &str,
    message: &str,
    position: u64,
    total: u64,
    elapsed_ms: u64,
) -> String {
    let percent = if total == 0 {
        0
    } else {
        ((position as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as u32
    };
    let speed_bps = if elapsed_ms == 0 {
        0
    } else {
        (position as u128 * 1000 / elapsed_ms as u128) as u64
    };
    format!(
        "{{\"schema_version\":1,\"event\":\"{}\",\"message\":\"{}\",\"position\":{},\"total\":{},\"percent\":{},\"speed_bps\":{},\"elapsed_ms\":{}}}",
        crate::output::json_escape(kind),
        crate::output::json_escape(message),
        position,
        total,
        percent,
        speed_bps,
        elapsed_ms
    )
}

pub fn emit_event(
    kind: &str,
    message: &str,
    position: u64,
    total: u64,
    elapsed_ms: u64,
    hidden: bool,
) {
    if hidden || current_mode() != ProgressMode::Json {
        return;
    }
    let line = format_progress_event(kind, message, position, total, elapsed_ms);
    let _ = writeln!(std::io::stderr(), "{line}");
    let _ = std::io::stderr().flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_progress_event_is_strict_json() {
        let line = format_progress_event("progress", "writing boot", 50, 100, 250);
        assert!(line.starts_with('{') && line.ends_with('}'));
        assert!(line.contains("\"event\":\"progress\""));
        assert!(line.contains("\"percent\":50"));
        assert!(line.contains("\"speed_bps\":200"));
        let v = crate::jsonparse::parse(&line).unwrap();
        assert_eq!(v.get("position").unwrap().as_u64(), Some(50));
        assert_eq!(v.get("message").unwrap().as_str(), Some("writing boot"));
        let done = format_progress_event("done", "finished", 100, 100, 1000);
        assert!(done.contains("\"percent\":100"));
    }

    #[test]
    fn parse_progress_mode_accepts_aliases() {
        assert_eq!(parse_progress_mode("json").unwrap(), ProgressMode::Json);
        assert_eq!(parse_progress_mode("NDJSON").unwrap(), ProgressMode::Json);
        assert_eq!(parse_progress_mode("none").unwrap(), ProgressMode::None);
        assert_eq!(parse_progress_mode("text").unwrap(), ProgressMode::Text);
        assert!(parse_progress_mode("xml").is_err());
    }
}
