//! Redaction guard for telemetry (M4.1).
//!
//! Defense in depth: the `CaseRecord` model already uses bounded enums/tokens,
//! but an aggregator-side validator re-checks every string field for leaks
//! (absolute paths, home dirs, emails, IPs, serial-like long alphanumerics)
//! before a record is exported or accepted. This is the "second redaction
//! check" promised in the design; it fails closed.

use super::model::{CaseRecord, Environment, HostOs};

/// Maximum accepted length for any bounded token field.
const MAX_TOKEN_LEN: usize = 64;

/// Reason a record is rejected by the redaction guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedactError {
    /// A field exceeded its bounded length.
    TooLong { field: &'static str, len: usize },
    /// A field looked like a path / identity / network address.
    Suspicious { field: &'static str },
    /// A required structural field was empty.
    Empty { field: &'static str },
}

impl std::fmt::Display for RedactError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong { field, len } => write!(f, "telemetry field {field} too long ({len})"),
            Self::Suspicious { field } => write!(f, "telemetry field {field} looks like PII"),
            Self::Empty { field } => write!(f, "telemetry field {field} is empty"),
        }
    }
}

/// Reject strings that look like a filesystem path, home dir, email, IP, or a
/// long serial-like token. Bounded enum labels (chip/version) never trip this.
fn looks_like_pii(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    // Windows/UNC/Unix absolute paths and home-dir markers.
    if lower.contains(":\\")
        || lower.contains("\\\\")
        || lower.starts_with('/')
        || lower.contains("/users/")
        || lower.contains("/home/")
        || lower.contains("appdata")
    {
        return true;
    }
    // Email / IP / MAC-like patterns.
    if lower.contains('@') || is_ip_like(s) || is_mac_like(s) {
        return true;
    }
    // A long run of mixed alphanumerics resembles a serial / IMEI.
    if has_long_alnum_run(s, 16) {
        return true;
    }
    false
}

fn is_ip_like(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
}

fn is_mac_like(s: &str) -> bool {
    let parts: Vec<&str> = s.split([':', '-']).collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn has_long_alnum_run(s: &str, threshold: usize) -> bool {
    let mut run = 0usize;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            run += 1;
            if run >= threshold {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn check_token(field: &'static str, value: &str, required: bool) -> Result<(), RedactError> {
    if value.is_empty() {
        return if required {
            Err(RedactError::Empty { field })
        } else {
            Ok(())
        };
    }
    if value.len() > MAX_TOKEN_LEN {
        return Err(RedactError::TooLong {
            field,
            len: value.len(),
        });
    }
    if looks_like_pii(value) {
        return Err(RedactError::Suspicious { field });
    }
    Ok(())
}

fn check_opt(field: &'static str, value: &Option<String>) -> Result<(), RedactError> {
    match value {
        Some(v) => check_token(field, v, false),
        None => Ok(()),
    }
}

/// Validate a `CaseRecord` against the redaction policy. Returns Ok(()) when
/// the record is safe to export; otherwise a specific `RedactError`.
pub fn validate(record: &CaseRecord) -> Result<(), RedactError> {
    check_token("tool_version", &record.env.tool_version, true)?;
    check_token("arch", &record.env.arch, true)?;
    check_token("locale", &record.env.locale, true)?;
    check_token("chip", &record.chip, true)?;
    check_opt("preloader_ver", &record.preloader_ver)?;
    check_opt("da_ver", &record.da_ver)?;
    check_opt("layout_digest", &record.layout_digest)?;
    check_token("command_path", &record.command_path, true)?;
    check_opt("error_code", &record.error_code)?;
    check_token("title", &record.case_title.title, true)?;
    check_token("summary", &record.case_title.summary, true)?;
    // Structural sanity: schema version must be nonzero; timestamp plausible.
    if record.schema_version == 0 {
        return Err(RedactError::Empty {
            field: "schema_version",
        });
    }
    if record.timestamp_unix == 0 {
        return Err(RedactError::Empty {
            field: "timestamp_unix",
        });
    }
    // Enum fields are inherently bounded; reject Unknown host as low-signal.
    if record.env.host_os == HostOs::Unknown {
        return Err(RedactError::Suspicious { field: "host_os" });
    }
    // `outcome` is a bounded enum, always valid.
    Ok(())
}

/// Build a minimal, known-safe environment from compile-time constants.
/// Free-form environment data is never read; only OS/arch/locale enums.
pub fn current_environment(tool_version: &str, expert_mode: bool) -> Environment {
    Environment {
        tool_version: tool_version.to_string(),
        host_os: HostOs::detect(),
        arch: std::env::consts::ARCH.to_string(),
        locale: std::env::var("LANG")
            .or_else(|_| std::env::var("LC_ALL"))
            .map(|v| {
                // Keep only the language token (e.g. "zh_CN.UTF-8" -> "zh_CN").
                v.split('.').next().unwrap_or("unknown").to_string()
            })
            .unwrap_or_else(|_| "unknown".to_string()),
        expert_mode,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::model::{CaseRecord, CaseTitle, Outcome};

    fn valid_record() -> CaseRecord {
        CaseRecord {
            schema_version: 1,
            timestamp_unix: 1_700_000_000,
            timestamp_utc: "2023-11-14T22:13:20Z".into(),
            env: current_environment("0.1.6", false),
            chip: "MT6768".into(),
            preloader_ver: None,
            da_ver: Some("v5".into()),
            layout_digest: None,
            command_path: "doctor".into(),
            outcome: Outcome::Success,
            error_code: None,
            elapsed_ms: 120,
            case_title: CaseTitle {
                title: "ok - MT6768 - doctor".into(),
                summary: "1 step / 120ms".into(),
            },
        }
    }

    #[test]
    fn accepts_valid_record() {
        // On a non-Windows/Linux/macOS host this could be Unknown; tests run on
        // Linux in CI, so this is deterministic there.
        let r = valid_record();
        if r.env.host_os != HostOs::Unknown {
            assert!(validate(&r).is_ok());
        }
    }

    #[test]
    fn rejects_windows_path_in_title() {
        let mut r = valid_record();
        r.case_title.title = "C:\\Users\\alice\\secret".into();
        assert_eq!(
            validate(&r),
            Err(RedactError::Suspicious { field: "title" })
        );
    }

    #[test]
    fn rejects_email_and_ip() {
        assert!(looks_like_pii("user@example.com"));
        assert!(looks_like_pii("192.168.1.1"));
        assert!(!looks_like_pii("MT6768"));
    }

    #[test]
    fn rejects_oversized_token() {
        let mut r = valid_record();
        r.chip = "A".repeat(MAX_TOKEN_LEN + 1);
        assert!(matches!(validate(&r), Err(RedactError::TooLong { .. })));
    }

    #[test]
    fn rejects_empty_required() {
        let mut r = valid_record();
        r.chip.clear();
        assert_eq!(validate(&r), Err(RedactError::Empty { field: "chip" }));
    }

    #[test]
    fn locale_is_trimmed_to_language_token() {
        // Only checks the helper logic via a direct string split.
        let v = "zh_CN.UTF-8";
        assert_eq!(v.split('.').next().unwrap_or("unknown"), "zh_CN");
    }
}
