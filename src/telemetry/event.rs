//! Real command-outcome capture for telemetry (M4.3).
//!
//! Builds a fully redacted `CaseRecord` from a single command execution
//! (bounded enum/token fields only: command name, success/failure, elapsed,
//! host environment) and appends a sealed envelope locally when the user has
//! opted in. Telemetry failures never affect the main command result.

use super::model::{CaseRecord, Outcome};
use super::{build_and_seal, current_environment, from_command, now_timestamps, store};

/// Device facts observed during the session, filled where actually known.
///
/// Every field stays `None`/`unknown` when the information was not obtained;
/// nothing is guessed (a wrong chip would poison case matching downstream).
#[derive(Debug, Clone, Default)]
pub struct SessionFacts {
    pub chip: Option<String>,
    pub preloader_ver: Option<String>,
    pub da_ver: Option<String>,
    pub layout_digest: Option<String>,
}

/// Build a record for one command run. Returns `None` when the command token
/// is not a safe bounded token (never fabricates a record).
pub fn build_command_record(
    command: &str,
    role: &str,
    expert: bool,
    elapsed_ms: u64,
    ok: bool,
    error: Option<&str>,
    facts: &SessionFacts,
) -> Option<CaseRecord> {
    let command_path = safe_command(command)?;
    let (timestamp_unix, timestamp_utc) = now_timestamps();
    let elapsed = u32::try_from(elapsed_ms).unwrap_or(u32::MAX);
    let error_code = if ok {
        None
    } else {
        Some(
            error
                .and_then(|e| safe_token(e, 12))
                .unwrap_or_else(|| "failed".to_string()),
        )
    };
    let record = CaseRecord {
        schema_version: 1,
        timestamp_unix,
        timestamp_utc,
        env: current_environment(env!("CARGO_PKG_VERSION"), expert),
        chip: facts.chip.clone().unwrap_or_else(|| "unknown".to_string()),
        preloader_ver: facts.preloader_ver.clone(),
        da_ver: facts.da_ver.clone(),
        layout_digest: facts.layout_digest.clone(),
        command_path,
        outcome: if ok {
            Outcome::Success
        } else {
            Outcome::Failed
        },
        error_code,
        elapsed_ms: elapsed,
        case_title: from_command(command, role, elapsed),
    };
    // Fail closed if the record trips the redaction guard or host is unknown.
    super::validate(&record).ok()?;
    Some(record)
}

/// Record a command outcome locally if telemetry is opted in.
///
/// - `command == "telemetry"` is skipped (no self-referential records).
/// - Any storage/sealing error is ignored so telemetry can never break a run.
pub fn record_command_event(
    command: &str,
    role: &str,
    expert: bool,
    elapsed_ms: u64,
    ok: bool,
    error: Option<&str>,
    facts: &SessionFacts,
) {
    if command == "telemetry" || !store::is_opted_in() {
        return;
    }
    let Some(record) = build_command_record(command, role, expert, elapsed_ms, ok, error, facts)
    else {
        return;
    };
    if let Ok(envelope) = build_and_seal(&record) {
        let _ = store::append_envelope(&envelope);
    }
}

/// Accept only a whole bounded command token (no truncation, no punctuation).
fn safe_command(command: &str) -> Option<String> {
    if command.is_empty()
        || command.len() > 32
        || !command
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return None;
    }
    Some(command.to_string())
}

/// Keep only a short bounded ASCII token from an arbitrary string. This strips
/// paths, spaces, and punctuation before the redaction guard sees it.
fn safe_token(value: &str, max_len: usize) -> Option<String> {
    let token: String = value
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(max_len)
        .collect();
    if token.is_empty() { None } else { Some(token) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_redacts_command_record() {
        let rec = build_command_record(
            "doctor",
            "offline",
            false,
            42,
            true,
            None,
            &SessionFacts::default(),
        )
        .unwrap();
        assert_eq!(rec.command_path, "doctor");
        assert_eq!(rec.outcome, Outcome::Success);
        assert_eq!(rec.chip, "unknown");
        assert!(super::super::validate(&rec).is_ok());
    }

    #[test]
    fn error_paths_are_not_leaked_into_record() {
        let rec = build_command_record(
            "w",
            "device",
            true,
            900,
            false,
            Some("C:\\Users\\alice\\secret.img not found"),
            &SessionFacts::default(),
        )
        .unwrap();
        assert_eq!(rec.outcome, Outcome::Failed);
        let json = rec.to_json();
        assert!(!json.contains("alice"), "path leaked: {json}");
        assert!(!json.contains("C:\\\\"), "path leaked: {json}");
        assert!(super::super::validate(&rec).is_ok());
    }

    #[test]
    fn rejects_unsafe_command_token() {
        assert!(
            build_command_record(
                "bad command/with spaces",
                "x",
                false,
                1,
                true,
                None,
                &SessionFacts::default()
            )
            .is_none()
        );
    }
    #[test]
    fn session_facts_are_recorded_when_known() {
        let facts = SessionFacts {
            chip: Some("MT6768".into()),
            preloader_ver: Some("bl03.0707".into()),
            da_ver: Some("v5.0100".into()),
            layout_digest: Some("deadbeef".into()),
        };
        let rec = build_command_record("w", "device", false, 10, true, None, &facts).unwrap();
        assert_eq!(rec.chip, "MT6768");
        assert_eq!(rec.preloader_ver.as_deref(), Some("bl03.0707"));
        assert_eq!(rec.da_ver.as_deref(), Some("v5.0100"));
        assert_eq!(rec.layout_digest.as_deref(), Some("deadbeef"));
        assert!(
            super::super::validate(&rec).is_ok(),
            "{:?}",
            super::super::validate(&rec)
        );
        let json = rec.to_json();
        assert!(json.contains("\"chip\":\"MT6768\""), "{json}");
    }
}
