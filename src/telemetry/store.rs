//! Local telemetry store (M4.1): opt-in state + encrypted JSONL export.
//!
//! Zero-config: everything lives in a `.mtk-telemetry/` directory relative to
//! the current working directory. Human-readable and trivially deletable —
//! the user owns the data and can inspect/remove it at any time. No network.

use std::fs;
use std::path::{Path, PathBuf};

use super::SealedEnvelope;

/// Directory holding local telemetry state.
const STORE_DIR: &str = ".mtk-telemetry";
const CONSENT_FILE: &str = "consent.txt";
const EXPORT_FILE: &str = "envelopes.jsonl";

/// Whether telemetry collection is opted in. Default OFF; absence of the
/// consent file means "not opted in" (fail closed).
pub fn is_opted_in() -> bool {
    match fs::read_to_string(consent_path()) {
        Ok(s) => s.trim().eq_ignore_ascii_case("on"),
        Err(_) => false,
    }
}

/// Enable or disable local telemetry collection.
pub fn set_opt_in(on: bool) -> Result<(), String> {
    let dir = store_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create telemetry dir: {e}"))?;
    fs::write(consent_path(), if on { "on\n" } else { "off\n" })
        .map_err(|e| format!("cannot write consent: {e}"))
}

/// Append one sealed envelope to the local JSONL export (one JSON per line).
pub fn append_envelope(env: &SealedEnvelope) -> Result<(), String> {
    fs::create_dir_all(store_dir()).map_err(|e| format!("cannot create store dir: {e}"))?;
    let mut content = fs::read_to_string(export_path()).unwrap_or_default();
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(&env.to_json());
    content.push('\n');
    fs::write(export_path(), content).map_err(|e| format!("cannot write export: {e}"))
}

/// Read all locally exported envelopes.
pub fn read_envelopes() -> Result<Vec<SealedEnvelope>, String> {
    let content = match fs::read_to_string(export_path()) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read export: {e}")),
    };
    let mut out = Vec::new();
    for (i, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let env = SealedEnvelope::from_json(line)
            .map_err(|e| format!("invalid envelope at line {}: {e}", i + 1))?;
        out.push(env);
    }
    Ok(out)
}

/// Remove all local telemetry data (consent + exports + outbox). Idempotent.
pub fn clear() -> Result<(), String> {
    let dir = store_dir();
    if !dir.exists() {
        return Ok(());
    }
    // Also clear the outbox through the transport layer (same directory, but
    // kept explicit so both layers own their own files).
    super::transport::clear_outbox()?;
    fs::remove_dir_all(&dir).map_err(|e| format!("cannot clear telemetry data: {e}"))
}

/// Path helpers.
fn store_dir() -> PathBuf {
    PathBuf::from(STORE_DIR)
}
fn consent_path() -> PathBuf {
    store_dir().join(CONSENT_FILE)
}
fn export_path() -> PathBuf {
    store_dir().join(EXPORT_FILE)
}

/// Expose the store directory path for the CLI's "where is my data" output.
pub fn store_path() -> String {
    Path::new(STORE_DIR).to_string_lossy().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::{generate_keypair, parse_key_hex, seal};

    // Tests use a unique temp dir under the OS temp to avoid clobbering the
    // real store; we achieve this by changing CWD is unsafe in parallel tests,
    // so we test the pure helpers + clear() on the default (likely absent) dir.
    #[test]
    fn envelope_json_roundtrip_via_store_format() {
        let (_, pk_hex) = generate_keypair();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let env = seal(b"payload", &pk).unwrap();
        let line = env.to_json();
        let parsed = SealedEnvelope::from_json(&line).unwrap();
        assert_eq!(parsed, env);
    }

    #[test]
    fn store_path_is_relative_and_fixed() {
        assert_eq!(store_path(), ".mtk-telemetry");
    }
}
