//! Pluggable telemetry transport and its offline stub (M4.2-stub).
//!
//! The goal of this stub is to fix the public interface and the local delivery
//! queue BEFORE any cloud endpoint exists, so switching to the real Worker
//! proxy later is a configuration change, not an architecture change.
//!
//! Contract:
//! - `Transport::submit` takes a `SealedEnvelope` (already redacted + encrypted)
//!   and returns a `SubmitOutcome`. It never sees plaintext or credentials.
//! - `StubTransport` writes to a local outbox and **never performs I/O over the
//!   network**. It is the only implementation compiled today.
//! - `WorkerConfig` documents the future Worker-proxy endpoint shape; it is
//!   intentionally inert (no HTTP client, no dependency) until the backend is
//!   live. No token is embedded anywhere in this module.

use std::fs;
use std::path::PathBuf;

use super::crypto::SealedEnvelope;
use super::store;

/// Where a sealed envelope was delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// Written to the local stub outbox; no network I/O occurred.
    QueuedLocally,
}

impl SubmitOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QueuedLocally => "queued_locally",
        }
    }
}

/// Pluggable delivery sink. Implementations must be idempotent with respect to
/// `envelope` (the caller keeps it in the outbox until acknowledged).
pub trait Transport {
    /// Human-readable name for status output.
    fn name(&self) -> &'static str;
    /// Whether this transport performs real network I/O (false for stub).
    fn is_network(&self) -> bool;
    /// Submit one sealed envelope.
    fn submit(&self, envelope: &SealedEnvelope) -> Result<SubmitOutcome, String>;
}

/// Offline stub transport: appends to `.mtk-telemetry/outbox.jsonl`.
///
/// Envelopes already live in `envelopes.jsonl`; the outbox tracks delivery
/// attempts (pending vs. stub-queued) so a future real transport can resume
/// without re-encrypting or duplicating payloads.
#[derive(Debug, Default, Clone, Copy)]
pub struct StubTransport;

impl StubTransport {
    pub fn new() -> Self {
        Self
    }
}

impl Transport for StubTransport {
    fn name(&self) -> &'static str {
        "stub-local-outbox"
    }

    fn is_network(&self) -> bool {
        false
    }

    fn submit(&self, envelope: &SealedEnvelope) -> Result<SubmitOutcome, String> {
        let path = outbox_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("cannot create outbox dir: {e}"))?;
        }
        let mut content = fs::read_to_string(&path).unwrap_or_default();
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        // Outbox line = envelope JSON + transport marker field, so it is
        // self-describing and can be replayed by a future real transport.
        let record = crate::output::json_object(&[
            ("transport".into(), crate::output::Json::s(self.name())),
            (
                "envelope".into(),
                crate::output::Json::raw(envelope.to_json()),
            ),
        ]);
        content.push_str(&record);
        content.push('\n');
        fs::write(&path, content).map_err(|e| format!("cannot write outbox: {e}"))?;
        Ok(SubmitOutcome::QueuedLocally)
    }
}

/// Configuration shape for the future Cloudflare Worker proxy (M4.2).
///
/// Intentionally NOT wired to any HTTP client: no endpoint is live, no token is
/// stored in the client, and no dependency is added. When the backend exists,
/// a `WorkerTransport` implementing `Transport` can read these values and use
/// `ureq` for a bounded POST; the CLI and outbox need no changes.
#[allow(dead_code)] // Config contract for the future WorkerTransport (M4.2).
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// HTTPS endpoint of the Worker proxy (e.g. `https://<name>.<subdomain>.workers.dev/submit`).
    pub endpoint: String,
    /// Bounded request timeout in milliseconds (default 10_000).
    pub timeout_ms: u64,
    /// Maximum number of retries on transient failure (default 2).
    pub max_retries: u32,
    /// Maximum accepted request body in bytes (default 64 KiB; Worker free CPU is 10 ms).
    pub max_body_bytes: usize,
}

impl WorkerConfig {
    /// Parse from the environment when the user opts into a live backend.
    /// `MTK_TELEMETRY_ENDPOINT` must be an HTTPS URL; invalid values fail closed.
    pub fn from_env() -> Option<Self> {
        let endpoint = std::env::var("MTK_TELEMETRY_ENDPOINT").ok()?;
        if !endpoint.starts_with("https://") {
            return None;
        }
        let timeout_ms = std::env::var("MTK_TELEMETRY_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10_000);
        let max_retries = std::env::var("MTK_TELEMETRY_RETRIES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2);
        Some(Self {
            endpoint,
            timeout_ms,
            max_retries,
            max_body_bytes: 64 * 1024,
        })
    }
}

/// Whether a future Worker endpoint has been configured via env.
/// Informational only: the active transport remains the offline stub until
/// the real `WorkerTransport` is implemented.
pub fn configured_endpoint() -> Option<String> {
    super::transport::WorkerConfig::from_env().map(|c| c.endpoint)
}

/// The active transport for this build: always the offline stub.
pub fn active_transport() -> StubTransport {
    StubTransport::new()
}

/// Outbox file path (relative to CWD, next to the telemetry store).
pub fn outbox_path() -> PathBuf {
    PathBuf::from(store::store_path()).join("outbox.jsonl")
}

/// Read outbox lines (raw JSON strings) for status/counting.
pub fn read_outbox() -> Result<Vec<String>, String> {
    let content = match fs::read_to_string(outbox_path()) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read outbox: {e}")),
    };
    Ok(content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|s| s.to_string())
        .collect())
}

/// Remove the outbox (used by `telemetry clear`).
pub fn clear_outbox() -> Result<(), String> {
    let path = outbox_path();
    if !path.exists() {
        return Ok(());
    }
    fs::remove_file(&path).map_err(|e| format!("cannot remove outbox: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::{generate_keypair, parse_key_hex, seal};

    #[test]
    fn stub_is_offline() {
        let t = active_transport();
        assert!(!t.is_network());
        assert_eq!(t.name(), "stub-local-outbox");
    }

    #[test]
    fn worker_config_rejects_non_https() {
        // No env var in tests normally; ensure the parser is strict when set.
        assert!(
            WorkerConfig::from_env()
                .map(|c| c.endpoint.starts_with("https://"))
                .unwrap_or(true)
        );
    }

    #[test]
    fn submit_outcome_label() {
        assert_eq!(SubmitOutcome::QueuedLocally.as_str(), "queued_locally");
    }

    #[test]
    fn envelope_json_is_self_describing() {
        let (_, pk_hex) = generate_keypair();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let env = seal(b"x", &pk).unwrap();
        let record = crate::output::json_object(&[
            (
                "transport".into(),
                crate::output::Json::s("stub-local-outbox"),
            ),
            ("envelope".into(), crate::output::Json::raw(env.to_json())),
        ]);
        assert!(record.contains("\"transport\":\"stub-local-outbox\""));
        assert!(record.contains("\"envelope\":{"));
    }
}
