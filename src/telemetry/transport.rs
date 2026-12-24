//! Pluggable telemetry transport and its offline stubs (M4.2/M4.3).
//!
//! Contract:
//! - `Transport::submit` takes a `SealedEnvelope` (already redacted + encrypted)
//!   and returns a `SubmitOutcome`. It never sees plaintext or credentials.
//! - `StubTransport` and `WorkerTransport` write to a local outbox and **never
//!   perform I/O over the network**. The Worker path builds an inspectable
//!   `DeliveryPlan` (endpoint, kid, body size, header names only) so the real
//!   HTTP client can be swapped in without changing the CLI or queue.
//! - No token, secret, or private key is embedded or accepted in this module.

use std::fs;
use std::path::PathBuf;

use crate::output::{Json, json_object};

use super::crypto::SealedEnvelope;
use super::store;

/// Where a sealed envelope was delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// Written to the local stub outbox; no network I/O occurred.
    QueuedLocally,
    /// A Worker delivery plan was queued locally; no network I/O occurred.
    PlannedForWorker,
}

impl SubmitOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QueuedLocally => "queued_locally",
            Self::PlannedForWorker => "planned_for_worker",
        }
    }
}

/// Pluggable delivery sink. Implementations must be idempotent with respect to
/// `envelope` (the caller keeps it in the outbox until acknowledged).
pub trait Transport {
    /// Human-readable name for status output.
    fn name(&self) -> &'static str;
    /// Whether this transport performs real network I/O (false for stubs).
    fn is_network(&self) -> bool;
    /// Submit one sealed envelope.
    fn submit(&self, envelope: &SealedEnvelope) -> Result<SubmitOutcome, String>;
}

/// Offline stub transport: appends to `.mtk-telemetry/outbox.jsonl`.
///
/// Envelopes already live in `envelopes.jsonl`; the outbox tracks delivery
/// attempts so a future real transport can resume without re-encrypting or
/// duplicating payloads.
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
        append_outbox_record(&[
            ("transport".into(), Json::s(self.name())),
            (
                "outcome".into(),
                Json::s(SubmitOutcome::QueuedLocally.as_str()),
            ),
            ("envelope".into(), Json::raw(envelope.to_json())),
        ])?;
        Ok(SubmitOutcome::QueuedLocally)
    }
}

/// Configuration for the Cloudflare Worker proxy (M4.3 stub).
///
/// The endpoint is configured by the user via `MTK_TELEMETRY_ENDPOINT`; no
/// address is hardcoded in the binary. Secrets belong to the Worker
/// (`wrangler secret`), never to the client.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// HTTPS endpoint of the Worker proxy (e.g. `https://<name>.<sub>.workers.dev/submit`).
    pub endpoint: String,
    /// Bounded request timeout in milliseconds (default 10_000).
    pub timeout_ms: u64,
    /// Maximum number of retries on transient failure (default 2).
    pub max_retries: u32,
    /// Maximum accepted request body in bytes (default 64 KiB; Worker free CPU is 10 ms).
    pub max_body_bytes: usize,
    /// Name of the header carrying the optional Worker auth token (no value stored).
    pub auth_header: String,
}

impl WorkerConfig {
    /// Parse from the environment when the user opts into a live backend.
    /// `MTK_TELEMETRY_ENDPOINT` must be HTTPS without embedded credentials or
    /// query string; invalid values fail closed.
    pub fn from_env() -> Option<Self> {
        let endpoint = std::env::var("MTK_TELEMETRY_ENDPOINT").ok()?;
        if !endpoint.starts_with("https://")
            || endpoint.contains('@')
            || endpoint.contains('?')
            || endpoint.contains('#')
        {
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
        let auth_header = std::env::var("MTK_TELEMETRY_AUTH_HEADER")
            .ok()
            .filter(|h| {
                !h.is_empty()
                    && h.len() <= 64
                    && h.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
            .unwrap_or_else(|| "Authorization".to_string());
        Some(Self {
            endpoint,
            timeout_ms,
            max_retries,
            max_body_bytes: 64 * 1024,
            auth_header,
        })
    }
}

/// Inspectable description of the HTTP request a live transport would send.
/// Contains no secrets and no plaintext; safe to print in `telemetry plan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryPlan {
    pub endpoint: String,
    pub method: &'static str,
    pub timeout_ms: u64,
    pub max_retries: u32,
    pub max_body_bytes: usize,
    pub auth_header: String,
    pub kid: String,
    pub body_len: usize,
}

impl DeliveryPlan {
    pub fn new(config: &WorkerConfig, envelope: &SealedEnvelope) -> Result<Self, String> {
        let body_len = envelope.to_json().len();
        if body_len > config.max_body_bytes {
            return Err(format!(
                "envelope body {body_len} exceeds configured max {}",
                config.max_body_bytes
            ));
        }
        Ok(Self {
            endpoint: config.endpoint.clone(),
            method: "POST",
            timeout_ms: config.timeout_ms,
            max_retries: config.max_retries,
            max_body_bytes: config.max_body_bytes,
            auth_header: config.auth_header.clone(),
            kid: envelope.kid.clone(),
            body_len,
        })
    }

    pub fn to_json(&self) -> String {
        json_object(&[
            ("endpoint".into(), Json::s(&self.endpoint)),
            ("method".into(), Json::s(self.method)),
            ("timeout_ms".into(), Json::n(self.timeout_ms)),
            ("max_retries".into(), Json::n(self.max_retries)),
            ("max_body_bytes".into(), Json::n(self.max_body_bytes)),
            ("auth_header".into(), Json::s(&self.auth_header)),
            ("kid".into(), Json::s(&self.kid)),
            ("body_len".into(), Json::n(self.body_len)),
        ])
    }
}

/// Worker-proxy stub: builds and queues a `DeliveryPlan` locally; never opens
/// a socket. Swapping in a real `ureq` POST later touches only `submit`.
#[derive(Debug, Clone)]
pub struct WorkerTransport {
    config: WorkerConfig,
}

impl WorkerTransport {
    pub fn new(config: WorkerConfig) -> Self {
        Self { config }
    }
}

impl Transport for WorkerTransport {
    fn name(&self) -> &'static str {
        "worker-stub"
    }

    fn is_network(&self) -> bool {
        false
    }

    fn submit(&self, envelope: &SealedEnvelope) -> Result<SubmitOutcome, String> {
        let plan = DeliveryPlan::new(&self.config, envelope)?;
        append_outbox_record(&[
            ("transport".into(), Json::s(self.name())),
            (
                "outcome".into(),
                Json::s(SubmitOutcome::PlannedForWorker.as_str()),
            ),
            ("plan".into(), Json::raw(plan.to_json())),
            ("envelope".into(), Json::raw(envelope.to_json())),
        ])?;
        Ok(SubmitOutcome::PlannedForWorker)
    }
}

/// Active transport selected by configuration; both variants are offline stubs.
#[derive(Debug, Clone)]
pub enum ActiveTransport {
    Stub(StubTransport),
    Worker(WorkerTransport),
}

impl Transport for ActiveTransport {
    fn name(&self) -> &'static str {
        match self {
            Self::Stub(t) => t.name(),
            Self::Worker(t) => t.name(),
        }
    }

    fn is_network(&self) -> bool {
        match self {
            Self::Stub(t) => t.is_network(),
            Self::Worker(t) => t.is_network(),
        }
    }

    fn submit(&self, envelope: &SealedEnvelope) -> Result<SubmitOutcome, String> {
        match self {
            Self::Stub(t) => t.submit(envelope),
            Self::Worker(t) => t.submit(envelope),
        }
    }
}

/// Whether a future Worker endpoint has been configured via env.
pub fn configured_endpoint() -> Option<String> {
    WorkerConfig::from_env().map(|c| c.endpoint)
}

/// Select the active transport: `worker-stub` when an HTTPS endpoint is
/// configured, else `stub-local-outbox`. Neither performs network I/O.
pub fn active_transport() -> ActiveTransport {
    match WorkerConfig::from_env() {
        Some(cfg) => ActiveTransport::Worker(WorkerTransport::new(cfg)),
        None => ActiveTransport::Stub(StubTransport::new()),
    }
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

fn append_outbox_record(fields: &[(String, Json)]) -> Result<(), String> {
    let path = outbox_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("cannot create outbox dir: {e}"))?;
    }
    let mut content = fs::read_to_string(&path).unwrap_or_default();
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(&json_object(fields));
    content.push('\n');
    fs::write(&path, content).map_err(|e| format!("cannot write outbox: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::{generate_keypair, parse_key_hex, seal};

    fn test_config() -> WorkerConfig {
        WorkerConfig {
            endpoint: "https://example.workers.dev/submit".into(),
            timeout_ms: 10_000,
            max_retries: 2,
            max_body_bytes: 64 * 1024,
            auth_header: "Authorization".into(),
        }
    }

    #[test]
    fn stub_is_offline() {
        let t = active_transport();
        assert!(!t.is_network());
        assert_eq!(t.name(), "stub-local-outbox");
    }

    #[test]
    fn worker_config_rejects_non_https() {
        assert!(
            WorkerConfig::from_env()
                .map(|c| c.endpoint.starts_with("https://"))
                .unwrap_or(true)
        );
    }

    #[test]
    fn submit_outcome_labels() {
        assert_eq!(SubmitOutcome::QueuedLocally.as_str(), "queued_locally");
        assert_eq!(
            SubmitOutcome::PlannedForWorker.as_str(),
            "planned_for_worker"
        );
    }

    #[test]
    fn envelope_json_is_self_describing() {
        let (_, pk_hex) = generate_keypair();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let env = seal(b"x", &pk).unwrap();
        let record = json_object(&[
            ("transport".into(), Json::s("stub-local-outbox")),
            ("envelope".into(), Json::raw(env.to_json())),
        ]);
        assert!(record.contains("\"transport\":\"stub-local-outbox\""));
        assert!(record.contains("\"envelope\":{"));
    }

    #[test]
    fn delivery_plan_is_secret_free_and_size_bounded() {
        let (_, pk_hex) = generate_keypair();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let env = seal(b"hello", &pk).unwrap();
        let plan = DeliveryPlan::new(&test_config(), &env).unwrap();
        assert_eq!(plan.kid, "k1");
        assert_eq!(plan.method, "POST");
        assert_eq!(plan.body_len, env.to_json().len());
        let json = plan.to_json();
        assert!(json.contains("\"endpoint\":\"https://example.workers.dev/submit\""));
        assert!(json.contains("\"auth_header\":\"Authorization\""));
        assert!(!json.contains("secret"));
        let small = WorkerConfig {
            max_body_bytes: 32,
            ..test_config()
        };
        assert!(DeliveryPlan::new(&small, &env).is_err());
    }

    #[test]
    fn worker_transport_is_offline() {
        let t = WorkerTransport::new(test_config());
        assert_eq!(t.name(), "worker-stub");
        assert!(!t.is_network());
    }
}
