//! Local-only telemetry transport (M4.2).
//!
//! Contract:
//! - `Transport::submit` takes a `SealedEnvelope` (already redacted + encrypted)
//!   and returns a `SubmitOutcome`. It never sees plaintext or credentials.
//! - This build performs **no network I/O at all**. A bundle is written to a
//!   local file and the user is instructed to email it to the maintainer
//!   address. There is no server, Worker, token, or automatic upload.

use std::fs;
use std::path::PathBuf;

use crate::output::{Json, json_object};

use super::crypto::SealedEnvelope;
use super::store;

/// Maintainer address that users manually send support bundles to.
pub const SUPPORT_EMAIL: &str = "wunelezi114514@gmail.com";
/// Subject used for the manual support email.
pub const SUPPORT_SUBJECT: &str = "mtkclient-rs support bundle";

/// Where a sealed envelope was delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// Written to the local outbox; no network I/O occurred.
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
    /// Whether this transport performs real network I/O (always false here).
    fn is_network(&self) -> bool;
    /// Submit one sealed envelope.
    fn submit(&self, envelope: &SealedEnvelope) -> Result<SubmitOutcome, String>;
}

/// Offline local transport: appends to `.mtk-telemetry/outbox.jsonl`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StubTransport;

impl StubTransport {
    pub fn new() -> Self {
        Self
    }
}

impl Transport for StubTransport {
    fn name(&self) -> &'static str {
        "local-email-bundle"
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
            ("recipient".into(), Json::s(SUPPORT_EMAIL)),
            ("network".into(), Json::b(false)),
            ("envelope".into(), Json::raw(envelope.to_json())),
        ])?;
        Ok(SubmitOutcome::QueuedLocally)
    }
}

/// Inspectable description of the manual email handoff. Contains no secrets
/// and no plaintext; safe to print in `telemetry plan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryPlan {
    pub recipient: String,
    pub subject: String,
    pub method: &'static str,
    pub body_len: usize,
}

impl DeliveryPlan {
    pub fn new(envelope: &SealedEnvelope) -> Result<Self, String> {
        let body_len = envelope.to_json().len();
        if body_len > 64 * 1024 {
            return Err(format!("envelope body {body_len} exceeds 64 KiB limit"));
        }
        Ok(Self {
            recipient: SUPPORT_EMAIL.to_string(),
            subject: SUPPORT_SUBJECT.to_string(),
            method: "manual-email",
            body_len,
        })
    }

    pub fn to_json(&self) -> String {
        json_object(&[
            ("recipient".into(), Json::s(&self.recipient)),
            ("subject".into(), Json::s(&self.subject)),
            ("method".into(), Json::s(self.method)),
            ("network".into(), Json::b(false)),
            ("body_len".into(), Json::n(self.body_len)),
        ])
    }
}

/// Select the active transport. Always the local bundle transport (no network).
pub fn active_transport() -> StubTransport {
    StubTransport::new()
}

/// Build a `mailto:` link that opens the user's mail client, pre-filled with
/// recipient and subject. Attachments cannot be added via mailto, so callers
/// also print the bundle path.
pub fn mailto_link() -> String {
    format!(
        "mailto:{SUPPORT_EMAIL}?subject={}",
        SUPPORT_SUBJECT.replace(' ', "%20")
    )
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

    #[test]
    fn active_transport_is_local_and_never_network() {
        let t = active_transport();
        assert!(!t.is_network());
        assert_eq!(t.name(), "local-email-bundle");
    }

    #[test]
    fn submit_outcome_labels() {
        assert_eq!(SubmitOutcome::QueuedLocally.as_str(), "queued_locally");
    }

    #[test]
    fn delivery_plan_targets_email_and_is_secret_free() {
        let (_, pk_hex) = generate_keypair();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let env = seal(b"hello", &pk).unwrap();
        let plan = DeliveryPlan::new(&env).unwrap();
        assert_eq!(plan.recipient, "wunelezi114514@gmail.com");
        assert_eq!(plan.method, "manual-email");
        assert_eq!(plan.body_len, env.to_json().len());
        let json = plan.to_json();
        assert!(json.contains("\"network\":false"));
        assert!(json.contains("wunelezi114514@gmail.com"));
        assert!(!json.contains("secret"));
    }

    #[test]
    fn mailto_points_at_maintainer() {
        let link = mailto_link();
        assert!(link.starts_with("mailto:wunelezi114514@gmail.com?subject="));
        assert!(!link.contains("workers.dev"));
    }
}
