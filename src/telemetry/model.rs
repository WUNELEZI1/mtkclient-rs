//! Telemetry case record data model (M4.1).
//!
//! A `CaseRecord` is the plaintext, fully-redacted payload that a client
//! produces locally. It is reviewed by the user, then sealed into an encrypted
//! envelope by `crypto` before any export. All fields are structural enums or
//! bounded scalars — never free-form user strings — so no path / username /
//! IMEI can leak through. See develop/INNOVATION_PLAN.md sections 5, 21, 22.

use crate::output::Json;

/// Tool host OS (mirrors `planning::HostOs` labels, kept local to avoid a
/// dependency from the leaf telemetry layer back into planning).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    Windows,
    Linux,
    MacOs,
    Unknown,
}

impl HostOs {
    pub fn detect() -> Self {
        match std::env::consts::OS {
            "windows" => Self::Windows,
            "linux" => Self::Linux,
            "macos" => Self::MacOs,
            _ => Self::Unknown,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::Unknown => "unknown",
        }
    }
}

/// Operation outcome category (bounded enum, not a free-form error string).
/// All variants are part of the record contract even if a given build only
/// emits a subset.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failed,
    Aborted,
}

impl Outcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failed => "failed",
            Self::Aborted => "aborted",
        }
    }
}

/// Planner-derived, deterministic title + summary (section 22).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseTitle {
    pub title: String,
    pub summary: String,
}

/// Runtime environment, fully redacted (section 22.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    pub tool_version: String,
    pub host_os: HostOs,
    pub arch: String,
    pub locale: String,
    pub expert_mode: bool,
}

/// The complete plaintext case record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseRecord {
    pub schema_version: u32,
    /// Unix seconds (UTC). See `timestamp_utc` for the ISO form.
    pub timestamp_unix: u64,
    /// Coarse ISO-8601 UTC timestamp (minute precision) to reduce identifiability.
    pub timestamp_utc: String,
    pub env: Environment,
    /// Chip model code (e.g. "MT6768"), from device info — bounded token.
    pub chip: String,
    /// Preloader version token, if known.
    pub preloader_ver: Option<String>,
    /// DA version token, if known.
    pub da_ver: Option<String>,
    /// Partition layout digest (hash, not raw names).
    pub layout_digest: Option<String>,
    /// Command path enum label (e.g. "flash_w", "doctor").
    pub command_path: String,
    pub outcome: Outcome,
    /// Bounded error code token, never a free-form message.
    pub error_code: Option<String>,
    /// Elapsed milliseconds, bounded.
    pub elapsed_ms: u32,
    /// Planner-derived title/summary.
    pub case_title: CaseTitle,
}

impl CaseRecord {
    /// Render the plaintext record as a strict JSON object (for local preview
    /// and as the AEAD plaintext). Uses the same escaping as the M2 contract.
    #[allow(clippy::vec_init_then_push)]
    pub fn to_json(&self) -> String {
        let mut fields: Vec<(String, Json)> = Vec::new();
        fields.push(("schema_version".into(), Json::n(self.schema_version)));
        fields.push(("timestamp_unix".into(), Json::n(self.timestamp_unix)));
        fields.push(("timestamp_utc".into(), Json::s(&self.timestamp_utc)));
        fields.push(("tool_version".into(), Json::s(&self.env.tool_version)));
        fields.push(("host_os".into(), Json::s(self.env.host_os.as_str())));
        fields.push(("arch".into(), Json::s(&self.env.arch)));
        fields.push(("locale".into(), Json::s(&self.env.locale)));
        fields.push(("expert_mode".into(), Json::b(self.env.expert_mode)));
        fields.push(("chip".into(), Json::s(&self.chip)));
        push_opt(&mut fields, "preloader_ver", &self.preloader_ver);
        push_opt(&mut fields, "da_ver", &self.da_ver);
        push_opt(&mut fields, "layout_digest", &self.layout_digest);
        fields.push(("command_path".into(), Json::s(&self.command_path)));
        fields.push(("outcome".into(), Json::s(self.outcome.as_str())));
        push_opt(&mut fields, "error_code", &self.error_code);
        fields.push(("elapsed_ms".into(), Json::n(self.elapsed_ms)));
        // Nested title object.
        let title_obj = crate::output::json_object(&[
            ("title".into(), Json::s(&self.case_title.title)),
            ("summary".into(), Json::s(&self.case_title.summary)),
        ]);
        fields.push(("case_title".into(), Json::raw(title_obj)));
        crate::output::json_object(&fields)
    }
}

fn push_opt(fields: &mut Vec<(String, Json)>, key: &str, value: &Option<String>) {
    match value {
        Some(v) => fields.push((key.into(), Json::s(v))),
        None => fields.push((key.into(), Json::raw("null"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CaseRecord {
        CaseRecord {
            schema_version: 1,
            timestamp_unix: 1_700_000_000,
            timestamp_utc: "2023-11-14T22:13:20Z".into(),
            env: Environment {
                tool_version: "0.1.6".into(),
                host_os: HostOs::Windows,
                arch: "x86_64".into(),
                locale: "en-US".into(),
                expert_mode: false,
            },
            chip: "MT6768".into(),
            preloader_ver: None,
            da_ver: Some("v5".into()),
            layout_digest: Some("a1b2c3".into()),
            command_path: "flash_w".into(),
            outcome: Outcome::Failed,
            error_code: Some("E_AUTH_L2".into()),
            elapsed_ms: 1240,
            case_title: CaseTitle {
                title: "blocked - MT6768 - exploit/carbonara".into(),
                summary: "3 steps / 1240ms".into(),
            },
        }
    }

    #[test]
    fn to_json_is_valid_and_flat_redacted() {
        let j = sample().to_json();
        assert!(j.starts_with('{') && j.ends_with('}'));
        assert!(j.contains("\"host_os\":\"windows\""));
        assert!(j.contains("\"outcome\":\"failed\""));
        assert!(j.contains("\"case_title\""));
        assert!(j.contains("\"title\""));
        // No free-form paths.
        assert!(!j.contains("C:\\"));
    }

    #[test]
    fn host_os_labels() {
        assert_eq!(HostOs::Windows.as_str(), "windows");
        assert_eq!(HostOs::Linux.as_str(), "linux");
    }

    #[test]
    fn outcome_labels() {
        assert_eq!(Outcome::Success.as_str(), "success");
        assert_eq!(Outcome::Failed.as_str(), "failed");
        assert_eq!(Outcome::Aborted.as_str(), "aborted");
    }
}
