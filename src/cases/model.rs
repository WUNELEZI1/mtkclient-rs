//! Case library data model (M6).
//!
//! A `CaseEntry` is the de-identified JSONL record produced by M4.1's
//! `CaseRecord::to_json()`, optionally tagged with its origin. Every entry is
//! re-checked through the telemetry redaction guard on load so an imported
//! community file can never smuggle paths, emails, IPs or serials into the
//! local library. All fields are bounded scalars — never free-form notes.

use crate::output::Json;
use crate::telemetry::{CaseRecord, CaseTitle, Environment, HostOs, Outcome, validate};

use super::json::{JVal, parse};

/// Origin of a case entry, surfaced in explanations for honesty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaseSource {
    /// Built-in synthetic demo case (never mistaken for field data).
    Seed,
    /// Imported from a user-provided local JSONL file.
    Imported,
    /// Loaded from the local case library.
    Local,
}

impl CaseSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Seed => "seed",
            Self::Imported => "imported",
            Self::Local => "local",
        }
    }
}

/// One validated, de-identified telemetry case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseEntry {
    pub schema_version: u32,
    pub timestamp_unix: u64,
    pub timestamp_utc: String,
    pub tool_version: String,
    pub host_os: HostOs,
    pub arch: String,
    pub locale: String,
    pub expert_mode: bool,
    pub chip: String,
    pub preloader_ver: Option<String>,
    pub da_ver: Option<String>,
    pub layout_digest: Option<String>,
    pub command_path: String,
    pub outcome: Outcome,
    pub error_code: Option<String>,
    pub elapsed_ms: u32,
    pub title: String,
    pub summary: String,
    pub source: CaseSource,
}

impl CaseEntry {
    /// Convert from a freshly built `CaseRecord` (already validated).
    pub fn from_record(record: &CaseRecord, source: CaseSource) -> Result<Self, String> {
        validate(record).map_err(|e| e.to_string())?;
        Ok(Self {
            schema_version: record.schema_version,
            timestamp_unix: record.timestamp_unix,
            timestamp_utc: record.timestamp_utc.clone(),
            tool_version: record.env.tool_version.clone(),
            host_os: record.env.host_os,
            arch: record.env.arch.clone(),
            locale: record.env.locale.clone(),
            expert_mode: record.env.expert_mode,
            chip: record.chip.clone(),
            preloader_ver: record.preloader_ver.clone(),
            da_ver: record.da_ver.clone(),
            layout_digest: record.layout_digest.clone(),
            command_path: record.command_path.clone(),
            outcome: record.outcome,
            error_code: record.error_code.clone(),
            elapsed_ms: record.elapsed_ms,
            title: record.case_title.title.clone(),
            summary: record.case_title.summary.clone(),
            source,
        })
    }

    /// Parse and validate one JSONL line. Rejects any record failing the
    /// redaction guard, malformed JSON, unknown enum labels or bad scalars.
    /// An explicit `source` tag in the JSON takes precedence over `default_source`.
    pub fn from_json(line: &str, default_source: CaseSource) -> Result<Self, String> {
        let v = parse(line)?;
        let source = match v.get("source").and_then(JVal::as_str) {
            Some("seed") => CaseSource::Seed,
            Some("imported") => CaseSource::Imported,
            Some("local") => CaseSource::Local,
            _ => default_source,
        };
        let get_str = |key: &str| -> Result<String, String> {
            v.get(key)
                .and_then(JVal::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("missing string field '{key}'"))
        };
        let opt_str = |key: &str| -> Result<Option<String>, String> {
            match v.get(key) {
                None | Some(JVal::Null) => Ok(None),
                Some(JVal::Str(s)) => Ok(Some(s.clone())),
                _ => Err(format!("invalid optional string field '{key}'")),
            }
        };
        let num = |key: &str| -> Result<u64, String> {
            v.get(key)
                .and_then(JVal::as_u64)
                .ok_or_else(|| format!("missing numeric field '{key}'"))
        };
        let title_obj = v.get("case_title").ok_or("missing case_title object")?;
        let title = title_obj
            .get("title")
            .and_then(JVal::as_str)
            .ok_or("missing case_title.title")?;
        let summary = title_obj
            .get("summary")
            .and_then(JVal::as_str)
            .ok_or("missing case_title.summary")?;
        let host_os = match get_str("host_os")?.as_str() {
            "windows" => HostOs::Windows,
            "linux" => HostOs::Linux,
            "macos" => HostOs::MacOs,
            _ => return Err("unknown host_os".into()),
        };
        let outcome = match get_str("outcome")?.as_str() {
            "success" => Outcome::Success,
            "failed" => Outcome::Failed,
            "aborted" => Outcome::Aborted,
            _ => return Err("unknown outcome".into()),
        };
        let schema_version = num("schema_version")?;
        let record = CaseRecord {
            schema_version: u32::try_from(schema_version).map_err(|_| "bad schema_version")?,
            timestamp_unix: num("timestamp_unix")?,
            timestamp_utc: get_str("timestamp_utc")?,
            env: Environment {
                tool_version: get_str("tool_version")?,
                host_os,
                arch: get_str("arch")?,
                locale: get_str("locale")?,
                expert_mode: v
                    .get("expert_mode")
                    .and_then(JVal::as_bool)
                    .ok_or("missing expert_mode")?,
            },
            chip: get_str("chip")?,
            preloader_ver: opt_str("preloader_ver")?,
            da_ver: opt_str("da_ver")?,
            layout_digest: opt_str("layout_digest")?,
            command_path: get_str("command_path")?,
            outcome,
            error_code: opt_str("error_code")?,
            elapsed_ms: u32::try_from(num("elapsed_ms")?).map_err(|_| "bad elapsed_ms")?,
            case_title: CaseTitle {
                title: title.to_string(),
                summary: summary.to_string(),
            },
        };
        Self::from_record(&record, source)
    }

    /// Render back to the stable case JSONL schema plus an origin tag.
    pub fn to_json(&self) -> String {
        let record = CaseRecord {
            schema_version: self.schema_version,
            timestamp_unix: self.timestamp_unix,
            timestamp_utc: self.timestamp_utc.clone(),
            env: Environment {
                tool_version: self.tool_version.clone(),
                host_os: self.host_os,
                arch: self.arch.clone(),
                locale: self.locale.clone(),
                expert_mode: self.expert_mode,
            },
            chip: self.chip.clone(),
            preloader_ver: self.preloader_ver.clone(),
            da_ver: self.da_ver.clone(),
            layout_digest: self.layout_digest.clone(),
            command_path: self.command_path.clone(),
            outcome: self.outcome,
            error_code: self.error_code.clone(),
            elapsed_ms: self.elapsed_ms,
            case_title: CaseTitle {
                title: self.title.clone(),
                summary: self.summary.clone(),
            },
        };
        // Reuse the canonical serializer, then append the origin tag.
        let base = record.to_json();
        let inner = base.strip_suffix('}').unwrap_or(&base);
        let tag = crate::output::json_object(&[("source".into(), Json::s(self.source.as_str()))]);
        let tag_inner = &tag[1..tag.len() - 1];
        format!("{inner},{tag_inner}}}")
    }
}

/// Bounded query for deterministic case inference.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaseQuery {
    pub chip: Option<String>,
    pub command_path: Option<String>,
    pub outcome: Option<String>,
    pub error_code: Option<String>,
    pub limit: usize,
}

impl CaseQuery {
    pub fn limit_or_default(&self) -> usize {
        if self.limit == 0 {
            3
        } else {
            self.limit.min(20)
        }
    }
}

/// One matched signal with its weight, for an explainable recommendation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub field: &'static str,
    pub detail: String,
    pub points: u32,
}

impl Evidence {
    pub fn to_json(&self) -> String {
        crate::output::json_object(&[
            ("field".into(), Json::s(self.field)),
            ("detail".into(), Json::s(&self.detail)),
            ("points".into(), Json::n(self.points)),
        ])
    }
}

/// A cluster of similar cases and the recommended path derived from them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recommendation {
    pub command_path: String,
    pub error_code: Option<String>,
    pub confidence: u32,
    pub sample_count: usize,
    pub success_count: usize,
    pub evidence: Vec<Evidence>,
    pub explanation: String,
    pub top_blockers: Vec<String>,
    pub low_sample: bool,
}

impl Recommendation {
    pub fn to_json(&self) -> String {
        let ev: Vec<String> = self.evidence.iter().map(Evidence::to_json).collect();
        let blockers: Vec<String> = self
            .top_blockers
            .iter()
            .map(|s| Json::s(s).to_json_string())
            .collect();
        crate::output::json_object(&[
            ("command_path".into(), Json::s(&self.command_path)),
            (
                "error_code".into(),
                match &self.error_code {
                    Some(s) => Json::s(s),
                    None => Json::raw("null"),
                },
            ),
            ("confidence".into(), Json::n(self.confidence)),
            ("sample_count".into(), Json::n(self.sample_count)),
            ("success_count".into(), Json::n(self.success_count)),
            ("evidence".into(), Json::raw(format!("[{}]", ev.join(",")))),
            ("explanation".into(), Json::s(&self.explanation)),
            (
                "top_blockers".into(),
                Json::raw(format!("[{}]", blockers.join(","))),
            ),
            ("low_sample".into(), Json::b(self.low_sample)),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_json() -> String {
        crate::output::json_object(&[
            ("schema_version".into(), Json::n(1)),
            ("timestamp_unix".into(), Json::n(1_700_000_000u64)),
            ("timestamp_utc".into(), Json::s("2023-11-14T22:13:00Z")),
            ("tool_version".into(), Json::s("0.1.6")),
            ("host_os".into(), Json::s("windows")),
            ("arch".into(), Json::s("x86_64")),
            ("locale".into(), Json::s("en-US")),
            ("expert_mode".into(), Json::b(false)),
            ("chip".into(), Json::s("MT6768")),
            ("preloader_ver".into(), Json::raw("null")),
            ("da_ver".into(), Json::s("v5")),
            ("layout_digest".into(), Json::raw("null")),
            ("command_path".into(), Json::s("flash_w")),
            ("outcome".into(), Json::s("failed")),
            ("error_code".into(), Json::s("E_AUTH_L2")),
            ("elapsed_ms".into(), Json::n(1240)),
            (
                "case_title".into(),
                Json::raw(crate::output::json_object(&[
                    (
                        "title".into(),
                        Json::s("blocked · MT6768 · exploit · carbonara"),
                    ),
                    ("summary".into(), Json::s("3 steps / 1240ms, goal unmet")),
                ])),
            ),
        ])
    }

    #[test]
    fn parses_and_rejects_pii() {
        let e = CaseEntry::from_json(&sample_json(), CaseSource::Local).unwrap();
        assert_eq!(e.chip, "MT6768");
        assert_eq!(e.source, CaseSource::Local);
        assert!(
            CaseEntry::from_json(
                &sample_json().replace("MT6768", "C:\\Users\\x"),
                CaseSource::Local
            )
            .is_err()
        );
    }

    #[test]
    fn json_roundtrip_preserves_origin() {
        let e = CaseEntry::from_json(&sample_json(), CaseSource::Seed).unwrap();
        let line = e.to_json();
        let back = CaseEntry::from_json(&line, CaseSource::Local).unwrap();
        assert_eq!(back.chip, e.chip);
        assert_eq!(back.source, CaseSource::Seed);
        assert_eq!(back.error_code, e.error_code);
    }
}
