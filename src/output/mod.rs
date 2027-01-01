//! Machine-readable CLI output contract (M2).
//!
//! A GUI or script consumes a *single strict-JSON object* on **stdout** and
//! nothing else. All human-facing progress, notices and diagnostics go to
//! **stderr**, so stdout stays parseable. In `text` mode the same content is
//! rendered for humans on stdout and notices on stderr.
//!
//! The contract is intentionally dependency-free (no `serde_json`): a minimal
//! [`Json`] value builder and strict escaping reproduce the exact style used by
//! `cmd::spec::render` and `cmd::doctor`. Every renderer is a pure function
//! returning a `String`; the I/O helpers in [`emit`] are the only places that
//! touch stdout/stderr, which keeps the whole contract unit-testable offline.
//!
//! Envelope shape (always stable, `schema_version` allows future additions):
//! ```text
//! {"schema_version":1,"command":"recipe","status":"ok",
//!  "data":{ ... }, "warnings":[{"step":"erase-data","text":"..."}]}
//! ```
//!
//! Error envelopes additionally carry `error_info`:
//! `{"code":"timeout","exit_code":5,"retryable":true,"hint":"..."}` so a
//! toolbox never has to parse the human-readable `error` string.

use std::fmt::Write as _;

pub mod emit;
pub mod exit;

/// Requested output format. Defaults to `Text` when unspecified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
}

impl OutputFormat {
    /// Parse `--format text|json`. Case-insensitive; rejects anything else.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            other => Err(format!("unknown output format '{other}' (text|json)")),
        }
    }

    /// Extract the format from a raw command arg slice. Supports both
    /// `--format json` and `--format=json`; the last occurrence wins. An
    /// explicit invalid value is an error (never silently ignored).
    pub fn from_args(args: &[String]) -> Result<Self, String> {
        let mut fmt = Self::Text;
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if a == "--json" {
                fmt = Self::Json;
            } else if let Some(v) = a.strip_prefix("--format=") {
                fmt = Self::parse(v)?;
            } else if a == "--format" {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "--format needs a value (text|json)".to_string())?;
                fmt = Self::parse(v)?;
                i += 1;
            }
            i += 1;
        }
        Ok(fmt)
    }

    pub fn is_json(self) -> bool {
        matches!(self, Self::Json)
    }

    /// Resolve the format for a command that parses its own args: an explicit
    /// `--format` / `--json` after the command wins, otherwise the root value.
    pub fn resolve_local(args: &[String], root: OutputFormat) -> Result<Self, String> {
        if args
            .iter()
            .any(|a| a == "--format" || a.starts_with("--format=") || a == "--json")
        {
            Self::from_args(args)
        } else {
            Ok(root)
        }
    }

    /// Whether the raw argument list (anywhere, before or after the command)
    /// asks for JSON output. Invalid `--format` values are ignored here; the
    /// command parser reports them precisely. `MTK_JSON=1` / `MTK_FORMAT` are
    /// accepted as environment fallbacks.
    pub fn requested_json(args: &[String]) -> bool {
        if args.iter().any(|a| a == "--json") {
            return true;
        }
        if let Ok(fmt) = Self::from_args(args) {
            if fmt.is_json() {
                return true;
            }
        } else {
            // An explicit but invalid --format must not be masked by env.
            return false;
        }
        if let Ok(v) = std::env::var("MTK_JSON")
            && matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        {
            return true;
        }
        std::env::var("MTK_FORMAT")
            .ok()
            .and_then(|v| Self::parse(&v).ok())
            .map(OutputFormat::is_json)
            .unwrap_or(false)
    }
}

/// Strict JSON string escaping (no dependency), identical to the project's
/// existing renderers so GUI parsers see one canonical encoding.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn jstr(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

/// Minimal JSON value for building the `data` object without a dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    Str(String),
    Bool(bool),
    Num(String),
    /// A pre-rendered JSON value (array/object/nested envelope) inserted verbatim.
    Raw(String),
}

impl Json {
    pub fn s(v: impl Into<String>) -> Self {
        Self::Str(v.into())
    }
    pub fn b(v: bool) -> Self {
        Self::Bool(v)
    }
    pub fn n(v: impl std::fmt::Display) -> Self {
        Self::Num(v.to_string())
    }
    pub fn raw(v: impl Into<String>) -> Self {
        Self::Raw(v.into())
    }

    /// Render this value to a strict-JSON string. Public so commands that build
    /// nested `data` structures can compose values without hand-rolling escapes.
    pub fn to_json_string(&self) -> String {
        self.render()
    }

    fn render(&self) -> String {
        match self {
            Self::Str(s) => jstr(s),
            Self::Bool(b) => b.to_string(),
            Self::Num(n) => n.clone(),
            Self::Raw(r) => r.clone(),
        }
    }
}

/// A single explicit warning (e.g. impending data loss).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub step: String,
    pub text: String,
}

impl Warning {
    pub fn new(step: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            step: step.into(),
            text: text.into(),
        }
    }
}

/// Overall outcome of the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Error,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
        }
    }
}

/// The stable top-level response object written to stdout in JSON mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    command: String,
    status: Status,
    data: Vec<(String, Json)>,
    warnings: Vec<Warning>,
    error: Option<String>,
    /// Explicit classification (from a typed `ToolError`) when available.
    error_info: Option<String>,
}

impl Envelope {
    pub fn new(command: impl Into<String>, status: Status) -> Self {
        Self {
            command: command.into(),
            status,
            data: Vec::new(),
            warnings: Vec::new(),
            error: None,
            error_info: None,
        }
    }

    pub fn ok(command: impl Into<String>) -> Self {
        Self::new(command, Status::Ok)
    }

    pub fn err(command: impl Into<String>, message: impl Into<String>) -> Self {
        let mut e = Self::new(command, Status::Error);
        e.error = Some(message.into());
        e
    }

    /// Build an error envelope whose `error_info` comes from a typed failure
    /// class rather than keyword heuristics on the message.
    pub fn err_with_info(
        command: impl Into<String>,
        message: impl Into<String>,
        info: &exit::FailureInfo,
    ) -> Self {
        let mut e = Self::err(command, message);
        e.error_info = Some(exit::error_info_for(info));
        e
    }

    pub fn data(mut self, key: impl Into<String>, value: Json) -> Self {
        self.data.push((key.into(), value));
        self
    }

    pub fn warning(mut self, warning: Warning) -> Self {
        self.warnings.push(warning);
        self
    }

    pub fn warnings<I>(mut self, warnings: I) -> Self
    where
        I: IntoIterator<Item = Warning>,
    {
        for w in warnings {
            self = self.warning(w);
        }
        self
    }

    /// Render strict JSON with a trailing newline. Field order is fixed:
    /// schema_version, command, status, data, warnings, (error).
    pub fn render_json(&self) -> String {
        let mut out = String::from("{");
        let _ = write!(out, "\"schema_version\":1,");
        let _ = write!(out, "\"command\":{},", jstr(&self.command));
        let _ = write!(out, "\"status\":{},", jstr(self.status.as_str()));

        out.push_str("\"data\":{");
        for (i, (k, v)) in self.data.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "{}:{}", jstr(k), v.render());
        }
        out.push_str("},");

        out.push_str("\"warnings\":[");
        for (i, w) in self.warnings.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"step\":{},\"text\":{}}}",
                jstr(&w.step),
                jstr(&w.text)
            );
        }
        out.push(']');

        if let Some(err) = &self.error {
            let _ = write!(out, ",\"error\":{}", jstr(err));
            let info = self
                .error_info
                .clone()
                .unwrap_or_else(|| exit::error_info_json(err));
            let _ = write!(out, ",\"error_info\":{}", info);
        }
        out.push_str("}\n");
        out
    }
}

/// Serialize a slice of `(key, Json)` pairs as a strict JSON object (no braces
/// newline), useful as a nested `data` value via [`Json::raw`].
pub fn json_object(fields: &[(String, Json)]) -> String {
    let mut out = String::from("{");
    for (i, (k, v)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}:{}", jstr(k), v.render());
    }
    out.push('}');
    out
}

/// Render a slice of strings as a strict JSON array, via [`Json::raw`].
pub fn json_string_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&jstr(s));
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_parse_and_default() {
        assert_eq!(OutputFormat::default(), OutputFormat::Text);
        assert_eq!(OutputFormat::parse("json").unwrap(), OutputFormat::Json);
        assert_eq!(OutputFormat::parse(" TeXt ").unwrap(), OutputFormat::Text);
        assert!(OutputFormat::parse("xml").is_err());
    }

    #[test]
    fn json_alias_is_accepted_anywhere() {
        let a = vec!["--json".to_string()];
        assert_eq!(OutputFormat::from_args(&a).unwrap(), OutputFormat::Json);
        let b = vec!["w".to_string(), "--json".to_string()];
        assert_eq!(OutputFormat::from_args(&b).unwrap(), OutputFormat::Json);
        let c = vec!["--json".into(), "--format=text".into()];
        assert_eq!(OutputFormat::from_args(&c).unwrap(), OutputFormat::Text);
        assert!(OutputFormat::requested_json(&a));
    }

    #[test]
    fn format_from_args_supports_both_forms_and_last_wins() {
        let a = vec!["--format".into(), "json".into()];
        assert_eq!(OutputFormat::from_args(&a).unwrap(), OutputFormat::Json);
        let b = vec!["--format=text".into()];
        assert_eq!(OutputFormat::from_args(&b).unwrap(), OutputFormat::Text);
        let c = vec!["--format".into(), "json".into(), "--format=text".into()];
        assert_eq!(OutputFormat::from_args(&c).unwrap(), OutputFormat::Text);
        assert!(OutputFormat::from_args(&["--format".into()]).is_err());
        assert!(OutputFormat::from_args(&["--format=yaml".into()]).is_err());
    }

    #[test]
    fn envelope_json_is_strict_and_ordered() {
        let e = Envelope::ok("recipe")
            .data("max_level", Json::s("critical"))
            .data("steps", Json::n(3))
            .warning(Warning::new("erase-data", "wipe \"data\"\nnow"));
        let s = e.render_json();
        assert!(s.starts_with(
            "{\"schema_version\":1,\"command\":\"recipe\",\"status\":\"ok\",\"data\":{"
        ));
        assert!(s.contains("\"max_level\":\"critical\""));
        assert!(s.contains("\"steps\":3"));
        assert!(s.contains("\\\"data\\\""));
        assert!(s.contains("\\nnow"));
        assert!(s.contains("\"step\":\"erase-data\""));
        assert!(s.ends_with("]}\n"));
    }

    #[test]
    fn error_envelope_carries_error() {
        let s = Envelope::err("apply", "denied at step 2").render_json();
        assert!(s.contains("\"status\":\"error\""));
        assert!(s.contains("\"error\":\"denied at step 2\""));
    }

    #[test]
    fn json_escape_covers_control_chars() {
        assert_eq!(json_escape("a\tb\r\nc"), "a\\tb\\r\\nc");
        assert_eq!(json_escape("\u{0001}"), "\\u0001");
    }

    #[test]
    fn nested_object_and_array_helpers() {
        let obj = json_object(&[("ok".into(), Json::b(true))]);
        assert_eq!(obj, "{\"ok\":true}");
        assert_eq!(
            json_string_array(&["a".into(), "b".into()]),
            "[\"a\",\"b\"]"
        );
    }
}
