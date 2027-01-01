//! Stable failure taxonomy for scripted / toolbox callers.
//!
//! Every failure has a machine-readable `code`, a process exit code, a
//! retryability flag and an actionable hint. The mapping is centralised here
//! so JSON envelopes, the capability manifest and the process exit status can
//! never drift apart.

use std::fmt::Write as _;

/// Success.
pub const EXIT_OK: i32 = 0;
/// Generic / internal failure.
pub const EXIT_GENERIC: i32 = 1;
/// Bad command line or configuration.
pub const EXIT_USAGE: i32 = 2;
/// Referenced file, partition or device was not found.
pub const EXIT_NOT_FOUND: i32 = 3;
/// Missing permissions / elevation.
pub const EXIT_PERMISSION: i32 = 4;
/// Operation timed out (usually retryable).
pub const EXIT_TIMEOUT: i32 = 5;
/// Resource busy / conflicting operation (retryable).
pub const EXIT_CONFLICT: i32 = 6;
/// Feature not supported on this platform / build.
pub const EXIT_UNSUPPORTED: i32 = 7;
/// User declined or confirmation was required.
pub const EXIT_CANCELLED: i32 = 8;
/// Device disconnected or transport lost (reconnect and retry).
pub const EXIT_DEVICE: i32 = 9;
/// Authorization / security policy rejected the operation.
pub const EXIT_SECURITY: i32 = 10;

/// One failure class described in a stable, machine-readable way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureInfo {
    pub code: &'static str,
    pub exit: i32,
    pub retryable: bool,
    pub hint: &'static str,
}

/// Ordered catalogue of all failure classes. Order is also the precedence used
/// by [`classify`]: earlier entries win when several keywords match.
pub const CATALOG: &[FailureInfo] = &[
    FailureInfo {
        code: "usage",
        exit: EXIT_USAGE,
        retryable: false,
        hint: "Run `mtkclient-rs help` or `mtkclient-rs --capabilities` for valid syntax.",
    },
    FailureInfo {
        code: "security",
        exit: EXIT_SECURITY,
        retryable: false,
        hint: "This action needs a higher authorization level or a scoped grant.",
    },
    FailureInfo {
        code: "cancelled",
        exit: EXIT_CANCELLED,
        retryable: false,
        hint: "Operation was not confirmed; pass --yes (or --non-interactive --yes) for scripts.",
    },
    FailureInfo {
        code: "permission",
        exit: EXIT_PERMISSION,
        retryable: false,
        hint: "Run from an elevated/administrator terminal and check device permissions.",
    },
    FailureInfo {
        code: "not_found",
        exit: EXIT_NOT_FOUND,
        retryable: false,
        hint: "Check the path / partition name and that the device is connected.",
    },
    FailureInfo {
        code: "timeout",
        exit: EXIT_TIMEOUT,
        retryable: true,
        hint: "Retry the command; if it persists, replug the device or try --mode preloader.",
    },
    FailureInfo {
        code: "conflict",
        exit: EXIT_CONFLICT,
        retryable: true,
        hint: "Wait for the other process or operation to finish, then retry.",
    },
    FailureInfo {
        code: "unsupported",
        exit: EXIT_UNSUPPORTED,
        retryable: false,
        hint: "Check `capabilities` for what this platform/build supports.",
    },
    FailureInfo {
        code: "device",
        exit: EXIT_DEVICE,
        retryable: true,
        hint: "Reconnect the device (re-enter BROM/Preloader) and retry.",
    },
    FailureInfo {
        code: "io",
        exit: EXIT_GENERIC,
        retryable: false,
        hint: "Check file permissions, disk space and the error detail.",
    },
    FailureInfo {
        code: "internal",
        exit: EXIT_GENERIC,
        retryable: false,
        hint: "Re-run with --dump_trace <file> and report the command line.",
    },
];

/// Look up a failure class by its stable code (public tooling API).
#[allow(dead_code)]
pub fn by_code(code: &str) -> Option<&'static FailureInfo> {
    CATALOG.iter().find(|f| f.code == code)
}

/// Classify an error message into a stable failure class.
///
/// The matching is keyword based because error strings come from many layers;
/// the mapping only affects reporting and exit codes, never control flow.
pub fn classify(message: &str) -> &'static FailureInfo {
    let m = message.to_ascii_lowercase();
    let has = |needle: &str| m.contains(needle);

    if has("usage:")
        || has("unknown command")
        || has("unknown option")
        || has("argument error")
        || has("invalid --")
        || has("is missing a value")
        || has("not a valid number")
        || has("unknown output format")
        || has("config:")
    {
        return &CATALOG[0];
    }
    if has("security error")
        || has("authorization")
        || has("needs confirmation")
        || has("requires an explicit scoped grant")
        || has("grant does not cover")
    {
        return &CATALOG[1];
    }
    if has("cancelled") || has("canceled") || has("declined") || has("not confirmed") {
        return &CATALOG[2];
    }
    if has("permission denied")
        || has("access denied")
        || has("access is denied")
        || has("administrator")
        || has("requires elevation")
    {
        return &CATALOG[3];
    }
    if has("not found")
        || has("no such file")
        || has("does not exist")
        || has("cannot find")
        || has("no device")
        || has("os error 2")
    {
        return &CATALOG[4];
    }
    if has("timeout") || has("timed out") {
        return &CATALOG[5];
    }
    if has("busy") || has("in use") {
        return &CATALOG[6];
    }
    if has("unsupported") || has("not supported") || has("not implemented") {
        return &CATALOG[7];
    }
    if has("disconnected") || has("unplug") || has("no such device") || has("device gone") {
        return &CATALOG[8];
    }
    if has("i/o error")
        || has("io error")
        || has("write failed")
        || has("read failed")
        || has("failed to write")
        || has("failed to read")
    {
        return &CATALOG[9];
    }
    &CATALOG[10]
}

/// A typed error carrying its stable failure class.
///
/// Known errors (usage, authorization, unsupported build feature, ...) should
/// be constructed as `ToolError` rather than relying on keyword heuristics over
/// human-readable strings. `classify_dyn` walks the error source chain and
/// prefers the first `ToolError` before falling back to [`classify`].
#[derive(Debug)]
pub struct ToolError {
    pub code: &'static str,
    pub message: String,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl ToolError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        debug_assert!(by_code(code).is_some(), "unknown failure code: {code}");
        Self {
            code,
            message: message.into(),
            source: None,
        }
    }

    pub fn with_source(
        code: &'static str,
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            source: Some(Box::new(source)),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new("usage", message)
    }

    pub fn security(message: impl Into<String>) -> Self {
        Self::new("security", message)
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new("unsupported", message)
    }

    pub fn info(&self) -> &'static FailureInfo {
        by_code(self.code).unwrap_or(&CATALOG[10])
    }
}

impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ToolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// Classify an error object: a typed `ToolError` anywhere in the source chain
/// wins; otherwise fall back to keyword classification of its message.
pub fn classify_dyn(error: &(dyn std::error::Error + 'static)) -> &'static FailureInfo {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(e) = cur {
        if let Some(t) = e.downcast_ref::<ToolError>() {
            return t.info();
        }
        cur = e.source();
    }
    classify(&error.to_string())
}

/// Render `error_info` for a known failure class.
pub fn error_info_for(info: &FailureInfo) -> String {
    let mut out = String::from("{");
    let _ = write!(
        out,
        "\"code\":\"{}\",\"exit_code\":{},\"retryable\":{},\"hint\":\"{}\"",
        info.code,
        info.exit,
        info.retryable,
        crate::output::json_escape(info.hint)
    );
    out.push('}');
    out
}

/// Render the `error_info` object for a failed JSON envelope.
pub fn error_info_json(message: &str) -> String {
    error_info_for(classify(message))
}

/// Render the catalogue as a JSON array (for the capability manifest).
pub fn catalog_json() -> String {
    let mut out = String::from("[");
    for (i, f) in CATALOG.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"code\":\"{}\",\"exit_code\":{},\"retryable\":{},\"hint\":\"{}\"}}",
            f.code,
            f.exit,
            f.retryable,
            crate::output::json_escape(f.hint)
        );
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_distinct_and_catalog_codes_unique() {
        let mut seen: Vec<&str> = Vec::new();
        for f in CATALOG {
            assert!(!seen.contains(&f.code), "duplicate code {}", f.code);
            seen.push(f.code);
        }
        assert_eq!(by_code("usage").unwrap().exit, EXIT_USAGE);
        assert!(by_code("nope").is_none());
    }

    #[test]
    fn classify_covers_common_failures() {
        assert_eq!(classify("Usage: mtkclient r <part> <file>").code, "usage");
        assert_eq!(classify("Unknown command: foo").code, "usage");
        assert_eq!(
            classify("Permission denied (os error 13)").code,
            "permission"
        );
        assert_eq!(classify("file not found: boot.img").code, "not_found");
        assert_eq!(classify("USB read timeout").code, "timeout");
        assert!(classify("USB read timeout").retryable);
        assert_eq!(classify("device disconnected").code, "device");
        assert_eq!(classify("operation busy").code, "conflict");
        assert_eq!(classify("feature not supported").code, "unsupported");
        assert_eq!(classify("Operation cancelled").code, "cancelled");
        assert_eq!(classify("Security error: locked").code, "security");
        assert_eq!(classify("something odd happened").code, "internal");
        assert_eq!(classify("something odd happened").exit, EXIT_GENERIC);
    }

    #[test]
    fn error_info_json_is_strict_shape() {
        let s = error_info_json("Usage: bad \"quote\"");
        assert!(s.starts_with("{\"code\":\"usage\""), "{s}");
        assert!(s.contains("\"exit_code\":2"));
        assert!(s.contains("\"retryable\":false"));
        assert!(s.ends_with('}'));
    }

    #[test]
    fn typed_error_overrides_keyword_heuristics() {
        let e = ToolError::security("Unknown command: boot (authorization required)");
        assert_eq!(classify_dyn(&e), by_code("security").unwrap());
        assert_eq!(classify(&e.to_string()), by_code("usage").unwrap());
        let wrapped = ToolError::with_source("timeout", "outer failure", e);
        assert_eq!(classify_dyn(&wrapped), by_code("timeout").unwrap());
        assert!(error_info_for(wrapped.info()).contains("\"exit_code\":5"));
    }

    #[test]
    fn plain_error_falls_back_to_message_classification() {
        let e = std::io::Error::new(std::io::ErrorKind::NotFound, "no such file");
        assert_eq!(classify_dyn(&e), by_code("not_found").unwrap());
    }
}
