//! JSON mode wrapper for commands that only produce human text.
//!
//! Commands without native JSON output (`json_shape: "wrapped"` in the capability
//! manifest) still honour `--json`: their stdout is captured and wrapped in one
//! strict-JSON envelope:
//!
//! ```text
//! {"schema_version":1,"command":"printgpt","status":"ok","data":{"output":"..."}}
//! ```
//!
//! Native JSON commands are never wrapped. `serve` is excluded because it emits
//! its own line-oriented protocol.

use crate::output::{Envelope, Json};
use std::sync::{Mutex, OnceLock};

static ACTIVE_COMMAND: OnceLock<Mutex<String>> = OnceLock::new();

/// Remember the resolved command for startup-level error envelopes.
pub fn set_active_command(cmd: &str) {
    let cell = ACTIVE_COMMAND.get_or_init(|| Mutex::new(String::new()));
    if let Ok(mut guard) = cell.lock() {
        *guard = cmd.to_string();
    }
}

/// Command name for error envelopes (falls back to "cli").
pub fn active_command() -> String {
    ACTIVE_COMMAND
        .get()
        .and_then(|c| c.lock().ok().map(|g| g.clone()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "cli".to_string())
}

/// Whether this command's stdout must be captured and wrapped in JSON mode.
pub fn needs_wrap(cmd: &str, json_mode: bool) -> bool {
    json_mode
        && !cmd.is_empty()
        && cmd != "serve"
        && !crate::cmd::capabilities::JSON_NATIVE.contains(&cmd)
}

/// Emit a wrapped success envelope with the captured stdout text.
pub fn emit_success(cmd: &str, captured: &str) {
    let env = Envelope::ok(cmd).data("output", Json::s(captured));
    print!("{}", env.render_json());
}

/// Emit the wrapped result: success envelope on stdout, or forward captured
/// human output to stderr before returning the error.
pub fn finish_result(cmd: &str, result: &Result<(), Box<dyn std::error::Error>>, captured: &str) {
    match result {
        Ok(()) => emit_success(cmd, captured),
        Err(_) => {
            if !captured.is_empty() {
                eprint!("{captured}");
            }
        }
    }
}

/// Run `f` with JSON wrapping when required (used by simulation and device
/// command paths). Native JSON commands run unwrapped.
#[cfg_attr(not(feature = "vdev"), allow(dead_code))]
pub fn with_wrap(
    cmd: &str,
    json_mode: bool,
    f: impl FnOnce() -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !needs_wrap(cmd, json_mode) {
        return f();
    }
    let (res, captured) = crate::serve::capture::with_stdout_capture(f);
    finish_result(cmd, &res, &captured);
    res
}

/// Capture stdout around `f` when wrapping is needed and emit the envelope or
/// forward captured output; returns the original result so callers can record
/// telemetry after the fact.
pub fn capture_result<T>(
    cmd: &str,
    json_mode: bool,
    f: impl FnOnce() -> Result<T, Box<dyn std::error::Error>>,
) -> Result<T, Box<dyn std::error::Error>> {
    if !needs_wrap(cmd, json_mode) {
        return f();
    }
    let (res, captured) = crate::serve::capture::with_stdout_capture(f);
    match &res {
        Ok(_) => emit_success(cmd, &captured),
        Err(_) => {
            if !captured.is_empty() {
                eprint!("{captured}");
            }
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_policy_excludes_native_and_serve() {
        assert!(needs_wrap("printgpt", true));
        assert!(needs_wrap("plan", true));
        assert!(!needs_wrap("printgpt", false));
        assert!(!needs_wrap("doctor", true));
        assert!(!needs_wrap("capabilities", true));
        assert!(!needs_wrap("serve", true));
        assert!(!needs_wrap("", true));
    }

    #[test]
    fn wrapped_envelope_is_strict_json() {
        let env = Envelope::ok("printgpt").data("output", Json::s("line1\nline2\n"));
        let text = env.render_json();
        let v = crate::jsonparse::parse(&text).unwrap();
        assert_eq!(v.get("command").unwrap().as_str(), Some("printgpt"));
        assert_eq!(
            v.get("data").unwrap().get("output").unwrap().as_str(),
            Some("line1\nline2\n")
        );
    }
}
