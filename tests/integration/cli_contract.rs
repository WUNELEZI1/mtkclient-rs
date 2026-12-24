//! CLI contract tests (M2): help content, version, structured output and IO streams.

use crate::mock_device::{run, stderr, stdout, text};

#[test]
fn help_uses_github_and_drops_qq() {
    let out = run(&["help"]);
    assert!(out.status.success(), "help failed: {}", text(&out));
    let s = text(&out);
    assert!(s.contains("github.com/WUNELEZI1/mtkclient-rs"), "{s}");
    assert!(s.contains("GPL-3.0-or-later"), "{s}");
    assert!(!s.contains("3535571067"), "QQ number still present: {s}");
    assert!(!s.contains("QQ:"), "QQ label still present: {s}");
    assert!(!s.contains("gitee.com/WUNELEZI1/mtkclient-rs"), "{s}");
}

#[test]
fn version_matches_manifest() {
    let out = run(&["--no_elevate", "--version"]);
    assert!(out.status.success(), "version failed: {}", text(&out));
    assert!(
        text(&out).contains(env!("CARGO_PKG_VERSION")),
        "{}",
        text(&out)
    );
}

#[test]
fn json_output_is_a_valid_envelope_on_stdout() {
    let out = run(&["--no_elevate", "--format", "json", "telemetry", "status"]);
    assert!(out.status.success(), "json status failed: {}", text(&out));
    let s = stdout(&out).trim().to_string();
    assert!(
        s.starts_with('{') && s.ends_with('}'),
        "not a JSON object: {s}"
    );
    assert!(
        s.contains("\"schema_version\":1"),
        "missing schema_version: {s}"
    );
    assert!(s.contains("\"command\":\"telemetry-status\""), "{s}");
    assert!(s.contains("\"status\":\"ok\""), "{s}");
    assert!(
        !s.contains("banner") && !s.contains("mtkclient-rs v"),
        "banner polluted JSON stdout: {s}"
    );
    // Banner and notices belong on stderr, never in the data stream.
    let e = stderr(&out);
    assert!(
        e.contains("mtkclient-rs v"),
        "banner must be on stderr: {e}"
    );
    assert!(
        !s.contains("mtkclient-rs v"),
        "banner leaked to stdout: {s}"
    );
}
