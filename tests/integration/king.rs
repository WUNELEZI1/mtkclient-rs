//! M10 black-box KING meta-planner tests (offline, bounded model space).

use crate::mock_device::{fresh_dir, run_clean_in, stderr, stdout, text};

fn cmd(args: &[&str]) -> std::process::Output {
    let mut full = vec!["--no_elevate", "--format", "json", "strategy", "king"];
    full.extend_from_slice(args);
    run_clean_in(&fresh_dir(), &full)
}

#[test]
fn king_json_envelope_selects_m0_for_high_risk_write() {
    let out = cmd(&[
        "--signal",
        "known-chip",
        "--signal",
        "da-loaded",
        "--signal",
        "high-risk-write",
    ]);
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.contains("\"command\":\"strategy-king\""), "{s}");
    assert!(s.contains("\"primary\":\"m0-conservative\""), "{s}");
    assert!(s.contains("\"sandbox_bypass\":false"), "{s}");
    assert!(
        s.contains("\"validation\":\"requires-checkpoint-and-auth\""),
        "{s}"
    );
    assert!(stderr(&out).contains("mtkclient-rs v"), "banner on stderr");
}

#[test]
fn king_unknown_scenario_fails_closed_to_manual() {
    let out = cmd(&["--signal", "unknown-chip", "--signal", "unverified-image"]);
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.contains("\"primary\":\"manual\""), "{s}");
    assert!(s.contains("\"no_model\":true"), "{s}");
    assert!(s.contains("\"confidence\":0"), "{s}");
}

#[test]
fn king_rejects_unknown_signal() {
    let out = cmd(&["--signal", "invented-signal"]);
    assert!(
        !out.status.success(),
        "unknown signal must fail: {}",
        text(&out)
    );
    assert!(text(&out).contains("unknown signal"), "{}", text(&out));
}
