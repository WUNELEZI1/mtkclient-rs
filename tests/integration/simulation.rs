//! Offline simulated-device flows: planner, partition table and command aliases.

use crate::mock_device::{run, text};

#[test]
fn plan_emits_structured_decision_log() {
    // Self-contained synthetic DA: avoids relying on real firmware binaries that are not committed.
    // Only needs the MTK_DA_v5 marker and enough length for header parsing.
    let da = std::env::temp_dir().join("mtkclient-rs-test-da-v5.bin");
    let mut buf = vec![0xAAu8; 64 * 1024];
    buf[0..8].copy_from_slice(b"MTK_DA_v");
    buf[8..10].copy_from_slice(&0x6768u16.to_le_bytes());
    std::fs::write(&da, &buf).expect("write synthetic DA fixture");
    let da = da.to_str().unwrap();
    let out = run(&["--no_elevate", "plan", "printgpt", "--da", da]);
    assert!(out.status.success(), "plan failed: {}", text(&out));
    let s = text(&out);
    assert!(s.contains("\"goal\""), "missing goal in decision log: {s}");
    assert!(s.contains("steps"), "missing steps in decision log: {s}");
}

#[test]
fn simulated_printgpt_uses_fixture_profile() {
    let profile = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/integration-clean.sim"
    );
    let out = run(&["--no_elevate", "--sim", profile, "printgpt"]);
    assert!(out.status.success(), "sim printgpt failed: {}", text(&out));
    let s = text(&out);
    assert!(s.contains("GPT parsed"), "missing GPT summary: {s}");
    assert!(s.contains("boot"), "fixture partition missing: {s}");
}

#[test]
fn long_alias_resolves_to_canonical_command() {
    // C2: a novice-friendly long alias must reach the same executor as the
    // canonical short token. `partitions` -> `printgpt` through AppConfig.
    let profile = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/integration-clean.sim"
    );
    let out = run(&["--no_elevate", "--sim", profile, "partitions"]);
    assert!(out.status.success(), "alias run failed: {}", text(&out));
    let s = text(&out);
    assert!(
        s.contains("GPT parsed"),
        "alias did not reach printgpt: {s}"
    );
    assert!(!s.contains("Unknown command"), "alias was rejected: {s}");
}
