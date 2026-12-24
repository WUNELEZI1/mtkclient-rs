//! M5 black-box protocol verification tests (offline, no network or device I/O).

use crate::mock_device::{run_clean_in, stderr, stdout, text};

fn cmd(args: &[&str]) -> std::process::Output {
    let mut full = vec!["--no_elevate", "--format", "json", "remote"];
    full.extend_from_slice(args);
    run_clean_in(&crate::mock_device::fresh_dir(), &full)
}

#[test]
fn status_declares_offline_boundary() {
    let out = cmd(&["status"]);
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.contains("\"command\":\"remote-status\""), "{s}");
    assert!(s.contains("\"network\":false"), "{s}");
    assert!(s.contains("\"device_io\":false"), "{s}");
    assert!(s.contains("\"max_payload\":65536"), "{s}");
}

#[test]
fn selftest_recovers_from_fault_injection() {
    let out = cmd(&["selftest"]);
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.contains("\"command\":\"remote-selftest\""), "{s}");
    assert!(s.contains("\"exact_match\":true"), "{s}");
    assert!(s.contains("\"retransmits\":"), "{s}");
    assert!(s.contains("\"duplicates_ignored\":"), "{s}");
    assert!(stderr(&out).contains("mtkclient-rs v"), "banner on stderr");
}
