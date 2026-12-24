//! Telemetry black-box lifecycle tests (M4).
//!
//! These guard user-visible guarantees that unit tests cannot: default OFF,
//! opt-in gating, private key never on stdout, sealed envelopes never containing
//! plaintext fields, and the stub transport never performing network I/O.

use crate::mock_device::{fresh_dir, run_clean_in, stderr, stdout, text};

fn cmd(dir: &std::path::PathBuf, args: &[&str]) -> std::process::Output {
    let mut full = vec!["--no_elevate", "--format", "json", "telemetry"];
    full.extend_from_slice(args);
    run_clean_in(dir, &full)
}

#[test]
fn default_is_opt_out_and_export_is_gated() {
    let dir = fresh_dir();
    let status = cmd(&dir, &["status"]);
    assert!(status.status.success(), "status failed: {}", text(&status));
    let s = stdout(&status);
    assert!(s.contains("\"opted_in\":false"), "{s}");
    assert!(s.contains("\"placeholder_key\":true"), "{s}");
    assert!(s.contains("\"network\":false"), "{s}");

    let export = cmd(&dir, &["export"]);
    assert!(export.status.success(), "export failed: {}", text(&export));
    assert!(
        stdout(&export).contains("\"status\":\"error\""),
        "export must be gated: {}",
        stdout(&export)
    );
}

#[test]
fn keygen_private_key_stays_on_stderr() {
    let dir = fresh_dir();
    let out = cmd(&dir, &["keygen"]);
    assert!(out.status.success(), "keygen failed: {}", text(&out));
    let so = stdout(&out);
    let se = stderr(&out);
    assert!(so.contains("\"public_key\":\""), "{so}");
    assert!(
        !so.contains("private key"),
        "private key leaked to stdout: {so}"
    );
    assert!(
        se.contains("private key"),
        "missing private-key warning: {se}"
    );
}

#[test]
fn export_list_send_outbox_clear_lifecycle() {
    let dir = fresh_dir();
    assert!(cmd(&dir, &["on"]).status.success());
    let export = cmd(&dir, &["export"]);
    assert!(export.status.success(), "{}", text(&export));
    assert!(
        stdout(&export).contains("\"status\":\"ok\""),
        "{}",
        stdout(&export)
    );

    let list = cmd(&dir, &["list"]);
    assert!(stdout(&list).contains("\"count\":1"), "{}", stdout(&list));

    let send = cmd(&dir, &["send"]);
    assert!(stdout(&send).contains("\"queued\":1"), "{}", stdout(&send));
    assert!(
        stderr(&send).contains("stub transport"),
        "stub must disclose no network upload: {}",
        stderr(&send)
    );

    let outbox = cmd(&dir, &["outbox"]);
    assert!(
        stdout(&outbox).contains("\"entries\":1"),
        "{}",
        stdout(&outbox)
    );
    assert!(
        stdout(&outbox).contains("\"network\":false"),
        "{}",
        stdout(&outbox)
    );

    // Ciphertext on disk must not contain the cleartext sample fields.
    let jsonl = std::fs::read_to_string(dir.join(".mtk-telemetry/envelopes.jsonl"))
        .expect("envelopes.jsonl");
    assert!(jsonl.contains("\"epk\":") && jsonl.contains("\"ct\":"));
    assert!(!jsonl.contains("MT6768"), "plaintext chip leaked: {jsonl}");
    assert!(
        !jsonl.contains("doctor"),
        "plaintext command leaked: {jsonl}"
    );

    assert!(cmd(&dir, &["clear"]).status.success());
    assert!(
        !dir.join(".mtk-telemetry").exists(),
        "clear left local telemetry state behind"
    );
}

#[test]
fn plan_is_dry_run_and_worker_stub_stays_offline() {
    let dir = fresh_dir();
    let no_plan = cmd(&dir, &["plan"]);
    assert!(no_plan.status.success());
    assert!(
        stdout(&no_plan).contains("\"status\":\"error\""),
        "plan without endpoint must fail closed: {}",
        stdout(&no_plan)
    );

    let envs = [(
        "MTK_TELEMETRY_ENDPOINT",
        "https://telemetry.example.invalid/submit",
    )];
    let invoke = |args: &[&str]| {
        let mut full = vec!["--no_elevate", "--format", "json", "telemetry"];
        full.extend_from_slice(args);
        crate::mock_device::run_with_env(&dir, &full, &envs)
    };
    let status = invoke(&["status"]);
    let s = stdout(&status);
    assert!(s.contains("\"key_fingerprint\":"), "{s}");
    assert!(s.contains("\"key_kid\":\"k1\""), "{s}");
    assert!(s.contains("\"transport\":\"worker-stub\""), "{s}");
    assert!(s.contains("\"network\":false"), "{s}");
    assert!(
        s.contains("\"endpoint\":\"https://telemetry.example.invalid/submit\""),
        "{s}"
    );
    assert!(invoke(&["on"]).status.success());
    assert!(invoke(&["export"]).status.success());
    let send = invoke(&["send"]);
    assert!(stdout(&send).contains("\"queued\":1"), "{}", stdout(&send));
    assert!(
        stderr(&send).contains("no network upload"),
        "{}",
        stderr(&send)
    );
    let outbox =
        std::fs::read_to_string(dir.join(".mtk-telemetry/outbox.jsonl")).expect("outbox.jsonl");
    assert!(outbox.contains("\"transport\":\"worker-stub\""), "{outbox}");
    assert!(
        outbox.contains("\"outcome\":\"planned_for_worker\""),
        "{outbox}"
    );
    let plan = invoke(&["plan"]);
    assert!(
        stdout(&plan).contains("\"method\":\"POST\""),
        "{}",
        stdout(&plan)
    );
    assert!(
        stdout(&plan).contains("\"kid\":\"k1\""),
        "{}",
        stdout(&plan)
    );
}
