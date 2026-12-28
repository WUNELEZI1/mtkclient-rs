//! Telemetry black-box lifecycle tests (M4).
//!
//! These guard user-visible guarantees that unit tests cannot: default OFF,
//! opt-in gating, private key never on stdout, sealed envelopes never containing
//! plaintext fields, and support bundles being local files emailed manually
//! (no server, no automatic upload).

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
    assert!(s.contains("\"placeholder_key\":false"), "{s}");
    assert!(s.contains("\"network\":false"), "{s}");
    assert!(s.contains("\"email\":\"wunelezi114514@gmail.com\""), "{s}");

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

    let send = cmd(&dir, &["send", "--out", "bundle.json"]);
    assert!(
        stdout(&send).contains("\"email\":\"wunelezi114514@gmail.com\""),
        "{}",
        stdout(&send)
    );
    assert!(
        stdout(&send).contains("\"path\":\"bundle.json\""),
        "{}",
        stdout(&send)
    );
    assert!(
        stderr(&send).contains("no network upload"),
        "bundle must disclose no upload: {}",
        stderr(&send)
    );
    let bundle = std::fs::read_to_string(dir.join("bundle.json")).expect("bundle.json");
    assert!(bundle.contains("mtkclient-support-bundle/v1"), "{bundle}");
    assert!(
        bundle.contains("\"recipient\":\"wunelezi114514@gmail.com\""),
        "{bundle}"
    );
    assert!(
        !bundle.contains("MT6768"),
        "plaintext chip leaked into bundle: {bundle}"
    );
    assert!(
        !bundle.contains("doctor"),
        "plaintext command leaked into bundle: {bundle}"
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
fn plan_is_manual_email_and_bundle_requires_records() {
    let dir = fresh_dir();
    let plan = cmd(&dir, &["plan"]);
    assert!(plan.status.success(), "{}", text(&plan));
    let ps = stdout(&plan);
    assert!(
        ps.contains("\"recipient\":\"wunelezi114514@gmail.com\""),
        "{ps}"
    );
    assert!(ps.contains("\"method\":\"manual-email\""), "{ps}");
    assert!(ps.contains("\"network\":false"), "{ps}");
    assert!(!ps.contains("workers.dev"), "{ps}");

    // Bundle is gated by opt-in and requires at least one local record.
    let empty_off = cmd(&dir, &["bundle"]);
    assert!(
        stdout(&empty_off).contains("\"status\":\"error\""),
        "{}",
        stdout(&empty_off)
    );
    assert!(cmd(&dir, &["on"]).status.success());
    let empty_on = cmd(&dir, &["bundle"]);
    assert!(
        stdout(&empty_on).contains("\"status\":\"error\""),
        "{}",
        stdout(&empty_on)
    );

    // Legacy --live flag is rejected rather than silently uploading.
    assert!(cmd(&dir, &["export"]).status.success());
    let live = cmd(&dir, &["send", "--live"]);
    let ls = stdout(&live);
    assert!(ls.contains("\"status\":\"error\""), "{ls}");
    assert!(ls.contains("live upload was removed"), "{ls}");
}

#[test]
fn bundle_json_is_email_ready_and_never_uploads() {
    let dir = fresh_dir();
    assert!(cmd(&dir, &["on"]).status.success());
    assert!(cmd(&dir, &["export"]).status.success());
    let out = cmd(&dir, &["bundle", "--out", "support.json"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(stderr(&out).contains("wunelezi114514@gmail.com"));
    assert!(stderr(&out).contains("no network upload"));

    let raw = std::fs::read_to_string(dir.join("support.json")).expect("support.json");
    assert!(
        raw.starts_with("{") && raw.trim_end().ends_with("}"),
        "{raw}"
    );
    assert!(
        raw.contains("\"schema\":\"mtkclient-support-bundle/v1\""),
        "{raw}"
    );
    assert!(
        raw.contains("\"recipient\":\"wunelezi114514@gmail.com\""),
        "{raw}"
    );
    assert!(raw.contains("\"envelopes\":[{"), "{raw}");
    assert!(raw.contains("\"ct\":\""), "{raw}");

    // The only outbox records are local metadata: no endpoint, no network.
    let outbox =
        std::fs::read_to_string(dir.join(".mtk-telemetry/outbox.jsonl")).expect("outbox.jsonl");
    assert!(outbox.contains("local-email-bundle"), "{outbox}");
    assert!(
        outbox.contains("\"recipient\":\"wunelezi114514@gmail.com\""),
        "{outbox}"
    );
    assert!(!outbox.contains("https://"), "{outbox}");
}

#[test]
fn opted_in_commands_are_captured_as_ciphertext() {
    let dir = fresh_dir();
    assert!(
        crate::mock_device::run_clean_in(&dir, &["--no_elevate", "telemetry", "on"])
            .status
            .success()
    );
    let doctor = crate::mock_device::run_clean_in(&dir, &["--no_elevate", "doctor"]);
    assert!(doctor.status.success(), "doctor failed: {}", text(&doctor));

    let list = cmd(&dir, &["list"]);
    assert!(
        stdout(&list).contains("\"count\":1"),
        "doctor run must be captured once: {}",
        stdout(&list)
    );
    let jsonl = std::fs::read_to_string(dir.join(".mtk-telemetry/envelopes.jsonl")).unwrap();
    assert!(jsonl.contains("\"epk\":") && jsonl.contains("\"ct\":"));
    assert!(!jsonl.contains("doctor"), "command leaked: {jsonl}");
    assert!(!jsonl.contains("MT6768"), "chip leaked: {jsonl}");

    // Recursive telemetry commands must not record themselves.
    let status = cmd(&dir, &["status"]);
    assert!(status.status.success());
    let list2 = cmd(&dir, &["list"]);
    assert!(stdout(&list2).contains("\"count\":1"), "{}", stdout(&list2));
}

#[test]
fn decrypt_roundtrips_with_supplied_keypair() {
    let dir = fresh_dir();
    let keygen = cmd(&dir, &["keygen"]);
    let so = stdout(&keygen);
    let se = stderr(&keygen);
    let pk_start = so.find("\"public_key\":\"").map(|i| i + 14).unwrap();
    let pk = &so[pk_start..pk_start + 64];
    let sk = se
        .lines()
        .map(str::trim)
        .find(|l| l.len() == 64 && l.bytes().all(|b| b.is_ascii_hexdigit()))
        .expect("private key line");
    let key_path = dir.join("priv.key");
    std::fs::write(&key_path, format!("{sk}\n")).unwrap();

    assert!(
        crate::mock_device::run_with_env(&dir, &["--no_elevate", "telemetry", "on"], &[])
            .status
            .success()
    );
    let export = crate::mock_device::run_with_env(
        &dir,
        &["--no_elevate", "--format", "json", "telemetry", "export"],
        &[("MTK_TELEMETRY_PUBKEY", pk)],
    );
    assert!(export.status.success(), "{}", text(&export));

    let dec = crate::mock_device::run_with_env(
        &dir,
        &[
            "--no_elevate",
            "--format",
            "json",
            "telemetry",
            "decrypt",
            ".mtk-telemetry/envelopes.jsonl",
            "--key-file",
            key_path.to_str().unwrap(),
        ],
        &[],
    );
    let out = stdout(&dec);
    assert!(
        out.contains("\"records\"") && out.contains("MT6768"),
        "decrypt failed: {} / {}",
        out,
        stderr(&dec)
    );
}
