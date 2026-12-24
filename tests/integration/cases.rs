//! M6 black-box case inference tests: offline, deterministic, redaction-safe.

use crate::mock_device::{fresh_dir, run_clean_in, stderr, stdout, text};

fn cmd(dir: &std::path::PathBuf, args: &[&str]) -> std::process::Output {
    let mut full = vec!["--no_elevate", "--format", "json", "cases"];
    full.extend_from_slice(args);
    run_clean_in(dir, &full)
}

#[test]
fn status_empty_query_and_clear() {
    let dir = fresh_dir();
    let st = cmd(&dir, &["status"]);
    assert!(st.status.success(), "{}", text(&st));
    assert!(stdout(&st).contains("\"entries\":0"), "{}", stdout(&st));

    let q = cmd(&dir, &["query", "--chip", "MT6768"]);
    assert!(
        stdout(&q).contains("\"status\":\"error\""),
        "{}",
        stdout(&q)
    );

    assert!(cmd(&dir, &["clear"]).status.success());
}

#[test]
fn seed_query_is_deterministic_and_discloses_seed_evidence() {
    let dir = fresh_dir();
    let seed = cmd(&dir, &["seed"]);
    assert!(stdout(&seed).contains("\"added\":5"), "{}", stdout(&seed));
    // Idempotent re-seed.
    assert!(stdout(&cmd(&dir, &["seed"])).contains("\"added\":0"));

    let q = cmd(&dir, &["query", "--chip", "MT6768"]);
    assert!(q.status.success(), "{}", text(&q));
    let s = stdout(&q);
    assert!(s.contains("\"command_path\":\"doctor\""), "{s}");
    assert!(s.contains("\"confidence\":"), "{s}");
    assert!(s.contains("\"low_sample\":true"), "{s}");
    assert!(s.contains("\"evidence\":["), "{s}");
    assert!(stderr(&q).contains("low-sample"), "{}", stderr(&q));

    let q2 = cmd(&dir, &["query", "--chip", "MT6768"]);
    assert_eq!(s, stdout(&q2), "recommendations must be deterministic");
    assert!(cmd(&dir, &["clear"]).status.success());
}

#[test]
fn import_rejects_pii_and_accepts_valid_case_jsonl() {
    let dir = fresh_dir();
    let good = r#"{"schema_version":1,"timestamp_unix":1700000000,"timestamp_utc":"2023-11-14T22:13:00Z","tool_version":"0.1.6","host_os":"windows","arch":"x86_64","locale":"en-US","expert_mode":false,"chip":"MT6768","preloader_ver":null,"da_ver":"v5","layout_digest":null,"command_path":"doctor","outcome":"failed","error_code":"E_AUTH_L2","elapsed_ms":1240,"case_title":{"title":"blocked · MT6768 · exploit","summary":"3 steps / 1240ms"}}"#;
    let bad = good.replace("MT6768", "C:\\Users\\alice\\secret");

    let bad_path = dir.join("bad.jsonl");
    std::fs::write(&bad_path, format!("{bad}\n")).unwrap();
    let imp = cmd(&dir, &["import", bad_path.to_str().unwrap()]);
    assert!(
        stdout(&imp).contains("\"status\":\"error\""),
        "{}",
        stdout(&imp)
    );
    assert!(
        !dir.join(".mtk-cases/cases.jsonl").exists(),
        "bad import must be atomic"
    );

    let ok_path = dir.join("ok.jsonl");
    std::fs::write(&ok_path, format!("{good}\n")).unwrap();
    let imp = cmd(&dir, &["import", ok_path.to_str().unwrap()]);
    assert!(stdout(&imp).contains("\"imported\":1"), "{}", stdout(&imp));
    let st = cmd(&dir, &["status"]);
    assert!(stdout(&st).contains("\"entries\":1"), "{}", stdout(&st));
    assert!(cmd(&dir, &["clear"]).status.success());
}
