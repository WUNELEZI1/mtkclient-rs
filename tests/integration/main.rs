//! Black-box integration tests: they only use the public CLI surface.

#[path = "../mock_device.rs"]
mod mock_device;

use mock_device::{run, text};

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
fn plan_emits_structured_decision_log() {
    // 自包含合成 DA：避免依赖仓库里未提交的真实固件二进制。
    // 只需带 MTK_DA_v5 标记 + 足够长度供 header 解析。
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
    assert!(s.contains("GPT 已解析"), "missing GPT summary: {s}");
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
        s.contains("GPT 已解析"),
        "alias did not reach printgpt: {s}"
    );
    assert!(
        !s.contains("未知命令"),
        "alias was rejected as unknown: {s}"
    );
}
