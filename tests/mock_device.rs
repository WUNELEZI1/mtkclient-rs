//! Helpers for black-box integration tests against the built binary.
//!
//! Each `run` call gets its own isolated working directory so stateful commands
//! (consent files, outbox, resume state) cannot interfere across parallel
//! tests. Directories are left under the OS temp root for post-mortem cleanup.

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// Invoke the compiled `mtkclient-rs` binary in a fresh working directory.
pub fn run(args: &[&str]) -> Output {
    run_in(&fresh_dir(), args)
}

/// Invoke the binary in a caller-chosen working directory (for stateful flows).
pub fn run_in(cwd: &PathBuf, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mtkclient-rs"))
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("failed to spawn mtkclient-rs")
}

/// Invoke the binary with telemetry overrides stripped, for deterministic tests.
pub fn run_clean_in(cwd: &PathBuf, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mtkclient-rs"))
        .args(args)
        .current_dir(cwd)
        .env_remove("MTK_TELEMETRY_PUBKEY")
        .env_remove("MTK_TELEMETRY_PUBKEY_KID")
        .env_remove("MTK_TELEMETRY_PUBKEYS")
        .env_remove("MTK_TELEMETRY_ENDPOINT")
        .env_remove("MTK_TELEMETRY_LIVE_SEND")
        .output()
        .expect("failed to spawn mtkclient-rs")
}

/// Invoke the binary with telemetry overrides stripped, then apply explicit
/// overrides (for deterministic endpoint/keyring scenarios).
pub fn run_with_env(cwd: &PathBuf, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mtkclient-rs"));
    command
        .args(args)
        .current_dir(cwd)
        .env_remove("MTK_TELEMETRY_PUBKEY")
        .env_remove("MTK_TELEMETRY_PUBKEY_KID")
        .env_remove("MTK_TELEMETRY_PUBKEYS")
        .env_remove("MTK_TELEMETRY_ENDPOINT")
        .env_remove("MTK_TELEMETRY_LIVE_SEND");
    for (k, v) in envs {
        command.env(k, v);
    }
    command.output().expect("failed to spawn mtkclient-rs")
}

/// Create a unique working directory for a stateful black-box scenario.
pub fn fresh_dir() -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mtkclient-it-{}-{}", std::process::id(), id));
    std::fs::create_dir_all(&dir).expect("failed to create integration test workdir");
    dir
}

/// Combine stdout and stderr so assertions work regardless of output stream.
pub fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Stdout only: M2 contract requires data on stdout and notices on stderr.
pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

/// Stderr only: warnings, banners and key material must never pollute stdout.
pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}
