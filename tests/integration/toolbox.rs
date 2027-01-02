//! Black-box tests for toolbox-facing features: capability manifest, unified
//! JSON contract, config profiles, serve/MCP server, twin, snapshot, devdb,
//! diagpack and progress events. All offline.

use crate::mock_device::{fresh_dir, run_clean_in, stderr, stdout, text};
use std::io::Write;
use std::process::{Command, Stdio};

/// Escape a filesystem path for embedding inside a JSON string literal.
/// Windows paths contain backslashes, which must be doubled (e.g. `C:\\tmp`).
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn run_serve(cwd: &std::path::PathBuf, args: &[&str], input: &str) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mtkclient-rs"))
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mtkclient-rs");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    drop(child.stdin.take());
    child.wait_with_output().expect("wait serve")
}

#[test]
fn capabilities_manifest_is_machine_readable_and_lists_new_commands() {
    let out = run_clean_in(&fresh_dir(), &["--no_elevate", "--capabilities"]);
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.starts_with('{'), "manifest must start with JSON: {s}");
    for needle in [
        "\"name\":\"twin\"",
        "\"name\":\"snapshot\"",
        "\"name\":\"devdb\"",
        "\"name\":\"diagpack\"",
        "\"name\":\"serve\"",
        "\"code\":\"timeout\"",
        "\"exit_codes\":",
        "\"config_keys\":",
        "\"json_shape\":\"envelope\"",
    ] {
        assert!(s.contains(needle), "manifest missing {needle}: {s}");
    }
    assert!(!s.contains("mtkclient-rs v0.1"), "banner leaked: {s}");
    assert!(
        stderr(&out).contains("mtkclient-rs v"),
        "banner should be stderr"
    );

    let cmd = run_clean_in(&fresh_dir(), &["capabilities", "--json"]);
    assert!(cmd.status.success());
    assert!(stdout(&cmd).contains("\"command\":\"capabilities\""));
}

#[test]
fn unknown_command_fails_fast_with_json_error_and_exit_code_two() {
    let out = run_clean_in(&fresh_dir(), &["--json", "--no_elevate", "printgp"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.contains("\"status\":\"error\""), "{s}");
    assert!(s.contains("\"code\":\"usage\""), "{s}");
    assert!(s.contains("\"exit_code\":2"), "{s}");
    assert!(s.contains("did you mean: printgpt"), "{s}");
}

#[test]
fn json_survives_invalid_format_errors() {
    let out = run_clean_in(
        &fresh_dir(),
        &["--json", "--no_elevate", "--format", "nope", "printgpt"],
    );
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.starts_with('{'), "expected JSON envelope, got: {s}");
    assert!(s.contains("\"error_info\""), "{s}");
}

#[test]
fn config_profile_sets_defaults_and_cli_wins() {
    let dir = fresh_dir();
    let cfg = dir.join("mtk.toml");
    std::fs::write(
        &cfg,
        "[defaults]\nformat = \"json\"\nthreads = 2\nquiet = true\n",
    )
    .unwrap();
    let out = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--config",
            cfg.to_str().unwrap(),
            "--print-config",
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.contains("\"format\":\"json\""), "{s}");
    assert!(s.contains("\"threads\":2"), "{s}");
    assert!(s.contains("\"quiet\":true"), "{s}");

    // Explicit CLI flag overrides the profile.
    let out2 = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--config",
            cfg.to_str().unwrap(),
            "--threads",
            "7",
            "--format",
            "text",
            "--print-config",
        ],
    );
    assert!(out2.status.success(), "{}", text(&out2));
    let s2 = stdout(&out2);
    // CLI `--format text` overrides the profile, so --print-config renders text.
    assert!(s2.contains("threads = 7"), "{s2}");
    assert!(s2.contains("format = \"text\""), "{s2}");
    assert!(!s2.contains("format = \"json\""), "{s2}");

    // Missing config is a hard error with usage exit code.
    let bad = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--config",
            "/nonexistent/mtk.toml",
            "telemetry",
            "status",
        ],
    );
    assert_eq!(bad.status.code(), Some(2), "{}", text(&bad));
}

#[test]
fn no_color_emits_no_ansi_and_progress_json_streams_events() {
    let dir = fresh_dir();
    let out = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--no-color",
            "--capabilities",
            "--format",
            "text",
        ],
    );
    assert!(out.status.success());
    assert!(!stdout(&out).contains('\u{1b}'), "ANSI leaked");
    // Global --no-color / --progress are accepted after the command too.
    let after = run_clean_in(
        &dir,
        &["--no_elevate", "doctor", "--no-color", "--progress", "json"],
    );
    assert!(after.status.success(), "{}", text(&after));
    assert!(!text(&after).contains('\u{1b}'), "ANSI leaked");

    let prog = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--progress",
            "json",
            "--sim",
            "v5-clean",
            "--yes",
            "r",
            "boot_a",
            dir.join("boot.img").to_str().unwrap(),
        ],
    );
    assert!(prog.status.success(), "{}", text(&prog));
    let e = stderr(&prog);
    assert!(
        e.contains("\"event\":\"progress\""),
        "no progress event: {e}"
    );
    assert!(e.contains("\"event\":\"done\""), "no done event: {e}");

    let quiet = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--progress",
            "json",
            "--quiet_dump",
            "--sim",
            "v5-clean",
            "--yes",
            "r",
            "boot_a",
            dir.join("boot2.img").to_str().unwrap(),
        ],
    );
    assert!(quiet.status.success(), "{}", text(&quiet));
    assert!(
        !stderr(&quiet).contains("\"event\""),
        "quiet_dump must suppress progress events: {}",
        stderr(&quiet)
    );
}

#[test]
fn non_interactive_write_without_yes_is_refused() {
    let dir = fresh_dir();
    let img = dir.join("boot.img");
    std::fs::write(&img, vec![0xAAu8; 4096]).unwrap();
    let out = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--non-interactive",
            "--sim",
            "v5-clean",
            "w",
            "boot_a",
            img.to_str().unwrap(),
        ],
    );
    assert!(!out.status.success(), "{}", text(&out));
    let all = text(&out).to_lowercase();
    assert!(all.contains("confirm") || all.contains("--yes"), "{all}");
}

#[test]
fn twin_plan_and_apply_cli_round_trip() {
    let dir = fresh_dir();
    let base = dir.join("base");
    let new = dir.join("new");
    std::fs::create_dir_all(&base).unwrap();
    std::fs::create_dir_all(&new).unwrap();
    let old: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    let mut newer = old.clone();
    newer[2048..3072].fill(0xAA);
    std::fs::write(base.join("boot_a.img"), &old).unwrap();
    std::fs::write(new.join("boot_a.img"), &newer).unwrap();
    std::fs::write(new.join("logo.img"), vec![7u8; 1024]).unwrap();

    let plan = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--json",
            "twin",
            "plan",
            "--base",
            base.to_str().unwrap(),
            "--new",
            new.to_str().unwrap(),
            "--block-size",
            "512",
        ],
    );
    assert!(plan.status.success(), "{}", text(&plan));
    let s = stdout(&plan);
    assert!(s.contains("\"action\":\"incremental\""), "{s}");
    assert!(s.contains("\"offset\":2048"), "{s}");
    assert!(s.contains("\"risk\":\"high\""), "{s}");

    let out_img = dir.join("patched.img");
    let apply = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--json",
            "twin",
            "apply",
            "--base",
            base.join("boot_a.img").to_str().unwrap(),
            "--new",
            new.join("boot_a.img").to_str().unwrap(),
            "--out",
            out_img.to_str().unwrap(),
            "--block-size",
            "512",
        ],
    );
    assert!(apply.status.success(), "{}", text(&apply));
    assert!(stdout(&apply).contains("\"verified\":true"));
    assert_eq!(std::fs::read(&out_img).unwrap(), newer);
}

#[test]
fn snapshot_cli_create_verify_restore_round_trip() {
    let dir = fresh_dir();
    let base = dir.join("base.img");
    let new = dir.join("new.img");
    let bundle = dir.join("bundle");
    let restored = dir.join("restored.img");
    let old: Vec<u8> = (0..4096).map(|i| (i % 97) as u8).collect();
    let mut newer = old.clone();
    newer[1024..1536].fill(0x5A);
    std::fs::write(&base, &old).unwrap();
    std::fs::write(&new, &newer).unwrap();

    let create = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--json",
            "snapshot",
            "create",
            new.to_str().unwrap(),
            "--base",
            base.to_str().unwrap(),
            "--out",
            bundle.to_str().unwrap(),
            "--block-size",
            "512",
        ],
    );
    assert!(create.status.success(), "{}", text(&create));
    assert!(stdout(&create).contains("\"delta\":true"));
    assert_eq!(std::fs::read(bundle.join("data.bin")).unwrap().len(), 512);

    let verify = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--json",
            "snapshot",
            "verify",
            bundle.to_str().unwrap(),
            "--base",
            base.to_str().unwrap(),
        ],
    );
    assert!(verify.status.success(), "{}", text(&verify));
    assert!(stdout(&verify).contains("\"valid\":true"));

    let restore = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--json",
            "snapshot",
            "restore",
            bundle.to_str().unwrap(),
            "--base",
            base.to_str().unwrap(),
            "--out",
            restored.to_str().unwrap(),
        ],
    );
    assert!(restore.status.success(), "{}", text(&restore));
    assert_eq!(std::fs::read(&restored).unwrap(), newer);

    // Missing base must fail verification without panicking.
    let missing = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "snapshot",
            "verify",
            bundle.to_str().unwrap(),
        ],
    );
    assert!(!missing.status.success());
}

#[test]
fn devdb_record_list_and_diagpack_bundle() {
    let dir = fresh_dir();
    let db = dir.join("devdb.jsonl");
    let pre = dir.join("preloader.bin");
    std::fs::write(&pre, b"preloader-data").unwrap();
    let rec = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--json",
            "devdb",
            "record",
            "--chip",
            "mt6768",
            "--hw-code",
            "0x707",
            "--preloader",
            pre.to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
        ],
    );
    assert!(rec.status.success(), "{}", text(&rec));
    assert!(stdout(&rec).contains("\"added\":1"));
    let list = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--json",
            "devdb",
            "list",
            "--hw-code",
            "0x0707",
            "--db",
            db.to_str().unwrap(),
        ],
    );
    assert!(list.status.success(), "{}", text(&list));
    assert!(stdout(&list).contains("\"count\":1"), "{}", stdout(&list));

    let tar = dir.join("bundle.tar");
    let pack = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--json",
            "diagpack",
            "--out",
            tar.to_str().unwrap(),
        ],
    );
    assert!(pack.status.success(), "{}", text(&pack));
    let bytes = std::fs::read(&tar).unwrap();
    assert_eq!(bytes.len() % 512, 0);
    assert!(
        bytes.windows(13).any(|w| w == b"manifest.json"),
        "tar missing manifest"
    );
    assert!(!stdout(&pack).contains("mtkclient-rs v"), "banner in JSON");
}

#[test]
fn serve_jsonl_and_mcp_reuse_one_session() {
    let dir = fresh_dir();
    let input = concat!(
        "{\"id\":1,\"command\":\"ping\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\"}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"doctor\",\"arguments\":{\"args\":[\"--format=json\"]}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"shutdown\"}\n"
    );
    let out = run_serve(&dir, &["--no_elevate", "--sim", "v5-clean", "serve"], input);
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 5, "unexpected response count: {s}");
    for line in &lines {
        assert!(
            line.starts_with('{') && line.ends_with('}'),
            "bad line: {line}"
        );
    }
    assert!(lines[0].contains("\"pong\":true"), "{}", lines[0]);
    assert!(lines[1].contains("protocolVersion"), "{}", lines[1]);
    assert!(lines[2].contains("\"name\":\"doctor\""), "{}", lines[2]);
    assert!(lines[3].contains("\"isError\":false"), "{}", lines[3]);
    assert!(lines[4].contains("\"ok\":true"), "{}", lines[4]);
    assert!(
        !s.contains("mtkclient-rs v0.1"),
        "banner polluted stdout: {s}"
    );
}

#[test]
fn serve_sim_keeps_flash_state_across_requests() {
    let dir = fresh_dir();
    let img = dir.join("payload.img");
    let out = dir.join("readback.img");
    let payload: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    std::fs::write(&img, &payload).unwrap();
    let input = format!(
        "{{\"id\":1,\"command\":\"w\",\"args\":[\"boot_a\",\"{}\"]}}\n{{\"id\":2,\"command\":\"r\",\"args\":[\"boot_a\",\"{}\"]}}\n",
        json_string(&img.to_string_lossy()),
        json_string(&out.to_string_lossy())
    );
    let res = run_serve(
        &dir,
        &["--no_elevate", "--sim", "v5-clean", "--yes", "serve"],
        &input,
    );
    assert!(res.status.success(), "{}", text(&res));
    let s = stdout(&res);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 2, "{s}");
    assert!(lines[0].contains("\"ok\":true"), "{}", lines[0]);
    assert!(lines[1].contains("\"ok\":true"), "{}", lines[1]);
    let readback = std::fs::read(&out).unwrap();
    assert!(readback.len() >= payload.len());
    assert_eq!(&readback[..payload.len()], payload.as_slice());
}

#[test]
fn serve_tools_call_never_consumes_the_request_stream_for_confirmation() {
    let dir = fresh_dir();
    let img = dir.join("boot.img");
    std::fs::write(&img, vec![0xCCu8; 4096]).unwrap();
    let input = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"w\",\"arguments\":{{\"args\":[\"boot_a\",\"{}\"]}}}}}}\n{{\"id\":2,\"command\":\"ping\"}}\n",
        json_string(&img.to_string_lossy())
    );
    let out = run_serve(
        &dir,
        &["--no_elevate", "--sim", "v5-clean", "serve"],
        &input,
    );
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 2, "second request must still be served: {s}");
    assert!(lines[0].contains("\"isError\":true"), "{}", lines[0]);
    // Without `--yes` the write is refused: either by the serve authorization
    // challenge (one-time nonce) or by the interactive confirmation guard.
    assert!(
        lines[0].contains("authorization_required")
            || lines[0].to_lowercase().contains("confirm")
            || lines[0].contains("--yes"),
        "{}",
        lines[0]
    );
    assert!(lines[1].contains("\"pong\":true"), "{}", lines[1]);
}

#[test]
fn serve_reports_command_failures_as_structured_errors() {
    let dir = fresh_dir();
    let input = concat!(
        "{\"id\":1,\"command\":\"definitely-not-a-command\"}\n",
        "{\"id\":2,\"command\":\"capabilities\"}\n",
        "not-json\n"
    );
    let out = run_serve(&dir, &["--no_elevate", "--sim", "v5-clean", "serve"], input);
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 3, "{s}");
    assert!(lines[0].contains("\"ok\":false"), "{}", lines[0]);
    assert!(lines[0].contains("Unknown command"), "{}", lines[0]);
    assert!(
        lines[1].contains("\"name\":\"mtkclient-rs\""),
        "{}",
        lines[1]
    );
    assert!(
        lines[2].contains("-32700"),
        "parse error expected: {}",
        lines[2]
    );
}
#[test]
fn sim_cli_write_then_read_round_trip_with_persistent_state() {
    let dir = fresh_dir();
    let state = dir.join("state.bin");
    let img = dir.join("payload.img");
    let out = dir.join("readback.img");
    let payload: Vec<u8> = (0..16384).map(|i| (i % 253) as u8).collect();
    std::fs::write(&img, &payload).unwrap();

    let write = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--sim",
            "v5-clean",
            "--sim-state",
            state.to_str().unwrap(),
            "--yes",
            "w",
            "boot_a",
            img.to_str().unwrap(),
        ],
    );
    assert!(write.status.success(), "{}", text(&write));

    let read = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--sim",
            "v5-clean",
            "--sim-state",
            state.to_str().unwrap(),
            "--yes",
            "r",
            "boot_a",
            out.to_str().unwrap(),
        ],
    );
    assert!(read.status.success(), "{}", text(&read));
    let back = std::fs::read(&out).unwrap();
    assert!(back.len() >= payload.len());
    assert_eq!(&back[..payload.len()], payload.as_slice());
}

#[test]
fn mcp_alias_runs_the_same_server_without_banner_pollution() {
    let dir = fresh_dir();
    let out = run_serve(
        &dir,
        &["--no_elevate", "--sim", "v5-clean", "mcp"],
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n",
    );
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.starts_with('{'), "banner polluted stdout: {s}");
    assert!(s.contains("\"pong\":true"), "{s}");
}

#[test]
fn json_mode_wraps_human_only_commands_into_strict_envelopes() {
    let dir = fresh_dir();
    let sim = run_clean_in(
        &dir,
        &["--no_elevate", "--json", "--sim", "v5-clean", "printgpt"],
    );
    assert!(sim.status.success(), "{}", text(&sim));
    let s = stdout(&sim);
    assert!(s.starts_with('{'), "not a JSON envelope: {s}");
    assert!(s.contains("\"command\":\"printgpt\""), "{s}");
    assert!(s.contains("\"status\":\"ok\""), "{s}");
    assert!(s.contains("\"output\":\""), "{s}");
    assert!(!s.contains("mtkclient-rs v"), "banner leaked: {s}");

    let serial = run_clean_in(&dir, &["--no_elevate", "--json", "serial"]);
    assert!(serial.status.success(), "{}", text(&serial));
    let s2 = stdout(&serial);
    assert!(
        s2.starts_with('{') && s2.contains("\"command\":\"serial\""),
        "{s2}"
    );
    assert!(
        s2.contains("\"wrapped\"") || s2.contains("\"output\""),
        "{s2}"
    );
}

#[test]
fn wrapped_command_errors_still_emit_a_single_json_error_envelope() {
    let dir = fresh_dir();
    let out = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--json",
            "--sim",
            "v5-clean",
            "--yes",
            "w",
            "boot_a",
            "/definitely/missing/image.bin",
        ],
    );
    assert!(!out.status.success());
    let s = stdout(&out);
    assert!(s.starts_with('{') && s.ends_with("}\n"), "not JSON: {s}");
    assert!(s.contains("\"command\":\"w\""), "{s}");
    assert!(s.contains("\"status\":\"error\""), "{s}");
    assert!(s.contains("\"error_info\""), "{s}");
    assert!(stderr(&out).contains("[error]"), "{}", stderr(&out));
}

#[test]
fn twin_spans_out_drives_online_delta_write_with_sim() {
    let dir = fresh_dir();
    let base_dir = dir.join("base");
    let new_dir = dir.join("new");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&new_dir).unwrap();
    let old: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    let mut new = old.clone();
    new[1024..1536].fill(0x5A);
    // boot_a is huge in the virtual device; write the same 8192-byte prefix
    // for both base and new so only the 512-byte blocks 1024..1536 change.
    std::fs::write(base_dir.join("boot_a.img"), &old).unwrap();
    std::fs::write(new_dir.join("boot_a.img"), &new).unwrap();
    let spans = dir.join("spans.json");
    let plan = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--json",
            "twin",
            "plan",
            "--base",
            base_dir.to_str().unwrap(),
            "--new",
            new_dir.to_str().unwrap(),
            "--only",
            "boot_a.img",
            "--block-size",
            "512",
            "--spans-out",
            spans.to_str().unwrap(),
        ],
    );
    assert!(plan.status.success(), "{}", text(&plan));
    let spans_json = std::fs::read_to_string(&spans).unwrap();
    assert!(spans_json.contains("\"offset\":1024"), "{spans_json}");
    assert!(spans_json.contains("\"length\":512"), "{spans_json}");

    // Seed the simulated device with the base image, then delta-write only changed spans.
    let state = dir.join("state.bin");
    let seed = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--sim",
            "v5-clean",
            "--sim-state",
            state.to_str().unwrap(),
            "--yes",
            "w",
            "boot_a",
            base_dir.join("boot_a.img").to_str().unwrap(),
        ],
    );
    assert!(seed.status.success(), "{}", text(&seed));

    let delta = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--sim",
            "v5-clean",
            "--sim-state",
            state.to_str().unwrap(),
            "--yes",
            "w",
            "boot_a",
            new_dir.join("boot_a.img").to_str().unwrap(),
            "--spans",
            spans.to_str().unwrap(),
        ],
    );
    assert!(delta.status.success(), "{}", text(&delta));

    let readback = dir.join("readback.img");
    let check = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--sim",
            "v5-clean",
            "--sim-state",
            state.to_str().unwrap(),
            "--yes",
            "r",
            "boot_a",
            readback.to_str().unwrap(),
        ],
    );
    assert!(check.status.success(), "{}", text(&check));
    let got = std::fs::read(&readback).unwrap();
    assert_eq!(&got[..new.len()], new.as_slice());
}

#[test]
fn doctor_trace_diagnosis_returns_stable_signature() {
    let dir = fresh_dir();
    let trace = dir.join("trace.jsonl");
    std::fs::write(
        &trace,
        "{\"seq\":1,\"timestamp\":\"2026-01-01T00:00:00Z\",\"level\":\"ERROR\",\"target\":\"t\",\"message\":\"Handshake failed: sent 0xA0 at /tmp/x.bin\"}\n",
    )
    .unwrap();
    let out = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--json",
            "doctor",
            "--trace",
            trace.to_str().unwrap(),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.contains("\"trace_diagnosis\":"), "{s}");
    assert!(s.contains("\"stage\":\"brom\""), "{s}");
    assert!(s.contains("\"signature\":\""), "{s}");
}
