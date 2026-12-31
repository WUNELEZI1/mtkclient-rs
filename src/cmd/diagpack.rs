//! `diagpack` — reproducible diagnostic bundle for bug reports and support.
//!
//! Collects the capability manifest, effective configuration, optional trace
//! JSONL and a reproduction hint into a directory or a single `.tar` archive.
//! Everything is offline and deterministic apart from the timestamp; every
//! file is hashed in `manifest.json`.
//!
//! ```text
//! diagpack --out <dir|bundle.tar> [--trace <trace.jsonl>] [--sim <spec>]
//!          [--sim-chaos-seed N] [--json]
//! ```

use crate::output::{Envelope, Json, OutputFormat, emit, json_object};
use crate::system::config::AppConfig;
use std::fmt::Write as _;
use std::path::Path;

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn sha_hex(data: &[u8]) -> String {
    hex(&crate::crypto::hash::Sha256::digest(data))
}

fn opt(args: &[String], key: &str) -> Option<String> {
    let eq = format!("{key}=");
    let mut i = 0;
    while i < args.len() {
        if args[i] == key {
            return args.get(i + 1).cloned();
        }
        if let Some(v) = args[i].strip_prefix(&eq) {
            return Some(v.to_string());
        }
        i += 1;
    }
    None
}

/// Build the minimal ustar archive from `(name, bytes)` entries.
pub fn build_tar(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in entries {
        let mut header = [0u8; 512];
        let name_bytes = name.as_bytes();
        let n = name_bytes.len().min(100);
        header[..n].copy_from_slice(&name_bytes[..n]);
        let put = |buf: &mut [u8], text: &str| {
            let b = text.as_bytes();
            let len = b.len().min(buf.len());
            buf[..len].copy_from_slice(&b[..len]);
        };
        put(&mut header[100..108], "0000644\0");
        put(&mut header[108..116], "0000000\0");
        put(&mut header[116..124], "0000000\0");
        put(&mut header[124..136], &format!("{:011o}\0", data.len()));
        put(&mut header[136..148], "00000000000\0");
        put(&mut header[148..156], "        ");
        header[156] = b'0';
        put(&mut header[257..263], "ustar\0");
        put(&mut header[263..265], "00");
        let sum: u32 = header.iter().map(|b| *b as u32).sum();
        put(&mut header[148..156], &format!("{sum:06o}\0 "));
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        let pad = (512 - data.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

fn config_json(cfg: &AppConfig, args: &[String]) -> String {
    let mode = match cfg.work_mode {
        crate::system::config::WorkMode::Brom => "brom",
        crate::system::config::WorkMode::Preloader => "preloader",
        crate::system::config::WorkMode::Auto => "auto",
    };
    let fields = vec![
        ("command".to_string(), Json::s("diagpack")),
        (
            "format".to_string(),
            Json::s(if cfg.output_format.is_json() {
                "json"
            } else {
                "text"
            }),
        ),
        ("mode".to_string(), Json::s(mode)),
        ("expert".to_string(), Json::b(cfg.expert)),
        ("verify".to_string(), Json::b(cfg.verify)),
        ("max_retries".to_string(), Json::n(cfg.max_retries)),
        (
            "threads".to_string(),
            Json::n(
                cfg.threads
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "auto".into()),
            ),
        ),
        ("da_x_speed".to_string(), Json::n(cfg.da_x_speed)),
        (
            "da".to_string(),
            Json::s(cfg.da_path.clone().unwrap_or_default()),
        ),
        (
            "preloader".to_string(),
            Json::s(cfg.preloader_path.clone().unwrap_or_default()),
        ),
        (
            "sim".to_string(),
            Json::s(opt(args, "--sim").unwrap_or_default()),
        ),
        (
            "sim_chaos_seed".to_string(),
            Json::n(
                cfg.sim_chaos_seed
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "none".into()),
            ),
        ),
    ];
    json_object(&fields)
}

fn repro_text(args: &[String], cfg: &AppConfig) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "mtkclient-rs diagnostic probe");
    let _ = writeln!(s, "version: {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(
        s,
        "platform: {} / {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let _ = writeln!(s, "argv: {:?}", std::env::args().collect::<Vec<_>>());
    let _ = writeln!(s, "sim: {}", opt(args, "--sim").unwrap_or_default());
    let _ = writeln!(s, "sim_chaos: {}", cfg.sim_chaos);
    let _ = writeln!(
        s,
        "sim_chaos_seed: {}",
        cfg.sim_chaos_seed
            .map(|n| n.to_string())
            .unwrap_or_else(|| "none".into())
    );
    if let Some(trace) = opt(args, "--trace") {
        let _ = writeln!(s, "trace: {trace}");
        let _ = writeln!(s, "replay: mtkclient-rs replay {}", trace);
    }
    s
}

/// Command entry point (offline).
pub fn cmd_diagpack(args: &[String], cfg: &AppConfig) -> Result<(), String> {
    let fmt = OutputFormat::resolve_local(args, cfg.output_format)?;
    let out = opt(args, "--out").ok_or("diagpack: missing --out <dir|bundle.tar>")?;

    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    files.push((
        "capabilities.json".into(),
        format!("{}\n", crate::cmd::capabilities::manifest_json()).into_bytes(),
    ));
    files.push((
        "config.json".into(),
        format!("{}\n", config_json(cfg, args)).into_bytes(),
    ));
    files.push(("repro.txt".into(), repro_text(args, cfg).into_bytes()));
    let mut trace_included = false;
    if let Some(trace_path) = opt(args, "--trace") {
        let data = std::fs::read(&trace_path)
            .map_err(|e| format!("diagpack: read trace {trace_path}: {e}"))?;
        files.push(("trace.jsonl".into(), data));
        trace_included = true;
    } else {
        // No external trace supplied: include the in-process ring log so the
        // bundle still carries diagnostics from this run.
        let ring = crate::app::log_ring::to_jsonl();
        if !ring.is_empty() {
            files.push(("trace.jsonl".into(), ring.into_bytes()));
            trace_included = true;
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut entries_json = String::from("[");
    for (i, (name, data)) in files.iter().enumerate() {
        if i > 0 {
            entries_json.push(',');
        }
        let _ = write!(
            entries_json,
            "{{\"name\":\"{}\",\"size\":{},\"sha256\":\"{}\"}}",
            crate::output::json_escape(name),
            data.len(),
            sha_hex(data)
        );
    }
    entries_json.push(']');

    let manifest = format!(
        "{{\"schema_version\":1,\"tool\":\"mtkclient-rs\",\"version\":\"{}\",\"created\":\"{}\",\"platform\":\"{}/{}\",\"files\":{},\"reproduce\":{{\"argv\":{},\"sim\":\"{}\",\"sim_chaos\":{},\"sim_chaos_seed\":{}}}}}\n",
        env!("CARGO_PKG_VERSION"),
        crate::util::now_iso8601(),
        std::env::consts::OS,
        std::env::consts::ARCH,
        entries_json,
        crate::output::json_string_array(&std::env::args().collect::<Vec<_>>()),
        crate::output::json_escape(&opt(args, "--sim").unwrap_or_default()),
        cfg.sim_chaos,
        cfg.sim_chaos_seed
            .map(|n| n.to_string())
            .unwrap_or_else(|| "null".into()),
    );

    let is_tar = out.ends_with(".tar");

    let stored_bytes: usize = if is_tar {
        let mut tar_entries = files.clone();
        tar_entries.push(("manifest.json".into(), manifest.clone().into_bytes()));
        tar_entries.sort_by(|a, b| a.0.cmp(&b.0));
        let tar = build_tar(&tar_entries);
        std::fs::write(&out, &tar).map_err(|e| format!("write {out}: {e}"))?;
        tar.len()
    } else {
        let dir = Path::new(&out);
        std::fs::create_dir_all(dir).map_err(|e| format!("create {out}: {e}"))?;
        for (name, data) in &files {
            std::fs::write(dir.join(name), data).map_err(|e| format!("write {name}: {e}"))?;
        }
        std::fs::write(dir.join("manifest.json"), manifest.as_bytes())
            .map_err(|e| format!("write manifest.json: {e}"))?;
        files.iter().map(|(_, d)| d.len()).sum::<usize>() + manifest.len()
    };

    let fields = vec![
        ("output".to_string(), Json::s(out.clone())),
        ("archive".to_string(), Json::b(is_tar)),
        ("files".to_string(), Json::raw(entries_json)),
        ("trace_included".to_string(), Json::b(trace_included)),
        ("bytes".to_string(), Json::n(stored_bytes)),
    ];
    let text = format!(
        "[diagpack] wrote {} ({}, {} file(s), trace={})\n",
        out,
        if is_tar { "tar" } else { "directory" },
        files.len() + 1,
        trace_included
    );
    emit::data(
        &Envelope::ok("diagpack").data("diagpack", Json::raw(json_object(&fields))),
        fmt,
        &text,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tar_writer_emits_valid_ustar_layout() {
        let entries = vec![
            ("a.txt".to_string(), b"hello".to_vec()),
            ("b.bin".to_string(), vec![0u8; 600]),
        ];
        let tar = build_tar(&entries);
        assert_eq!(tar.len() % 512, 0);
        assert_eq!(&tar[0..5], b"a.txt");
        assert_eq!(&tar[257..263], b"ustar\0");
        // file data starts at offset 512
        assert_eq!(&tar[512..517], b"hello");
        // second header at 1024; payload 600 bytes padded to 1024
        assert!(tar.windows(5).any(|w| w == b"b.bin"));
        // trailer is two zero blocks
        assert!(tar[tar.len() - 1024..].iter().all(|b| *b == 0));
    }

    #[test]
    fn diagpack_writes_dir_and_tar_with_hashes() {
        let dir = std::env::temp_dir().join(format!("mtk_diag_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = AppConfig {
            log_level: log::LevelFilter::Info,
            da_path: None,
            preloader_path: None,
            work_mode: crate::system::config::WorkMode::Auto,
            da_x_speed: 3,
            skip_partitions: None,
            verify: false,
            command: Some("diagpack".into()),
            cmd_args: vec![],
            assume_yes: false,
            data_dir: None,
            sim: None,
            sim_state: None,
            sim_chaos: false,
            sim_chaos_seed: Some(42),
            max_retries: 3,
            exploit: None,
            expert: false,
            threads: None,
            progress: None,
            output_format: OutputFormat::Text,
            interactive: false,
        };
        let trace = dir.join("t.jsonl");
        std::fs::write(&trace, "{\"level\":\"info\"}\n").unwrap();
        let out_dir = dir.join("bundle");
        let args: Vec<String> = vec![
            "--out".into(),
            out_dir.to_string_lossy().to_string(),
            "--trace".into(),
            trace.to_string_lossy().to_string(),
        ];
        cmd_diagpack(&args, &cfg).unwrap();
        let manifest = std::fs::read_to_string(out_dir.join("manifest.json")).unwrap();
        let v = crate::jsonparse::parse(&manifest).unwrap();
        assert_eq!(v.get("schema_version").unwrap().as_u64(), Some(1));
        let files = v.get("files").unwrap().as_array().unwrap();
        assert!(
            files
                .iter()
                .any(|f| f.get("name").unwrap().as_str() == Some("capabilities.json"))
        );
        assert!(
            files
                .iter()
                .any(|f| f.get("name").unwrap().as_str() == Some("trace.jsonl"))
        );
        assert!(out_dir.join("capabilities.json").exists());

        let out_tar = dir.join("bundle.tar");
        let args_tar: Vec<String> = vec![
            "--out".into(),
            out_tar.to_string_lossy().to_string(),
            "--sim".into(),
            "v5-clean".into(),
        ];
        cmd_diagpack(&args_tar, &cfg).unwrap();
        let tar = std::fs::read(&out_tar).unwrap();
        assert_eq!(tar.len() % 512, 0);
        assert!(tar.windows(9).any(|w| w == b"manifest."));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
