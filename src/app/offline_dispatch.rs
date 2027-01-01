//! Offline command interception (M0-M6): commands that never need a USB/DA
//! handshake. Extracted from `startup.rs` so the boot flow stays small and the
//! offline surface is auditable in one place.
//!
//! Every branch here is read-only or device-independent; destructive commands
//! still go through the M0 authorization sandbox in their own executor.

use crate::app::cmd_avb_offline;
use crate::system::config::AppConfig;
use log::info;

/// Append the JSON flag understood by a legacy command when the global
/// `--json` / `--format json` switch was given before the command.
fn args_with_json(cfg: &AppConfig, flag: &str) -> Vec<String> {
    let mut args = cfg.cmd_args.clone();
    if cfg.output_format == crate::output::OutputFormat::Json
        && !args
            .iter()
            .any(|a| a == "--json" || a == "--format" || a.starts_with("--format="))
    {
        args.push(flag.to_string());
    }
    args
}

/// Try to handle `cmd` without touching USB/DA.
/// Returns `None` when the command belongs to the device-connected path.
fn dispatch_offline(cmd: &str, cfg: &AppConfig) -> Option<Result<(), Box<dyn std::error::Error>>> {
    // Phase E1: heapb8 — offline exploit planning from DA1/DA2 files (no device connection).
    if cmd == "heapb8" {
        return Some(
            crate::cmd::heapb8::cmd_heapb8(&cfg.cmd_args, cfg.exploit)
                .map_err(|e| e.to_string().into()),
        );
    }

    // Phase U1: genkey — offline RPMB key generation (no device connection needed).
    if cmd == "genkey" {
        return Some(
            crate::cmd::genkey::cmd_genkey(&cfg.cmd_args).map_err(|e| e.to_string().into()),
        );
    }

    // cryptinfo — offline FBE/metadata encryption triage (no device connection).
    if cmd == "cryptinfo" {
        return Some(
            crate::cmd::cryptinfo::cmd_cryptinfo(&cfg.cmd_args).map_err(|e| e.to_string().into()),
        );
    }

    // imgcheck — offline pre-flash image sanity check (no device connection).
    if cmd == "imgcheck" {
        let args = args_with_json(cfg, "--json");
        return Some(crate::cmd::imgcheck::cmd_imgcheck(&args).map_err(|e| e.to_string().into()));
    }
    // inspect — offline content-based partition role identification (no device).
    // Reads image bytes and infers function regardless of the file name.
    if cmd == "inspect" {
        return Some(
            crate::cmd::inspect::cmd_inspect(&cfg.cmd_args, cfg.output_format)
                .map_err(|e| e.to_string().into()),
        );
    }
    // diff — offline differential-flash index build/check/plan (no device).
    if cmd == "diff" {
        return Some(crate::cmd::diff::cmd_diff(&cfg.cmd_args).map_err(|e| e.to_string().into()));
    }
    // preflight — offline pre-flash health check report (no device).
    if cmd == "preflight" {
        return Some(
            crate::cmd::preflight::cmd_preflight(&cfg.cmd_args).map_err(|e| e.to_string().into()),
        );
    }
    // M2.5 intent layer: read-only doctor + advisory fix. Both are intercepted
    // before USB/DA handshake and never write to a device or bypass auth.
    if cmd == "doctor" {
        let args = args_with_json(cfg, "--format=json");
        return Some(crate::cmd::cmd_doctor(&args, cfg.expert).map_err(|e| e.to_string().into()));
    }
    if cmd == "fix" {
        let args = args_with_json(cfg, "--format=json");
        return Some(crate::cmd::cmd_fix(&args, cfg.expert).map_err(|e| e.to_string().into()));
    }
    // M1 declarative recipes: plan/dry-run/apply/status/rollback transaction engine.
    // Intercepted before handshake; apply enforces the M0 sandbox with no device I/O.
    if cmd == "recipe" {
        return Some(
            crate::recipe::cli::cmd_recipe(&cfg.cmd_args, cfg.output_format)
                .map_err(|e| e.to_string().into()),
        );
    }
    // M5 reliability protocol: offline framing/session/channel selftest (no network,
    // no device I/O). Intercepted before handshake.
    if cmd == "remote" {
        return Some(
            crate::remote::cli::cmd_remote(&cfg.cmd_args, cfg.output_format)
                .map_err(|e| e.to_string().into()),
        );
    }
    // M6 case reasoning: offline deterministic recommendations from de-identified
    // case records. Intercepted before handshake; no device I/O, no network.
    if cmd == "cases" {
        return Some(
            crate::cases::cli::cmd_cases(&cfg.cmd_args, cfg.output_format)
                .map_err(|e| e.to_string().into()),
        );
    }
    // M4.1 opt-in local telemetry: status/on/off/keygen/preview/export/list/clear.
    // Fully offline; intercepted before handshake, no device I/O.
    if cmd == "telemetry" {
        return Some(
            crate::telemetry::cli::cmd_telemetry(&cfg.cmd_args, cfg.output_format)
                .map_err(|e| e.to_string().into()),
        );
    }
    // exploit list|probe|cve — offline catalog + structured diagnosis (no device).
    if cmd == "exploit" {
        return Some(
            crate::cmd::exploit::cmd_exploit(&cfg.cmd_args).map_err(|e| e.to_string().into()),
        );
    }
    // strategy — offline multi-planner weighted decision trace (no device).
    if cmd == "strategy" {
        return Some(
            crate::cmd::strategy::cmd_strategy(&cfg.cmd_args, cfg.output_format)
                .map_err(|e| e.to_string().into()),
        );
    }
    // guide — beginner-friendly recipes (offline, no device).
    if cmd == "guide" {
        return Some(crate::cmd::guide::cmd_guide(&cfg.cmd_args).map_err(|e| e.to_string().into()));
    }

    // fs_shell userdata ... --key — offline gate-1 decrypted browsing (no device).
    // Only claims this path when --key is present; otherwise fs_shell keeps its
    // normal device-driven behaviour.
    if cmd == "fs_shell"
        && cfg.cmd_args.first().map(|s| s.as_str()) == Some("userdata")
        && cfg.cmd_args.iter().any(|a| a == "--key")
    {
        return Some((|| -> Result<(), Box<dyn std::error::Error>> {
            let outcome = crate::ops::fsshell::cmd_fs_shell_decrypt(&cfg.cmd_args)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            info!("{}", outcome.summary);
            Ok(())
        })());
    }

    // `serve --sim <spec>` — offline simulation JSON-RPC/MCP server.
    if cmd == "serve" && cfg.sim.is_some() {
        return Some(crate::cmd::serve::cmd_serve(cfg).map_err(|e| e.to_string().into()));
    }

    // `twin` — offline digital-twin preview and incremental-flash planning.
    if cmd == "twin" {
        return Some(
            crate::cmd::twin::cmd_twin(&cfg.cmd_args, cfg.output_format)
                .map_err(|e| e.to_string().into()),
        );
    }

    // `snapshot` — delta backup bundle create/verify/restore.
    if cmd == "snapshot" {
        return Some(
            crate::cmd::snapshot::cmd_snapshot(&cfg.cmd_args, cfg.output_format)
                .map_err(|e| e.to_string().into()),
        );
    }

    // `devdb` — local device fingerprint catalog.
    if cmd == "devdb" {
        return Some(
            crate::cmd::devdb::cmd_devdb(&cfg.cmd_args, cfg.output_format)
                .map_err(|e| e.to_string().into()),
        );
    }

    // `diagpack` — reproducible diagnostic bundle.
    if cmd == "diagpack" {
        return Some(
            crate::cmd::diagpack::cmd_diagpack(&cfg.cmd_args, cfg)
                .map_err(|e| e.to_string().into()),
        );
    }

    // `capabilities` — machine-readable manifest for external toolboxes.
    if cmd == "capabilities" {
        return Some(
            crate::cmd::capabilities::cmd_capabilities(&cfg.cmd_args, cfg.output_format)
                .map_err(|e| e.to_string().into()),
        );
    }

    // `serial` — enumerate local COM ports (offline, no device handshake).
    if cmd == "serial" {
        return Some(crate::cmd::serial::cmd_serial().map_err(|e| e.to_string().into()));
    }

    // C3: commands — developer-facing command inventory, optionally JSON/grouped.
    if cmd == "commands" {
        let a = &cfg.cmd_args;
        let group = a
            .iter()
            .position(|x| x == "--group")
            .and_then(|p| a.get(p + 1))
            .map(|s| s.as_str());
        let json = a.iter().any(|x| x == "--json")
            || cfg.output_format == crate::output::OutputFormat::Json;
        return Some(
            crate::cmd::print_commands_expert(group, json, cfg.expert)
                .map_err(|e| e.to_string().into()),
        );
    }

    // zyb detect needs no device connection; go straight to Preloader serial probing
    if cmd == "zyb" && cfg.cmd_args.first().map(|s| s.as_str()) == Some("detect") {
        return Some(crate::cmd::detect::cmd_detect().map_err(|e| e.to_string().into()));
    }

    // boot / proinfo are offline image parsing commands that need no device connection; go straight to file parsing
    if cmd == "boot" {
        return Some(
            crate::cmd::bootimg::cmd_boot(&cfg.cmd_args).map_err(|e| e.to_string().into()),
        );
    }
    if cmd == "proinfo" {
        return Some(
            crate::cmd::proinfo::cmd_proinfo(&cfg.cmd_args).map_err(|e| e.to_string().into()),
        );
    }

    // zyb seccfg info `<file>`: offline seccfg image parsing (no device needed)
    if cmd == "zyb"
        && cfg.cmd_args.first().map(|s| s.as_str()) == Some("seccfg")
        && cfg.cmd_args.get(1).map(|s| s.as_str()) == Some("info")
        && let Some(path) = cfg.cmd_args.get(2)
    {
        return Some(
            crate::security::seccfg::seccfg_info_file(path).map_err(|e| e.to_string().into()),
        );
    }

    // avb offline command: parse / disable vbmeta image files (in-house avbtool, no device needed)
    // plan: offline view of planning results (no device connection)
    if cmd == "plan" {
        let plan_mode = match cfg.work_mode {
            crate::system::config::WorkMode::Brom => "brom",
            crate::system::config::WorkMode::Preloader => "preloader",
            crate::system::config::WorkMode::Auto => "auto",
        };
        return Some(
            crate::cmd::plan::cmd_plan(&cfg.cmd_args, cfg.da_path.as_deref(), plan_mode)
                .map_err(|e| e.to_string().into()),
        );
    }

    if cmd == "avb" {
        return Some(cmd_avb_offline(&cfg.cmd_args));
    }

    // `replay <file.jsonl>` — offline analysis of traces exported by --dump-trace (no device).
    if cmd == "replay" {
        return Some((|| -> Result<(), Box<dyn std::error::Error>> {
            let path = cfg
                .cmd_args
                .first()
                .ok_or_else(|| "Usage: replay <trace-file.jsonl>".to_string())?;
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("Failed to read trace file {}: {}", path, e))?;
            let report = crate::trace::replay::replay(&text)
                .map_err(|e| format!("Trace parse failed: {}", e))?;
            print!("{}", crate::trace::replay::format_report(&report));
            // Optional keyword filter: replay <file> --filter <needle>
            if let Some(pos) = cfg.cmd_args.iter().position(|a| a == "--filter")
                && let Some(needle) = cfg.cmd_args.get(pos + 1)
            {
                let entries = crate::trace::replay::parse_jsonl(&text)
                    .map_err(|e| format!("Trace parse failed: {}", e))?;
                let matched = crate::trace::replay::filter(&entries, needle);
                println!("\nfilter '{}' matched {} entries:", needle, matched.len());
                for e in matched.iter().take(50) {
                    println!(
                        "  [{}] [{}] {}: {}",
                        e.seq, e.timestamp, e.target, e.message
                    );
                }
            }
            Ok(())
        })());
    }
    // `zpd` built-in Zuoyebang ZPD device profiles (offline, read-only).
    if cmd == "zpd" {
        return Some(
            crate::cmd::zpd::cmd_zpd(&cfg.cmd_args, cfg.output_format)
                .map_err(|e| e.to_string().into()),
        );
    }
    // `patch` experimental offline patchers (boot magisk / lk unlock).
    if cmd == "patch" {
        let mut args = cfg.cmd_args.clone();
        if cfg.output_format == crate::output::OutputFormat::Json
            && !args.iter().any(|a| a == "--format")
        {
            args.push("--format".into());
            args.push("json".into());
        }
        return Some(crate::cmd::patch::cmd_patch_offline(&args));
    }
    None
}

/// Wrapper around the offline dispatcher that captures a redacted telemetry
/// event (when opted in) without ever influencing the command result.
pub(crate) fn try_offline(
    cmd: &str,
    cfg: &AppConfig,
) -> Option<Result<(), Box<dyn std::error::Error>>> {
    let started = std::time::Instant::now();
    let result = dispatch_offline(cmd, cfg);
    if let Some(ref outcome) = result {
        let ok = outcome.is_ok();
        let err = outcome.as_ref().err().map(|e| e.to_string());
        crate::telemetry::record_command_event(
            cmd,
            "offline",
            cfg.expert,
            started.elapsed().as_millis() as u64,
            ok,
            err.as_deref(),
            &crate::telemetry::SessionFacts::default(),
        );
    }
    result
}
