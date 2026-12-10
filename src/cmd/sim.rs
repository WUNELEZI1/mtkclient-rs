//! `--sim` / `--port mock://...`: offline simulation entry point.
//!
//! Flow: load device profile → build virtual device → build session → hand to Executor through
//! Orchestrator → print decision chain → step-by-step execute → op output.
//!
//! Supported commands (same ops code as on a real device):
//! `printgpt` / `r` / `w` / `e` / `seccfg unlock|lock` / `vbmeta <mode>` / `unlock`
//!
//! Examples:
//! ```text
//! mtkclient-rs --sim v5-clean printgpt
//! mtkclient-rs --sim v5-clean r boot_a boot.img --yes
//! mtkclient-rs --sim flaky-write w boot_a boot.img --yes
//! mtkclient-rs --sim v5-clean --log 3 unlock --yes
//! ```

use log::info;

use crate::core::plan::Mode;
use crate::exec::Executor;
use crate::ops::erase::EraseOp;
use crate::ops::printgpt::PrintGptOp;
use crate::ops::read::ReadOp;
use crate::ops::seccfg::{SeccfgAction, SeccfgOp};
use crate::ops::unlock::UnlockOp;
use crate::ops::vbmeta::VbmetaOp;
use crate::ops::write::WriteOp;
use crate::session::SimSession;
use crate::system::config::AppConfig;
use crate::transport::RetryPolicy;
use crate::transport::vdev::{ChaosConfig, DeviceProfile, VirtualDevice};

/// Simulation entry point.
pub fn run_sim(
    app_config: &AppConfig,
    spec: &str,
    log_level: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let cmd = app_config.command.as_deref().unwrap_or("");
    let args = &app_config.cmd_args;

    let profile = load_profile(spec)?;
    let virt = VirtualDevice::new(profile.clone());
    let virt = if app_config.sim_chaos {
        let cfg = ChaosConfig::typical(app_config.sim_chaos_seed);
        println!(
            "[sim] chaos injection: seed=0x{:X} bitflip={}‰ drop={}‰ silence={}‰ glitch={}‰",
            cfg.seed,
            cfg.bitflip_permille,
            cfg.drop_permille,
            cfg.silence_permille,
            cfg.glitch_permille
        );
        virt.with_chaos(cfg)
    } else {
        virt
    };
    println!(
        "[sim] virtual device: {}  hw=0x{:04X}  da=0x{:04X}  proto={}  safety=0x{:X}",
        profile.name,
        profile.hw_code,
        profile.da_code,
        if profile.v6 { "V6" } else { "V5" },
        profile.safety
    );

    let da = match app_config.da_path.as_deref() {
        Some(path) => {
            std::fs::read(path).map_err(|e| format!("Failed to read DA '{}': {}", path, e))?
        }
        None => {
            info!("[sim] no --da given; using the built-in synthetic DA (simulation only)");
            synthetic_da(profile.da_code, profile.v6, profile.da1_hardened)
        }
    };

    // Phase 1.1b: bounded retry on transient timeouts (applies only to the read direction; disconnects/silence fail immediately).
    let retry = RetryPolicy::with_max_retries(app_config.max_retries);
    if app_config.max_retries > 0 {
        println!(
            "[sim] bounded retry: at most {} attempts (transient timeouts only)",
            app_config.max_retries
        );
    }
    let mut session = SimSession::new(virt).with_retry(retry).with_da(da);
    if let Some(state) = app_config.sim_state.as_deref()
        && std::path::Path::new(state).exists()
    {
        session.load_state(state)?;
        println!("[sim] loaded flash state: {}", state);
    }

    let mode = match app_config.work_mode {
        crate::system::config::WorkMode::Brom => Mode::Brom,
        crate::system::config::WorkMode::Preloader => Mode::Preloader,
        crate::system::config::WorkMode::Auto => Mode::Auto,
    };
    // `app_config.work_mode` above already reflects the CLI default (`auto`);
    // no need to inspect process argv (that broke library/test callers).

    let interactive = !app_config.assume_yes && std::io::IsTerminal::is_terminal(&std::io::stdin());
    let mut exec = Executor::new(mode)
        .with_assume_yes(app_config.assume_yes)
        .with_interactive(interactive);

    let report = match cmd {
        "printgpt" => exec.execute(&PrintGptOp, &mut session, true, log_level),
        "r" | "read" => {
            let part = args.first().ok_or("Usage: --sim <preset> r <part> <file>")?;
            let out = args
                .get(1)
                .ok_or("Usage: --sim <preset> r <part> <file>")?
                .clone();
            exec.execute(
                &ReadOp {
                    part: part.clone(),
                    out,
                },
                &mut session,
                true,
                log_level,
            )
        }
        "w" | "write" => {
            let part = args
                .first()
                .ok_or("Usage: --sim <preset> w <part> <file> [--verify]")?;
            let file = args
                .get(1)
                .ok_or("Usage: --sim <preset> w <part> <file> [--verify]")?
                .clone();
            let verify = app_config.verify || args.iter().any(|a| a == "--verify");
            exec.execute(
                &WriteOp {
                    part: part.clone(),
                    file,
                    verify,
                },
                &mut session,
                true,
                log_level,
            )
        }
        "e" | "erase" => {
            let part = args.first().ok_or("Usage: --sim <preset> e <part>")?;
            exec.execute(
                &EraseOp {
                    part: part.clone(),
                    check: true,
                },
                &mut session,
                true,
                log_level,
            )
        }
        "seccfg" => {
            let action = match args.first().map(|s| s.as_str()) {
                Some("unlock") => SeccfgAction::Unlock,
                Some("lock") => SeccfgAction::Lock,
                _ => return Err("Usage: --sim <preset> seccfg unlock|lock".into()),
            };
            exec.execute(&SeccfgOp { action }, &mut session, true, log_level)
        }
        "vbmeta" => {
            let mode: u32 = args
                .first()
                .ok_or("Usage: --sim <preset> vbmeta <0-3>")?
                .parse()
                .map_err(|_| "vbmeta mode must be 0-3")?;
            exec.execute(&VbmetaOp { mode }, &mut session, true, log_level)
        }
        "unlock" => exec.execute(&UnlockOp, &mut session, true, log_level),
        "fs_shell" => {
            use crate::ops::fsshell::{FsAction, FsShellOp, FsTarget};
            let target = match args.first().map(|s| s.as_str()) {
                Some("boot") => FsTarget::Boot,
                Some("proinfo") => FsTarget::Proinfo,
                Some("userdata") => FsTarget::Userdata,
                _ => {
                    return Err(
                        "Usage: --sim <preset> fs_shell boot|proinfo|userdata <ls|cat|info|show> [arg]"
                            .into(),
                    );
                }
            };
            let action = match args.get(1).map(|s| s.as_str()) {
                Some("ls") => FsAction::List(args.get(2).cloned().unwrap_or_default()),
                Some("cat") => {
                    FsAction::Cat(args.get(2).ok_or("Usage: fs_shell boot cat <path>")?.clone())
                }
                Some("info") => FsAction::Info,
                Some("show") => FsAction::Show,
                _ => {
                    return Err(
                        "Usage: --sim <preset> fs_shell boot|proinfo|userdata <ls|cat|info|show> [arg]"
                            .into(),
                    );
                }
            };
            exec.execute(
                &FsShellOp {
                    target,
                    file: None,
                    action,
                    metadata_key: None,
                },
                &mut session,
                true,
                log_level,
            )
        }
        other => {
            return Err(format!(
                "Command '{}' is not supported in simulation mode (supported: printgpt/r/w/e/seccfg/vbmeta/unlock/fs_shell)",
                other
            )
            .into());
        }
    }
    .map_err(|e| {
        // On failure, still persist device-side state to disk for "resume after reconnect"
        if let Some(state) = app_config.sim_state.as_deref() {
            let _ = session.save_state(state);
        }
        // On failure, still surface the gathered device-side clues for diagnosis
        format!("{}\n[sim] device events:\n{}", e, dump_events(&session))
    })?;

    if let Some(state) = app_config.sim_state.as_deref() {
        session.save_state(state)?;
    }

    info!(
        "[sim] execution complete: {} steps, cost={}",
        report.executed.len(),
        report.decision.selected_cost
    );
    println!("[sim] result: {}", report.outcome.summary);
    if log_level >= 2 {
        println!("[sim] execution steps: {}", report.executed.join(" -> "));
        for (step, gained) in &report.gains {
            println!("[sim]   {} => [{}]", step, gained.join(","));
        }
        for (k, v) in &report.outcome.facts {
            println!("[sim]   {}={}", k, v);
        }
        println!("{}", dump_events(&session));
    }
    Ok(())
}

fn dump_events(session: &SimSession) -> String {
    let mut out = String::from("[sim] device-side events:");
    for e in session.events() {
        out.push_str("\n  · ");
        out.push_str(e);
    }
    out
}

fn load_profile(spec: &str) -> Result<DeviceProfile, Box<dyn std::error::Error>> {
    let name = spec.strip_prefix("mock://").unwrap_or(spec);
    let name = name.trim();
    if name.is_empty() {
        return Err("Simulation spec is empty: provide a preset name or a .sim file path".into());
    }
    if let Some(p) = DeviceProfile::preset(name) {
        return Ok(p);
    }
    let path = std::path::Path::new(name);
    if path.exists() {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read profile '{}': {}", name, e))?;
        return DeviceProfile::from_text(&text)
            .map_err(|e| format!("Profile parse failed: {}", e).into());
    }
    // T2: use the single source of truth from DeviceProfile so the hint never
    // drifts from the presets actually implemented (earlier it omitted the
    // boot_to fault presets and the seccfg/CVE scenarios).
    Err(format!(
        "Unknown simulation spec '{}' (available presets: {}; or provide a .sim file path)",
        name,
        DeviceProfile::ALL_PRESETS.join(", ")
    )
    .into())
}

/// Synthesize a minimal DA: header with an `MTK_DA_v5` / `v6` marker + da_code at 0x6C.
///
/// The simulated device does not verify signatures, but protocol-version detection
/// (`ProtocolVersion::from_da_header`) and `da_code` parsing run for real, so the
/// synthetic DA must carry these fields.
fn synthetic_da(da_code: u16, v6: bool, hardened: bool) -> Vec<u8> {
    let mut da = vec![0u8; 4096];
    let tag = if v6 { b"MTK_DA_v6" } else { b"MTK_DA_v5" };
    da[..9].copy_from_slice(tag);
    // First load-table entry: base 0x6C, da_code at [2..4] within the entry
    da[0x6C + 2..0x6C + 4].copy_from_slice(&da_code.to_le_bytes());
    if hardened {
        // Simulate a "DA1 with mitigation applied": write the Carbonara V5 patch signature,
        // plus a constant forcing the DA2 load address 0x40000000.
        let pat = b"\x06\x9B\x4F\xF0\x80\x40\x02\xA9";
        da[0x800..0x800 + pat.len()].copy_from_slice(pat);
        da[0x820..0x824].copy_from_slice(&0x4000_0000u32.to_le_bytes());
    }
    da
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_da_has_protocol_tag() {
        use crate::core::device::ProtocolVersion;
        let v5 = synthetic_da(0x6768, false, false);
        assert_eq!(ProtocolVersion::from_da_header(&v5), ProtocolVersion::V5);
        let v6 = synthetic_da(0x6983, true, false);
        assert_eq!(ProtocolVersion::from_da_header(&v6), ProtocolVersion::V6);
    }

    #[test]
    fn preset_lookup_and_unknown_hint() {
        assert!(load_profile("mock://v6").is_ok());
        assert!(load_profile("mock://flaky-write").is_ok());
        let err = load_profile("mock://no-such").unwrap_err().to_string();
        assert!(err.contains("available presets"));
    }

    #[test]
    fn unknown_hint_lists_every_exported_preset() {
        // T2: the hint must be generated from DeviceProfile::ALL_PRESETS, so no
        // preset is silently missing from `--sim` discovery.
        let err = load_profile("no-such-preset").unwrap_err().to_string();
        for name in DeviceProfile::ALL_PRESETS {
            assert!(err.contains(name), "hint omitted preset '{name}': {err}");
        }
    }
}
