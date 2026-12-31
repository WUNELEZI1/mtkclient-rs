//! `serve` — CLI entry points for the JSON line server.
//!
//! - Offline/simulation mode (`--sim <spec>`): every request spawns this
//!   binary with the same simulation profile and a shared `--sim-state` file,
//!   so flash state persists across requests in one server session.
//! - Device mode: routed after DA upload by `handle_command`; requests execute
//!   on the live DA session without re-handshaking.

use crate::system::config::AppConfig;
use std::io::Write;
use std::path::PathBuf;

fn build_sim_runner(
    cfg: &AppConfig,
) -> Result<(crate::serve::ChildRunner, Option<PathBuf>), String> {
    let spec = cfg
        .sim
        .as_deref()
        .ok_or("serve: offline mode requires --sim <spec>")?;
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let (state, auto_state) = match cfg.sim_state.as_deref() {
        Some(p) => (PathBuf::from(p), None),
        None => {
            let p =
                std::env::temp_dir().join(format!("mtk_serve_state_{}.bin", std::process::id()));
            (p.clone(), Some(p))
        }
    };
    let mut global = vec![
        "--sim".to_string(),
        spec.to_string(),
        "--sim-state".to_string(),
        state.to_string_lossy().to_string(),
    ];
    if cfg.sim_chaos {
        global.push("--sim-chaos".to_string());
        if let Some(seed) = cfg.sim_chaos_seed {
            global.push("--sim-chaos-seed".to_string());
            global.push(seed.to_string());
        }
    }
    if cfg.assume_yes {
        global.push("--yes".to_string());
    }
    if cfg.expert {
        global.push("--expert".to_string());
    }
    Ok((crate::serve::ChildRunner { exe, global }, auto_state))
}

/// Offline/simulation server loop (reads stdin, writes stdout).
pub fn cmd_serve(cfg: &AppConfig) -> Result<(), String> {
    let (mut runner, auto_state) = build_sim_runner(cfg)?;
    let res = crate::serve::serve_stdin(&mut runner).map_err(|e| format!("serve: {e}"));
    if let Some(p) = auto_state {
        let _ = std::fs::remove_file(p);
    }
    res
}

/// Server loop on an already-connected real DA session.
pub fn run_device_serve(
    da: &mut crate::da::DAXFlash<'_>,
    cfg: &AppConfig,
    log_level: u8,
) -> Result<(), String> {
    let mut owned = cfg.clone();
    owned.interactive = false;
    let mut runner = crate::serve::DeviceRunner {
        da,
        cfg: owned,
        log_level,
    };
    crate::serve::serve_stdin(&mut runner).map_err(|e| format!("serve: {e}"))
}

/// Write one request line to `writer` (helper used by tests / docs).
#[allow(dead_code)]
pub fn send_line(writer: &mut impl Write, line: &str) -> std::io::Result<()> {
    writeln!(writer, "{line}")?;
    writer.flush()
}
