//! Unified command dispatch (dispatch_cmd / execute_single_command)
//!
//! `dispatch_cmd` is the single source of all command match logic, called by `execute_single_command`,
//! `multi::cmd_multi` and `script::dispatch_command` so all three share the same command list and logic.
//!
//! File layout (each file stays well under the 500-line rule):
//! - `run.rs`      — `run_op`: capability-driven op execution on real hardware
//! - `state.rs`    — device state / planning mode probes shared by the entry points
//! - `flash.rs`    — printgpt / r / rl / w / wl / e
//! - `security.rs` — unlock / zyb / xml / frp / rpmb / genkey
//! - `dump.rs`     — dumppreloader / dumpbrom
//! - `chain.rs`    — chain (read-only exploit-chain planner)
//! - `fs.rs`       — reboot / slot / adb / peek / poke / fs_shell

use crate::color::Colorize;
use log::error;

use crate::da::DAXFlash;
use crate::system::config::AppConfig;

/// Tokens accepted by `dispatch_cmd`, kept as data so routing tests can verify
/// the dispatcher, validator and offline entry points together cover the spec
/// registry (no "zombie" commands that are registered but unreachable).
#[cfg(test)]
pub(crate) const DISPATCHED_TOKENS: &[&str] = &[
    "printgpt",
    "r",
    "rl",
    "w",
    "wl",
    "e",
    "unlock",
    "zyb",
    "xml",
    "frp",
    "rpmb",
    "genkey",
    "dumppreloader",
    "dumpbrom",
    "chain",
    "reboot",
    "slot",
    "adb",
    "peek",
    "poke",
    "fs_shell",
    // Advisory intent-layer commands are also reachable through `multi`/`run`.
    // They ignore `da`: they are read-only and never touch the device.
    "doctor",
    "fix",
];

#[path = "dispatch/run.rs"]
mod run;

#[path = "dispatch/state.rs"]
mod state;

#[path = "dispatch/flash.rs"]
mod flash;

#[path = "dispatch/security.rs"]
mod security;

#[path = "dispatch/dump.rs"]
mod dump;

#[path = "dispatch/chain.rs"]
mod chain;

#[path = "dispatch/fs.rs"]
mod fs;

pub(crate) use run::run_op;

/// Unified command dispatch function (the single source of all command match logic)
///
/// Called by `execute_single_command`, `multi::cmd_multi` and `script::dispatch_command`
/// so all three share exactly the same command list and logic.
pub fn dispatch_cmd(
    da: &mut DAXFlash,
    cmd: &str,
    args: &[String],
    verify: bool,
    log_level: u8,
    app_config: &AppConfig,
) -> Result<(), crate::error::AppError> {
    // C2: normalize aliases here too. `multi` and `run` pass subcommands straight
    // to this function without going through AppConfig::from_cli, so this is the
    // single choke point that covers every dispatch path. Idempotent for canonical names.
    let cmd = crate::cmd::spec::canonicalize_ref(cmd);
    match cmd {
        "printgpt" => flash::dispatch_printgpt(da, log_level, app_config)?,
        "r" | "rl" => flash::dispatch_read(da, cmd, args, log_level, app_config)?,
        "w" | "wl" | "e" => flash::dispatch_write(da, cmd, args, verify, log_level, app_config)?,
        "unlock" | "zyb" | "xml" | "frp" | "rpmb" | "genkey" => {
            security::dispatch_security(da, cmd, args, app_config, log_level)?
        }
        "dumppreloader" | "dumpbrom" => dump::dispatch_dump(da, cmd, args)?,
        "chain" => chain::dispatch_chain(da, args)?,
        "reboot" | "slot" | "adb" | "peek" | "poke" => fs::dispatch_fs_ops(da, cmd, args)?,
        "fs_shell" => fs::dispatch_fs_shell(da, args, app_config, log_level)?,
        // Advisory intent layer: read-only, device-independent. `da` is unused
        // by design; these arms exist so `multi`/`run` share the same command
        // list (the normal CLI intercepts them before any device handshake).
        "doctor" => crate::cmd::cmd_doctor(args, app_config.expert)
            .map_err(crate::error::AppError::Protocol)?,
        "fix" => crate::cmd::cmd_fix(args, app_config.expert)
            .map_err(crate::error::AppError::Protocol)?,
        "patch" => crate::cmd::patch::cmd_patch_device(da, args, app_config, log_level)
            .map_err(|e| crate::error::AppError::Protocol(e.to_string()))?,
        _ => {
            let msg = crate::i18n::tr("unknown_command", &[cmd]);
            error!("{}", msg.clone().red());
            super::print_help();
            return Err(crate::error::AppError::Protocol(msg));
        }
    }

    Ok(())
}

/// Execute a single DA command (no handshake or dispatch handling)
///
/// Thin wrapper: delegates actual dispatch to `dispatch_cmd`.
pub fn execute_single_command(
    da: &mut DAXFlash,
    cmd: &str,
    args: &[String],
    verify: bool,
    log_level: u8,
    app_config: &AppConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    dispatch_cmd(da, cmd, args, verify, log_level, app_config)?;
    Ok(())
}
