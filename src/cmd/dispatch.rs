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

use log::error;

use crate::color::Colorize;
use crate::da::DAXFlash;
use crate::system::config::AppConfig;

use super::handler::{self, DispatchCtx};

/// Tokens accepted by `dispatch_cmd`, kept as data so routing tests can verify
/// the dispatcher, validator and offline entry points together cover the spec
/// registry (no "zombie" commands that are registered but unreachable).
/// Tokens routed through the handler registry (derived from one static table).
#[cfg(test)]
pub(crate) fn dispatched_tokens() -> Vec<&'static str> {
    handler::all_tokens()
}

#[path = "dispatch/run.rs"]
pub(super) mod run;

#[path = "dispatch/state.rs"]
pub(super) mod state;

#[path = "dispatch/flash.rs"]
pub(super) mod flash;

#[path = "dispatch/security.rs"]
pub(super) mod security;

#[path = "dispatch/dump.rs"]
pub(super) mod dump;

#[path = "dispatch/chain.rs"]
pub(super) mod chain;

#[path = "dispatch/fs.rs"]
pub(super) mod fs;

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
    let entry = handler::lookup(cmd);
    match entry.and_then(|h| h.dispatch) {
        Some(invoke) => invoke(&mut DispatchCtx {
            command: crate::cmd::spec::lookup(cmd).map(|s| s.name).unwrap_or(""),
            da,
            args,
            verify,
            log_level,
            app_config,
        }),
        None => {
            let msg = crate::i18n::tr("unknown_command", &[cmd]);
            error!("{}", msg.clone().red());
            super::print_help();
            Err(crate::error::AppError::Protocol(msg))
        }
    }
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
