//! Registry-driven command handlers.
//!
//! Both `handle_command` (pre-DA hooks + post-handshake session commands) and
//! `dispatch_cmd` (DA-session command execution) consult this single static
//! table. Adding a device command means adding one entry here, so routing,
//! aliases and coverage stay in lockstep with `cmd::spec::COMMANDS`.
//!
//! Three dispatch phases are modelled explicitly:
//! - `pre_da`: runs before bypass/EMI/DA upload; returning `Ok(true)` stops
//!   (the command is fully handled on the raw BROM/Preloader link);
//! - `post_da`: runs after the DA session is ready and returns without the
//!   standard `dispatch_cmd` session-reset policy (interactive loops, session
//!   servers, batch runners);
//! - `dispatch`: standard DA-session command handled by `dispatch_cmd` (also
//!   reachable from `multi`, `script` and `serve`).

use crate::color::Colorize;
use crate::da::DAXFlash;
use crate::error::AppError;
use crate::system::config::AppConfig;
use crate::usb::UsbContext;
use log::info;

/// Context for standard DA-session command execution.
pub struct DispatchCtx<'a, 'd> {
    pub command: &'static str,
    pub da: &'a mut DAXFlash<'d>,
    pub args: &'a [String],
    pub verify: bool,
    pub log_level: u8,
    pub app_config: &'a AppConfig,
}

/// Context for the raw BROM/Preloader phase (before DA upload).
pub struct PreDaCtx<'a, 'd> {
    pub da: &'a mut DAXFlash<'d>,
    pub args: &'a [String],
    pub is_brom: bool,
    pub context: &'a UsbContext,
}

type PreDaFn = fn(&mut PreDaCtx<'_, '_>) -> Result<bool, Box<dyn std::error::Error>>;
type PostDaFn = fn(&mut DispatchCtx<'_, '_>) -> Result<(), Box<dyn std::error::Error>>;
type DispatchFn = fn(&mut DispatchCtx<'_, '_>) -> Result<(), AppError>;

/// One registered command group and its phase-specific entry points.
pub struct CommandHandler {
    pub tokens: &'static [&'static str],
    pub pre_da: Option<PreDaFn>,
    pub post_da: Option<PostDaFn>,
    pub dispatch: Option<DispatchFn>,
}

const fn handler(
    tokens: &'static [&'static str],
    pre_da: Option<PreDaFn>,
    post_da: Option<PostDaFn>,
    dispatch: Option<DispatchFn>,
) -> CommandHandler {
    CommandHandler {
        tokens,
        pre_da,
        post_da,
        dispatch,
    }
}

/// The single source of truth for device command routing.
pub static HANDLERS: &[CommandHandler] = &[
    // === Pre-DA hooks (raw BROM/Preloader protocol required) ===
    handler(&["reboot"], Some(pre_reboot), None, Some(d_fs_ops)),
    handler(&["dumppreloader"], Some(pre_dump), None, Some(d_dump)),
    // === Post-handshake session commands (no dispatch_cmd wrapper) ===
    handler(&["adb"], None, Some(p_adb), Some(d_fs_ops)),
    handler(&["serve"], None, Some(p_serve), None),
    handler(&["multi"], None, Some(p_multi), None),
    handler(&["run"], None, Some(p_run), None),
    // === Standard DA-session commands ===
    handler(&["printgpt"], None, None, Some(d_printgpt)),
    handler(&["r", "rl"], None, None, Some(d_read)),
    handler(&["w", "wl", "e"], None, None, Some(d_write)),
    handler(
        &["unlock", "zyb", "xml", "frp", "rpmb", "genkey"],
        None,
        None,
        Some(d_security),
    ),
    handler(&["dumpbrom"], None, None, Some(d_dump)),
    handler(&["chain"], None, None, Some(d_chain)),
    handler(&["slot", "peek", "poke"], None, None, Some(d_fs_ops)),
    handler(&["fs_shell"], None, None, Some(d_fs_shell)),
    handler(&["patch"], None, None, Some(d_patch)),
    // Advisory intent layer: read-only, device-independent (shared with multi/script).
    handler(&["doctor"], None, None, Some(d_doctor)),
    handler(&["fix"], None, None, Some(d_fix)),
];

/// Look up a handler by canonical command name (aliases are normalized by caller).
pub fn lookup(cmd: &str) -> Option<&'static CommandHandler> {
    HANDLERS.iter().find(|h| h.tokens.contains(&cmd))
}

/// All tokens routed through the device dispatcher (used by coverage tests).
#[cfg(test)]
pub fn all_tokens() -> Vec<&'static str> {
    HANDLERS
        .iter()
        .filter(|h| h.dispatch.is_some())
        .flat_map(|h| h.tokens.iter().copied())
        .collect()
}

// ---------------------------------------------------------------------------
// Pre-DA hooks
// ---------------------------------------------------------------------------

fn pre_reboot(ctx: &mut PreDaCtx<'_, '_>) -> Result<bool, Box<dyn std::error::Error>> {
    // Only `--via preloader` must be intercepted before DA load (it depends on
    // the raw Preloader/BROM handshake pattern). Other reboot modes go through
    // the normal bypass → EMI → upload_da path and use DA SHUTDOWN to boot the
    // system instead of dropping back into download mode.
    let mut has_via_preloader = false;
    let args = ctx.args;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--via" => {
                if args.get(i + 1).is_some_and(|v| v == "preloader") {
                    has_via_preloader = true;
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    // If the device is already in DA mode the Pattern protocol is unavailable;
    // fall through so cmd_reboot uses the DA default path.
    if has_via_preloader && !ctx.da.daext {
        crate::cmd::io::cmd_reboot(ctx.da, args, ctx.is_brom, !ctx.is_brom)?;
        return Ok(true);
    }
    Ok(false)
}

fn pre_dump(ctx: &mut PreDaCtx<'_, '_>) -> Result<bool, Box<dyn std::error::Error>> {
    if !ctx.da.daext && ctx.is_brom {
        crate::cmd::dump::cmd_dumppreloader(ctx.da, Some(ctx.context))?;
        return Ok(true);
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// Post-handshake session commands
// ---------------------------------------------------------------------------

fn p_adb(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), Box<dyn std::error::Error>> {
    ctx.da.enable_adb_and_reboot()?;
    info!(
        "{}",
        "ADB enabled; device is rebooting into the system".green()
    );
    Ok(())
}

fn p_serve(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), Box<dyn std::error::Error>> {
    crate::cmd::serve::run_device_serve(ctx.da, ctx.app_config, ctx.log_level)
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })
}

fn p_multi(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), Box<dyn std::error::Error>> {
    crate::cmd::multi::cmd_multi(ctx.da, ctx.args, ctx.app_config, ctx.log_level)
}

fn p_run(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), Box<dyn std::error::Error>> {
    crate::cmd::script::cmd_run(ctx.da, ctx.args, ctx.app_config, ctx.log_level)
}

// ---------------------------------------------------------------------------
// DA-session dispatch adapters (thin wrappers over the existing modules)
// ---------------------------------------------------------------------------

fn d_printgpt(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), AppError> {
    super::dispatch::flash::dispatch_printgpt(ctx.da, ctx.log_level, ctx.app_config)
}
fn d_read(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), AppError> {
    super::dispatch::flash::dispatch_read(
        ctx.da,
        ctx.command,
        ctx.args,
        ctx.log_level,
        ctx.app_config,
    )
}
fn d_write(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), AppError> {
    super::dispatch::flash::dispatch_write(
        ctx.da,
        ctx.command,
        ctx.args,
        ctx.verify,
        ctx.log_level,
        ctx.app_config,
    )
}
fn d_security(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), AppError> {
    super::dispatch::security::dispatch_security(
        ctx.da,
        ctx.command,
        ctx.args,
        ctx.app_config,
        ctx.log_level,
    )
}
fn d_dump(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), AppError> {
    super::dispatch::dump::dispatch_dump(ctx.da, ctx.command, ctx.args)
}
fn d_chain(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), AppError> {
    super::dispatch::chain::dispatch_chain(ctx.da, ctx.args)
}
fn d_fs_ops(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), AppError> {
    super::dispatch::fs::dispatch_fs_ops(ctx.da, ctx.command, ctx.args)
}
fn d_fs_shell(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), AppError> {
    super::dispatch::fs::dispatch_fs_shell(ctx.da, ctx.args, ctx.app_config, ctx.log_level)
}
fn d_patch(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), AppError> {
    super::patch::cmd_patch_device(ctx.da, ctx.args, ctx.app_config, ctx.log_level)
        .map_err(|e| AppError::Protocol(e.to_string()))
}
fn d_doctor(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), AppError> {
    super::cmd_doctor(ctx.args, ctx.app_config.expert).map_err(AppError::Protocol)
}
fn d_fix(ctx: &mut DispatchCtx<'_, '_>) -> Result<(), AppError> {
    super::cmd_fix(ctx.args, ctx.app_config.expert).map_err(AppError::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_has_no_duplicate_tokens_and_covers_all_phases() {
        let mut seen = std::collections::HashSet::new();
        for h in HANDLERS {
            assert!(!h.tokens.is_empty());
            assert!(
                h.pre_da.is_some() || h.post_da.is_some() || h.dispatch.is_some(),
                "empty handler: {:?}",
                h.tokens
            );
            for t in h.tokens {
                assert!(seen.insert(*t), "duplicate token: {t}");
                assert_eq!(
                    crate::cmd::spec::canonicalize(t),
                    Some(*t),
                    "token `{t}` is not canonical"
                );
            }
        }
        assert!(lookup("r").is_some());
        assert!(lookup("serve").unwrap().post_da.is_some());
        assert!(lookup("reboot").unwrap().pre_da.is_some());
        assert!(lookup("printgpt").unwrap().dispatch.is_some());
    }
}
