//! Single-command execution entry (handle_command)
//!
//! Handles the initial handshake (preloader dump / Kamakiri2 bypass / EMI load / upload_da)
//! and DA command dispatch; it is the top-level entry called directly by main.rs.

use log::{debug, warn};

use crate::da::DAXFlash;
use crate::system::config::AppConfig;

use super::handler::{self, DispatchCtx, PreDaCtx};
use crate::usb::UsbContext;

/// Single-command execution entry
#[path = "handshake.rs"]
mod handshake;

pub fn handle_command(
    da: &mut DAXFlash,
    app_config: &AppConfig,
    log_level: u8,
    _quiet_dump: bool,
    preloader_file: &str,
    _context: &UsbContext,
) -> Result<(), Box<dyn std::error::Error>> {
    let is_brom = !da.preloader.is_preloader_mode;

    let cmd = app_config.command.as_deref().unwrap_or("");

    // Precheck: validate the command before loading the DA, avoiding wasting time only to find it invalid
    super::validate_command(cmd, &app_config.cmd_args)?;

    // Pre-DA hooks from the command registry: commands that need the raw
    // BROM/Preloader link (e.g. `reboot --via preloader`, `dumppreloader`)
    // run before bypass/EMI/DA upload and return `Ok(true)` when fully handled.
    let canonical = crate::cmd::spec::lookup(cmd).map(|s| s.name);
    let entry = canonical.and_then(handler::lookup);
    if let Some(pre) = entry.and_then(|h| h.pre_da)
        && pre(&mut PreDaCtx {
            da,
            args: &app_config.cmd_args,
            is_brom,
            context: _context,
        })?
    {
        return Ok(());
    }

    let has_active_read_resume =
        cmd == "r" && super::active_read_resume_exists(&app_config.cmd_args);
    let has_active_write_resume =
        cmd == "w" && super::active_write_resume_exists(&app_config.cmd_args);

    // Write resume: the DA is still running in DRAM, but the USB state may be inconsistent (a prior cancel left endpoint residue).
    // Keep the DA session (do not reset), but re-sync later in handle_command via drain + xflash_sync.
    // Do not reset_session() + reload the DA: the device is already in DA mode, so the BROM handshake would fail.
    if has_active_write_resume {
        debug!(
            "[DA_SESSION] write resume detected; keeping DA session and re-synchronizing USB communication"
        );
    }

    handshake::establish_da(
        da,
        log_level,
        is_brom,
        preloader_file,
        has_active_read_resume,
        has_active_write_resume,
        _context,
    )?;

    let args = &app_config.cmd_args;
    let verify = app_config.verify;

    // Post-handshake session commands (interactive loops, session servers,
    // batch runners) are routed by the same registry as `dispatch_cmd`.
    if let Some(post) = entry.and_then(|h| h.post_da) {
        return post(&mut DispatchCtx {
            command: canonical.unwrap_or(""),
            da,
            args,
            verify,
            log_level,
            app_config,
        });
    }

    super::execute_single_command(da, cmd, args, verify, log_level, app_config).map_err(|e| {
        // Session reset policy (key fix): reset the session only when the DA/USB transport layer is truly broken.
        //
        // The old logic used string prefixes ("unknown command"/"usage:") to detect "non-communication errors", but once wrapped by AppError
        // Display adds prefixes like "protocol error:"/"USB error:", so starts_with checks completely fail,
        // causing almost all command-level errors (bad args, partition not found, file error, parse error, security error) to be misjudged
        // as DA communication errors and reset the session — unnecessary, forcing a re-handshake/Bypass next time and wasting time.
        //
        // New logic: keep the session by default; reset only when the error is truly a transport-layer failure (USB disconnect, DA timeout, endpoint error, etc.).
        // Criteria: ① user cancel (Ctrl+C) → keep; ② AppError::Usb (real transport failure) → reset;
        // ③ other AppError (Protocol/Security/Parse/Io) and business errors → keep, reset only if the message contains transport keywords.
        let err_str = e.to_string();
        let is_user_cancel = crate::cancel::requested() || crate::cancel::force_requested();
        let is_transport_error = super::is_transport_error(&*e);
        if is_transport_error && !is_user_cancel {
            warn!(
                "[DA_SESSION] DA communication error; resetting session state: {}",
                err_str
            );
            crate::connection::reset_session();
            // Clean up any leftover read resume file to avoid an infinite loop on the next startup
            // Note: the write resume file is not cleaned here; keep it for checkpoint resume
            if cmd == "r"
                && let Some(output) = app_config.cmd_args.get(1)
            {
                let resume_path = crate::resume::read_resume_path(output);
                let _ = std::fs::remove_file(&resume_path);
            }
        } else if !is_user_cancel {
            // Non-transport error: the DA session itself is healthy; only log, do not reset
            debug!(
                "[DA_SESSION] non-transport error; keeping DA session (no reset): {}",
                err_str
            );
        }
        e
    })?;

    Ok(())
}
