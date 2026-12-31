//! Single-command execution entry (handle_command)
//!
//! Handles the initial handshake (preloader dump / Kamakiri2 bypass / EMI load / upload_da)
//! and DA command dispatch; it is the top-level entry called directly by main.rs.

use crate::color::Colorize;
use log::{debug, info, warn};

use crate::da::DAXFlash;
use crate::system::config::AppConfig;
use crate::usb::UsbContext;

/// Single-command execution entry
pub fn handle_command(
    da: &mut DAXFlash,
    app_config: &AppConfig,
    log_level: u8,
    _quiet_dump: bool,
    preloader_file: &str,
    _context: &UsbContext,
) -> Result<(), Box<dyn std::error::Error>> {
    let is_brom = !da.preloader.is_preloader_mode;
    let mut auto_dumped_file: Option<String> = None;

    let cmd = app_config.command.as_deref().unwrap_or("");

    // Precheck: validate the command before loading the DA, avoiding wasting time only to find it invalid
    super::validate_command(cmd, &app_config.cmd_args)?;

    // reboot command branching:
    //   - Only --via preloader must be intercepted before DA load (it depends on the raw Preloader/BROM handshake
    //     Pattern protocol: trigger the watchdog first, then handshake with Preloader to send the mode marker).
    //   - All other reboot modes (system/fastboot/recovery/fastbootd/meta) fall through,
    //     letting handle_command finish bypass→dump→EMI→upload_da, then reboot reliably into the system
    //     inside cmd_reboot via DA SHUTDOWN(bootmode=HOME_SCREEN).
    //
    // Why not use a bare watchdog as the system default: under a USB connection, an MTK bare watchdog hardware reset
    // drops back into Preloader/BROM download mode instead of booting the system (symptom: "log says reboot succeeded but device did not boot").
    // Only DA SHUTDOWN can cleanly make the device skip download mode and boot straight into the system, matching mtkclient.
    if cmd == "reboot" {
        let mut has_via_preloader = false;
        let args = &app_config.cmd_args;
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--via" => {
                    if let Some(v) = args.get(i + 1)
                        && v == "preloader"
                    {
                        has_via_preloader = true;
                    }
                    i += 2;
                }
                _ => i += 1,
            }
        }
        // --via preloader must run before DA load (depends on the raw handshake Pattern protocol).
        // But if the device is already in DA mode (daext=true, including DA reuse/fallback), the Pattern protocol is unavailable;
        // in that case do not intercept early and fall through to the DA path below (cmd_reboot falls back to the DA default reboot).
        if has_via_preloader && !da.daext {
            return super::io::cmd_reboot(da, args, is_brom, !is_brom);
        }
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

    // Skip preloader dump / bypass / EMI load when reusing a DA session (the DA is still running)
    if !da.daext && is_brom {
        if cmd == "dumppreloader" {
            super::dump::cmd_dumppreloader(da, Some(_context))?;
            return Ok(());
        }

        // 1. Get the target config to decide whether a bypass is needed. Use the
        // cached value from Preloader::init when present (mtkclient stores
        // target_config once) so a real device is not queried twice.
        let cached = da.preloader.target_config;
        let has_security = match cached
            .ok_or(())
            .or_else(|_| da.preloader.get_target_config())
        {
            Ok(cfg) => {
                info!("{}", cfg.format_info());
                if cfg.requires_auth() {
                    info!("Device has SLA/DAA authentication enabled");
                }
                cfg.needs_bypass()
            }
            Err(e) => {
                warn!("Failed to get target config: {}", e);
                warn!("Assuming bypass was already handled; continuing...");
                false
            }
        };

        // Optional device identity diagnostics (only at verbose log level so the
        // default connection flow keeps its original timing).
        if log_level >= 2 {
            for (label, result) in [
                ("ME_ID", da.preloader.get_me_id()),
                ("SOC_ID", da.preloader.get_soc_id()),
            ] {
                match result {
                    Ok(bytes) if !bytes.is_empty() => {
                        let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
                        info!("{label}: {hex}");
                    }
                    Ok(_) => debug!("{label}: empty response"),
                    Err(e) => debug!("{label} query unavailable: {e}"),
                }
            }
        }

        // Automatic preloader extraction (without --preloader) relies on read32(0xD1) to read the preloader from RAM.
        // MTK BROM's SRAM read restriction is unrelated to the SBC/SLA/DAA security flags: even with 0x0 unprotected,
        // read32 may still be rejected by BROM (observed: `--mode brom printgpt` auto-extraction reports
        // "read32 cannot access this memory region"), so Kamakiri2 must first lift the memory read restriction.
        // bypass_security re-handshakes after injecting the patcher and restores BROM state without polluting the later DA upload,
        // so bypass is forced only in the narrow "auto-extract" case; the general DA load path is unaffected.
        let auto_extract = preloader_file.is_empty();
        let needs_bypass = has_security || auto_extract;

        if needs_bypass {
            if auto_extract && !has_security {
                info!(
                    "No --preloader specified; automatic extraction required. Although the device is unprotected (0x0), read32 is still restricted by BROM; running Kamakiri2 first to unlock memory reads"
                );
            } else if has_security {
                info!("Device has security protection; executing Kamakiri2 bypass...");
            }
            da.preloader
                .bypass_security(_context)
                .map_err(|e| format!("bypass_security failed: {}", e))?;
        } else {
            info!(
                "Device has no security protection (SBC/SLA/DAA/MemRead all off) and --preloader was given; skipping Kamakiri2 and entering DA mode directly"
            );
        }

        // 2. If no preloader file is given, automatically extract the preloader from RAM (non-destructive read32).
        //    The auto_extract case above already forced Kamakiri2 in a narrow scope, so post-bypass read32 can
        //    read the preloader normally; if device memory is still unreadable (very rare, e.g. incompatible patcher), give clear guidance
        //    telling the user to use dumppreloader or --preloader.
        if preloader_file.is_empty() {
            info!("No --preloader specified; extracting preloader from RAM automatically...");
            match da.preloader.dump_preloader_via_brom_read() {
                Ok((data, filename)) => {
                    auto_dumped_file = Some(filename.clone());
                    info!(
                        "Preloader auto-extracted: {} ({} bytes)",
                        filename,
                        data.len()
                    );
                }
                Err(e) => {
                    return Err(format!(
                        "Failed to auto-extract preloader: {}.\n\
                         Run 'dumppreloader' manually to obtain the file,\n\
                         or specify it with --preloader <file>.\n\
                         Tip: preloader files are usually in the firmware package's 'images' directory,\n\
                         with names like preloader_*.bin.",
                        e
                    )
                    .into());
                }
            }
        }
    }

    // In preloader mode DRAM is already initialized by the preloader, so EMI data is optional
    let effective_preloader = if !preloader_file.is_empty() {
        Some(preloader_file.to_string())
    } else {
        auto_dumped_file.clone()
    };

    if let Some(ref f) = effective_preloader {
        info!("Loading EMI data: {}", f);
        if let Err(e) = da.load_preloader_emi(f) {
            return Err(format!("EMI load failed: {}", e).into());
        }
        da.preloader_path = Some(f.clone());
    } else if da.preloader.is_preloader_mode {
        debug!("Preloader mode: skipping EMI load (DRAM is already initialized by the preloader)");
    } else {
        return Err("No preloader file found and auto-extraction failed".into());
    }

    // DA session reuse: use it directly without heartbeat verification.
    // Flash-tool logs confirm the DA state machine is intact after USB reopen; a direct devctrl query suffices.
    // Heartbeat verification may time out right after USB reopen and be misjudged, triggering a destructive reconnect/fallback.
    if da.daext {
        if has_active_read_resume {
            debug!("[DA_SESSION] active read resume detected; continuing the data stream directly");
        } else if has_active_write_resume {
            // Write resume: the USB connection has just reopened; drain residue + re-sync the DA state machine
            debug!(
                "[DA_SESSION] write-resume state detected; re-synchronizing DA communication..."
            );
            da.preloader.device.drain_pipes();
            // Send xflash_sync to re-sync (a write cancel may leave the DA waiting for an unfinished write-packet response)
            match da.xflash_sync() {
                Ok(_) => debug!("[DA_SESSION] DA synchronized; write may continue"),
                Err(e) => {
                    warn!(
                        "[DA_SESSION] DA sync failed: {}; draining and continuing",
                        e
                    );
                    da.preloader.device.drain_pipes();
                }
            }
        } else {
            debug!("Reusing DA session; executing command directly");
        }
    } else {
        da.upload_da()
            .map_err(|e| format!("DA load failed: {}", e))?;
    }

    if log_level >= 2 {
        if let Some(data) = da.get_emi_data() {
            let _ = std::fs::write(crate::system::paths::get_tmp_path("emi_debug.bin"), data);
        }
        if let Some(data) = da.get_extensions_data() {
            let _ = std::fs::write(
                crate::system::paths::get_tmp_path("extensions_debug.bin"),
                &data,
            );
        }
    }

    let args = &app_config.cmd_args;
    let verify = app_config.verify;

    // multi and adb both run after the DA session is established and do not go through execute_single_command
    if cmd == "adb" {
        da.enable_adb_and_reboot()?;
        info!(
            "{}",
            "ADB enabled; device is rebooting into the system".green()
        );
        return Ok(());
    }

    if cmd == "serve" {
        super::serve::run_device_serve(da, app_config, log_level)
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        return Ok(());
    }

    if cmd == "multi" {
        super::multi::cmd_multi(da, args, app_config, log_level)?;
        return Ok(());
    }

    if cmd == "run" {
        super::script::cmd_run(da, args, app_config, log_level)?;
        return Ok(());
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
