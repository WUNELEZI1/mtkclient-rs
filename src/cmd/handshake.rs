//! Real-device DA session establishment.
//!
//! BROM security bypass, preloader extraction / EMI loading, and DA upload or
//! resume synchronization. Extracted from `handle_command` so the top-level
//! entry reads as a clear pipeline:
//! `validate → pre_da hook → establish_da → post_da hook → dispatch`.

use log::{debug, info, warn};

use crate::da::DAXFlash;
use crate::usb::UsbContext;

/// Establish (or re-synchronize) the DA session.
#[allow(clippy::too_many_arguments)]
pub(super) fn establish_da(
    da: &mut DAXFlash,
    log_level: u8,
    is_brom: bool,
    preloader_file: &str,
    has_active_read_resume: bool,
    has_active_write_resume: bool,
    context: &UsbContext,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut auto_dumped_file: Option<String> = None;
    // Skip preloader dump / bypass / EMI load when reusing a DA session (the DA is still running)
    if !da.daext && is_brom {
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
                .bypass_security(context)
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

    Ok(())
}
