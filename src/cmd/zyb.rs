//! zyb subcommand handling (handle_zyb_command)
//!
//! Handles all sub-operations under `zyb <subcmd>` (seccfg / oem / vbmeta / erase_data / get_build_prop).

use crate::color::Colorize;
use log::info;

use crate::da::DAXFlash;

/// Handle the zyb subcommand
pub(crate) fn handle_zyb_command(
    da: &mut DAXFlash,
    args: &[String],
    app_config: &crate::system::config::AppConfig,
    log_level: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() {
        return Err("Usage: mtkclient zyb <subcmd> [args]".into());
    }

    let subcmd = args[0].as_str();
    let sub_args = &args[1..];

    match subcmd {
        "vbmeta" => {
            if sub_args.is_empty() {
                return Err("Usage: mtkclient zyb vbmeta <mode> (0/1/2/3)".into());
            }
            let mode = sub_args[0].parse::<u32>().map_err(|_| "Invalid mode")?;
            // Capability-driven path (slot-aware; abort when undecidable), same implementation as `--sim vbmeta`
            super::dispatch::run_op(
                da,
                &crate::ops::vbmeta::VbmetaOp { mode },
                app_config,
                log_level,
            )?;
        }
        "seccfg" => {
            if sub_args.is_empty() {
                return Err("Usage: mtkclient zyb seccfg unlock|lock|info [file]".into());
            }
            match sub_args[0].as_str() {
                "unlock" => {
                    super::dispatch::run_op(
                        da,
                        &crate::ops::seccfg::SeccfgOp {
                            action: crate::ops::seccfg::SeccfgAction::Unlock,
                        },
                        app_config,
                        log_level,
                    )?;
                    info!("{}", "Bootloader unlocked".green());
                }
                "lock" => {
                    super::dispatch::run_op(
                        da,
                        &crate::ops::seccfg::SeccfgOp {
                            action: crate::ops::seccfg::SeccfgAction::Lock,
                        },
                        app_config,
                        log_level,
                    )?;
                    info!("{}", "Bootloader locked".green());
                }
                "info" => {
                    match sub_args.get(1) {
                        // If a file is given, parse offline without connecting to the device
                        Some(path) => crate::security::seccfg::seccfg_info_file(path)?,
                        None => crate::security::seccfg::seccfg_info(da)
                            .map_err(|e| format!("seccfg analysis failed: {}", e))?,
                    }
                }
                _ => return Err("Usage: mtkclient zyb seccfg unlock|lock|info [file]".into()),
            }
        }
        "format" => {
            // Explicitly format the given partition as f2fs / ext4 (capability-driven, requires danger confirmation)
            if sub_args.len() < 2 {
                return Err("Usage: mtkclient zyb format <partition> <f2fs|ext4>".into());
            }
            let part = sub_args[0].clone();
            let fs = sub_args[1].clone();
            super::dispatch::run_op(
                da,
                &crate::ops::format::FormatOp { part, fs },
                app_config,
                log_level,
            )?;
        }
        "oem" => {
            if sub_args.is_empty() {
                return Err("Usage: mtkclient zyb oem unlock/lock".into());
            }
            match sub_args[0].as_str() {
                "unlock" => {
                    crate::security::frp::frp_unlock(da)
                        .map_err(|e| format!("FRP OEM unlock failed: {}", e))?;
                    info!("{}", "FRP OEM unlocked".green());
                }
                "lock" => {
                    crate::security::frp::frp_lock(da)
                        .map_err(|e| format!("FRP OEM lock failed: {}", e))?;
                    info!("{}", "FRP OEM locked".green());
                }
                _ => return Err("Usage: mtkclient zyb oem unlock/lock".into()),
            }
        }
        "get_build_prop" => {
            super::buildprop::cmd_buildprop(da, sub_args)?;
        }
        "erase_data" => {
            super::io::cmd_erase_data(da)?;
        }
        _ => return Err(format!("Unknown zyb subcommand: {}", subcmd).into()),
    }

    Ok(())
}
