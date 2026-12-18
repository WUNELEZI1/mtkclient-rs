//! Device-control and filesystem-shell dispatch:
//! reboot / slot / adb / peek / poke and fs_shell.

use log::info;

use crate::color::Colorize;
use crate::da::DAXFlash;
use crate::system::config::AppConfig;

use super::run::run_op;
use crate::cmd::io;

pub(super) fn dispatch_fs_ops(
    da: &mut DAXFlash,
    cmd: &str,
    args: &[String],
) -> Result<(), crate::error::AppError> {
    match cmd {
        "reboot" => {
            io::cmd_reboot(
                da,
                args,
                !da.preloader.is_preloader_mode,
                da.preloader.is_preloader_mode,
            )?;
        }
        "slot" => {
            io::cmd_slot(da, args)?;
        }
        "adb" => {
            da.enable_adb_and_reboot()
                .map_err(|e| crate::error::AppError::Usb(e.to_string()))?;
            info!("{}", crate::i18n::t("adb_rebooting").green());
        }
        "peek" => {
            io::cmd_peek(da, args)?;
        }
        "poke" => {
            io::cmd_poke(da, args)?;
        }
        other => {
            return Err(crate::error::AppError::Protocol(format!(
                "unexpected fs subcommand '{other}'"
            )));
        }
    }
    Ok(())
}

pub(super) fn dispatch_fs_shell(
    da: &mut DAXFlash,
    args: &[String],
    app_config: &AppConfig,
    log_level: u8,
) -> Result<(), crate::error::AppError> {
    // Extended mode: fs_shell boot [file] / fs_shell proinfo [file]
    // —— besides super, also supports boot ramdisk (cpio) and proinfo NV browsing
    if let Some(mode) = args.first().map(|s| s.as_str()) {
        // Gate-1 decrypted browsing (--key): delegate to the device-free shared
        // entry point so parsing lives in exactly one place. The main() path
        // already intercepts this before USB init; this arm covers callers that
        // reach dispatch directly.
        if mode == "userdata" {
            let key_hex = args
                .iter()
                .position(|a| a == "--key")
                .and_then(|p| args.get(p + 1));
            if key_hex.is_some() {
                let outcome = crate::ops::fsshell::cmd_fs_shell_decrypt(args)
                    .map_err(crate::error::AppError::Protocol)?;
                info!("{}", outcome.summary);
                return Ok(());
            }
        }

        // Non-interactive actions: fs_shell boot ls|cat|info / fs_shell proinfo show
        let action = match args.get(1).map(|s| s.as_str()) {
            Some("ls") => Some(crate::ops::fsshell::FsAction::List(
                args.get(2).cloned().unwrap_or_default(),
            )),
            Some("cat") => Some(crate::ops::fsshell::FsAction::Cat(
                args.get(2).cloned().unwrap_or_default(),
            )),
            Some("info") => Some(crate::ops::fsshell::FsAction::Info),
            Some("show") => Some(crate::ops::fsshell::FsAction::Show),
            _ => None,
        };
        if let (Some(target), Some(action)) = (
            match mode {
                "boot" => Some(crate::ops::fsshell::FsTarget::Boot),
                "proinfo" => Some(crate::ops::fsshell::FsTarget::Proinfo),
                "userdata" => Some(crate::ops::fsshell::FsTarget::Userdata),
                _ => None,
            },
            action,
        ) {
            // Third form: fs_shell <target> <action> [file]
            // For info/show actions the optional file sits at args[2]; accept
            // any token as a path for userdata images (they may have no extension).
            let file = args.get(2).and_then(|a| {
                let is_image = a.ends_with(".img") || a.ends_with(".bin");
                if is_image || (mode == "userdata" && !a.is_empty()) {
                    Some(a.clone())
                } else {
                    None
                }
            });
            run_op(
                da,
                &crate::ops::fsshell::FsShellOp {
                    target,
                    file,
                    action,
                    metadata_key: None,
                },
                app_config,
                log_level,
            )?;
            return Ok(());
        }
        if mode == "boot" || mode == "proinfo" {
            io::cmd_imgshell(da, mode, &args[1..])?;
            return Ok(());
        }
    }
    // Default: read the GPT to get the super partition address
    da.read_gpt().map_err(|e| {
        crate::error::AppError::Protocol(crate::i18n::tr("read_gpt_failed", &[&e.to_string()]))
    })?;
    let gpt_data = da.last_gpt_data.as_ref().ok_or_else(|| {
        crate::error::AppError::Protocol(crate::i18n::t("gpt_unavailable").into())
    })?;
    let gpt_info = crate::partition::gpt::GptInfo::parse(gpt_data).map_err(|e| {
        crate::error::AppError::Parse(crate::i18n::tr("parse_gpt_failed", &[&e.to_string()]))
    })?;

    let super_entry = gpt_info
        .find_partition("super")
        .or_else(|| gpt_info.find_partition("super_b"))
        .ok_or_else(|| {
            crate::error::AppError::Protocol(crate::i18n::t("no_super_in_gpt").into())
        })?;
    let super_addr = super_entry.start_addr;

    info!("super partition address: 0x{:08X}", super_addr);

    // Build the read_fn closure
    let da_ref = &mut *da;
    let mut read_fn = |offset: u64, len: u64| -> Result<Vec<u8>, String> {
        da_ref.readflash_data_ex(super_addr + offset, len, 8)
    };

    crate::partition::explorer::run_explorer(&mut read_fn)?;
    Ok(())
}
