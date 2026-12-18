//! Security-family dispatch: unlock / zyb / xml / frp / rpmb / genkey.

use crate::color::Colorize;
use crate::da::DAXFlash;
use crate::system::config::AppConfig;

use super::run::run_op;
use crate::cmd::{handle_xml_command, handle_zyb_command, rpmb};

pub(super) fn dispatch_security(
    da: &mut DAXFlash,
    cmd: &str,
    args: &[String],
    app_config: &AppConfig,
    log_level: u8,
) -> Result<(), crate::error::AppError> {
    match cmd {
        "unlock" => {
            // One-shot unlock: seccfg unlock + disable vbmeta verification (single op, planned once)
            run_op(da, &crate::ops::unlock::UnlockOp, app_config, log_level)?;
        }
        "zyb" => {
            handle_zyb_command(da, args, app_config, log_level)?;
        }
        "xml" => {
            handle_xml_command(da, args)?;
        }
        "frp" => {
            crate::security::frp::frp_unlock(da)
                .map_err(|e| crate::error::AppError::Security(e.to_string()))?;
        }
        "rpmb" => {
            rpmb::cmd_rpmb(da, args)?;
        }
        "genkey" => {
            // RPMB key generation (following mtkclient): a 32-byte random key.
            // Once generated it can be written to the device via the mtkclient-family rpmb flow.
            // Reuse the rpmb module implementation (reading /dev/urandom must use read_exact;
            // std::fs::read loops forever until OOM because the char device never returns EOF)
            let key = crate::da::xflash::protocol::rpmb::generate_key();
            let hex: String = key.iter().map(|b| format!("{b:02X}")).collect();
            println!("{}", "═══ RPMB key (32 bytes) ═══".cyan().bold());
            println!("  hex : {hex}");
            println!(
                "{}",
                "  Warning: key is generated only once; save it now (it cannot be read back after being written to the device)".yellow()
            );
            println!(
                "{}",
                "  Flashing flow: see mtkclient rpmb key write (DA payload programming)".dimmed()
            );
        }
        other => {
            return Err(crate::error::AppError::Protocol(format!(
                "unexpected security subcommand '{other}'"
            )));
        }
    }
    Ok(())
}
