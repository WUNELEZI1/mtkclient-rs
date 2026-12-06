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
            println!("{}", "═══ RPMB 密钥（32 字节）═══".cyan().bold());
            println!("  hex : {hex}");
            println!(
                "{}",
                "  ⚠ 密钥仅在本次生成，请立即保存（写入设备后无法再读出）".yellow()
            );
            println!(
                "{}",
                "  烧写流程: 参考 mtkclient rpmb key 写入（DA payload 编程）".dimmed()
            );
        }
        _ => unreachable!("dispatch_cmd routes only security commands here"),
    }
    Ok(())
}
