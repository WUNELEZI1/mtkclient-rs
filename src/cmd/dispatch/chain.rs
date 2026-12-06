//! Exploit-chain planning dispatch: chain (read-only, never executes the chain).

use crate::da::DAXFlash;

pub(super) fn dispatch_chain(
    da: &mut DAXFlash,
    args: &[String],
) -> Result<(), crate::error::AppError> {
    // Smart exploit-chain planning: probe device state and print the recommended chain (read-only, not executed)
    let goal = match args.first().map(|s| s.as_str()) {
        Some("read") | Some("printgpt") => crate::exploit::chain::Goal::ReadInfo,
        Some("rp") => crate::exploit::chain::Goal::ReadPartition,
        Some("write") | Some("unlock") | Some("erase") => crate::exploit::chain::Goal::Write,
        Some("peek") | Some("poke") => crate::exploit::chain::Goal::MemoryAccess,
        Some("dump") | Some("dumppreloader") => crate::exploit::chain::Goal::DumpPreloader,
        _ => crate::exploit::chain::Goal::Write,
    };
    let caps = crate::exploit::chain::DeviceCapabilities {
        hw_code: da.preloader.chip.as_ref().map(|c| c.hw_code).unwrap_or(0),
        chip_name: da.preloader.chip.as_ref().map(|c| c.name.to_string()),
        // SLA/DAA state: flags probed during the BROM stage (an exploit chain is needed when security is enabled).
        // The chain command runs inside a DA session, so report conservative values (already bypassed).
        security_enabled: false,
        da_loaded: true, // the chain command runs inside a DA session
        preloader_available: false,
        carbonara_applicable: true,
        preloader_mode: da.preloader.is_preloader_mode,
    };
    let steps = crate::exploit::chain::plan(goal, &caps);
    crate::exploit::chain::log_plan(&steps, goal, &caps);
    Ok(())
}
