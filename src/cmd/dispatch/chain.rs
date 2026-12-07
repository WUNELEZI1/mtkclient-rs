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
    // Build capabilities from the *live* DA session: carbonara applicability is
    // probed from the real DA1 bytes instead of being hard-coded `true`.
    let hw_code = da.preloader.chip.as_ref().map(|c| c.hw_code).unwrap_or(0);
    let chip_name = da.preloader.chip.as_ref().map(|c| c.name.to_string());
    let da1: &[u8] = da.da_file_data.as_deref().unwrap_or(&da.da2_data);
    let caps = crate::exploit::chain::DeviceCapabilities::from_da_session(
        hw_code,
        chip_name,
        da1,
        &da.da2_data,
        da.preloader.is_preloader_mode,
    );
    let steps = crate::exploit::chain::plan(goal, &caps);
    crate::exploit::chain::log_plan(&steps, goal, &caps);
    Ok(())
}
