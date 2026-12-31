//! Capability-driven op execution shared by the device command families.

use crate::da::DAXFlash;
use crate::system::config::AppConfig;

use super::state::{mode_label, real_device_state};

/// Execute an op through the capability-driven path (on real hardware).
///
/// Uses the same chain as `printgpt`: RealSession (DA already uploaded by the initial handshake) → Executor →
/// Orchestrator decisions → step execution + capability checks. Confirmation comes from `--yes` (auto-approve) or interactive y/N.
pub(crate) fn run_op<O: crate::ops::Op>(
    da: &mut DAXFlash,
    op: &O,
    app_config: &AppConfig,
    log_level: u8,
) -> Result<(), crate::error::AppError> {
    let state = real_device_state(da);
    let mode = crate::core::plan::Mode::parse(mode_label(app_config))
        .unwrap_or(crate::core::plan::Mode::Auto);
    let mut session = crate::session::RealSession::new(da, state, true);
    crate::exec::Executor::new(mode)
        .with_assume_yes(app_config.assume_yes)
        .with_interactive(app_config.interactive)
        .execute(op, &mut session, true, log_level)?;
    Ok(())
}
