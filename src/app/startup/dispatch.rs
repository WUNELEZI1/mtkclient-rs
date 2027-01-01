//! Stage 3: offline / simulation command dispatch (no USB/DA handshake).
//!
//! Returns `Ok(true)` when the command was handled here, `Ok(false)` when the
//! real device path must be used.

use crate::color::Colorize;

use super::config::Setup;
use super::{json_wrap, offline_dispatch};

/// Try all offline paths; report whether the command has been handled.
pub fn run(setup: &Setup, json_mode: bool) -> Result<bool, Box<dyn std::error::Error>> {
    let Setup {
        cli,
        app_config,
        cmd,
        ..
    } = setup;
    // Startup self-heal discovery is advisory only: list unfinished breakpoints
    // and show the exact re-run hint; never resumes by itself.
    if !cli.quiet {
        let hints = crate::ops::self_heal::scan_all_resume_cwd();
        if !hints.is_empty() {
            eprintln!(
                "{}",
                "Unfinished checkpoint detected (resumable):"
                    .yellow()
                    .bold()
            );
            for h in &hints {
                eprintln!("{}", crate::ops::self_heal::format_resume_hint(h).dimmed());
            }
        }
    }

    json_wrap::set_active_command(cmd);

    // Offline commands: no USB/DA handshake (see app/offline_dispatch.rs).
    if json_wrap::needs_wrap(cmd, json_mode) {
        let (outcome, captured) = crate::serve::capture::with_stdout_capture(|| {
            offline_dispatch::try_offline(cmd, app_config)
        });
        if let Some(res) = outcome {
            json_wrap::finish_result(cmd, &res, &captured);
            return res.map(|_| true);
        }
    } else if let Some(outcome) = offline_dispatch::try_offline(cmd, app_config) {
        return outcome.map(|_| true);
    }

    // Offline simulation (--sim / --port mock://...): no USB, goes through Executor → Orchestrator
    #[cfg(feature = "vdev")]
    if let Some(spec) = cli.sim.clone() {
        if json_wrap::needs_wrap(cmd, json_mode) {
            return json_wrap::with_wrap(cmd, true, || {
                crate::cmd::sim::run_sim(app_config, &spec, cli.log_level)
            })
            .map(|_| true);
        }
        if let Err(e) = crate::cmd::sim::run_sim(app_config, &spec, cli.log_level) {
            eprintln!();
            eprintln!("{}", format!("[sim] failed: {}", e).red().bold());
            std::process::exit(1);
        }
        return Ok(true);
    }

    Ok(false)
}
