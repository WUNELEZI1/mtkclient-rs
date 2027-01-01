//! Staged process startup pipeline (library entry point for the CLI).
//!
//! 1. [`bootstrap`] — argv/profile expansion, platform checks, banner, early exits;
//! 2. [`config`] — CLI parsing, AppConfig, logging, worker pool;
//! 3. [`dispatch`] — offline / simulation commands (no USB/DA handshake);
//! 4. [`device`] — real device connect, command execution, telemetry.
//!
//! `main.rs` calls [`run`]; embedders can call it directly or link the library
//! API (`capabilities_manifest`, `output`, `planning`, `serve`) instead.

mod banner;
mod bootstrap;
mod config;
mod device;
mod dispatch;
mod json_wrap;
mod offline_dispatch;
mod trace_guard;

use crate::output::exit::ToolError;

/// Run the CLI with the process environment.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Config defaults are expanded into root flags before anything else, so
    // `--language` / `--json` coming from the profile participate in language
    // selection and machine-output detection exactly like CLI flags.
    let mut raw_argv: Vec<String> = std::env::args().collect();
    if let Err(e) = crate::system::profile::inject_defaults(&mut raw_argv) {
        crate::output::emit::fatal_err("cli", &ToolError::usage(e), &raw_argv);
    }
    let print_config = raw_argv.iter().skip(1).any(|a| a == "--print-config");
    if print_config {
        raw_argv.retain(|a| a != "--print-config");
    }
    let machine_mode = raw_argv
        .iter()
        .skip(1)
        .any(|a| matches!(a.as_str(), "--capabilities" | "serve" | "mcp" | "jsonrpc"));
    let json_mode = crate::output::OutputFormat::requested_json(&raw_argv) || machine_mode;
    if json_mode
        || raw_argv.iter().skip(1).any(|a| a == "--no-color")
        || std::env::var("MTK_NO_COLOR")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    {
        crate::style::disable_colors();
    }
    match run_inner(raw_argv.clone(), json_mode, print_config) {
        Ok(()) => Ok(()),
        Err(e) => {
            crate::output::emit::fatal_err(&json_wrap::active_command(), e.as_ref(), &raw_argv)
        }
    }
}

fn run_inner(
    argv: Vec<String>,
    json_mode: bool,
    print_config: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(argv) = bootstrap::prepare(argv, json_mode) else {
        return Ok(());
    };
    let Some(setup) = config::setup(argv, print_config)? else {
        return Ok(());
    };
    json_wrap::set_active_command(&setup.cmd);
    if dispatch::run(&setup, json_mode)? {
        return Ok(());
    }
    device::run(&setup, json_mode)
}
