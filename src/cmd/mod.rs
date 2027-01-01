//! User command entry points.
//!
//! Submodules:
//! - `cli`            — CLI argument struct + defaults
//! - `argparse`       — zero-dependency argument parser (replaces clap)
//! - `dump`           — image extraction such as dumppreloader
//! - `io`             — IO commands such as r/w/e/reboot/slot
//! - `partition_table` — partition table commands such as printgpt / rl / wl
//! - `handle`         — single-command entry handle_command (handshake + dispatch)
//! - `dispatch`       — unified dispatch via dispatch_cmd / execute_single_command
//! - `zyb`            — zyb subcommand handling via handle_zyb_command
//!
//! Top-level entry points:
//! - `print_help`       — print help information
//! - `handle_command`   — single-command entry (dump/bypass + DA commands)

pub mod argparse;
pub mod bootimg;
pub mod buildprop;
pub mod capabilities;
pub mod cli;
pub mod cryptinfo;
pub mod detect;
/// Offline differential-flash index tooling.
pub mod diff;
/// Beginner-facing intent layer: `doctor` (read-only report) and `fix` (advisory recipes).
pub mod doctor;
pub mod dump;
pub mod exploit;
pub mod genkey;
pub mod guide;
pub mod heapb8;
pub mod imgcheck;
pub mod inspect;
/// Experimental patch commands (boot magisk / lk unlock).
pub mod patch;
pub mod proinfo;
// Removed: fastboot is now a separate binary, fastboot-rs
pub mod devdb;
pub mod diagpack;
pub mod io;
pub mod multi;
pub mod partition_table;
pub mod plan;
/// Offline pre-flash health check report.
pub mod preflight;
pub mod preloader_boot_mode;
pub mod rpmb;
pub mod script;
pub mod serial;
pub mod serve;
#[cfg(feature = "vdev")]
pub mod sim;
pub mod snapshot;
/// Command name/alias/group registry (single source of truth for CLI metadata).
pub mod spec;
pub mod strategy;
pub mod twin;
pub mod xml;
/// Built-in ZPD (Zuoyebang learning-device) profiles.
pub mod zpd;

// Heavy entry functions live in submodules to keep this file under 500 lines
mod dispatch;
mod handle;
pub(crate) mod handler;
mod zyb;

// Helper modules split out of the top level
mod help;
mod resume;
mod validate;

// Re-export pub items moved from submodules so `crate::cmd::<name>` paths stay stable
pub use dispatch::{dispatch_cmd, execute_single_command};
pub use doctor::{cmd_doctor, cmd_fix};
pub use handle::handle_command;
pub use help::{
    cmd_commands_expert as print_commands_expert, print_group_help_expert, print_help,
    print_help_all,
};
#[cfg(test)]
pub use resume::pending_read_resume_in_dir;
pub use resume::{is_transport_error, pending_read_resume_cwd};
// PendingRead is public; keep the top-level `crate::cmd::PendingRead` path
#[allow(unused_imports)]
pub use resume::PendingRead;
pub(crate) use resume::{active_read_resume_exists, active_write_resume_exists};
pub(crate) use validate::validate_command;
pub(crate) use xml::handle_xml_command;
pub(crate) use zyb::handle_zyb_command;

#[cfg(test)]
mod tests;
