//! `mtkclient-rs` — MediaTek BROM/Preloader/DA toolkit as an embeddable library.
//!
//! External toolboxes can link against this crate instead of scraping the CLI:
//!
//! ```rust
//! let manifest = mtkclient_rs::capabilities_manifest();
//! assert!(manifest.contains("\"schema_version\":1"));
//! ```
//!
//! The CLI binary (`mtkclient-rs`) is a thin wrapper over [`startup::run`].
//! Optional emulator support (`vdev` feature, default on) exposes the in-repo
//! `mtkvdev` device simulator for offline tests and OS-level virtual devices.

extern crate self as log;
pub use logging::{
    __log, LOGGER_ENABLED, Level, LevelFilter, Log, Metadata, Record, SetLoggerError,
    level_enabled, max_level, set_boxed_logger, set_max_level,
};

#[cfg_attr(not(feature = "vdev"), allow(dead_code))]
mod app;
mod auth;
mod cancel;
mod cases;
mod cli_opts;
mod cmd;
mod color;
mod confirm;
mod connection;
mod core;
mod crypto;
mod da;
mod dynpart;
mod error;
#[cfg_attr(not(feature = "vdev"), allow(dead_code))]
mod exec;
mod exploit;
mod format;
mod fskit;
mod i18n;
mod jsonparse;
mod logging;
mod ops;
pub mod output;
mod partition;
mod planning;
mod preloader;
mod progress;
mod progress_event;
mod recipe;
mod remote;
mod resume;
mod security;
mod serve;
mod session;
mod slot;
/// Application startup pipeline (library entry point for the CLI and embedders).
#[path = "app/startup/mod.rs"]
pub mod startup;
pub mod style;
mod system;
mod telemetry;
mod trace;
#[cfg_attr(not(feature = "vdev"), allow(dead_code, unused_imports))]
mod transport;
mod usb;
mod util;

/// Machine-readable capability manifest (commands, flags, env, error/exit codes).
pub fn capabilities_manifest() -> String {
    cmd::capabilities::manifest_json()
}

pub use jsonparse::parse as parse_json;
/// Stable toolbox-facing re-exports.
pub use output::exit::{FailureInfo, classify as classify_error};
pub use output::{Envelope, Json, OutputFormat, emit};
pub use util::crc32;

/// Streaming offline diff/apply API (used by `twin` and by embedders).
pub use planning::twin::{
    FileDiff, Span, apply_files as twin_apply_files, diff_files as twin_diff_files,
};

#[cfg(feature = "vdev")]
pub use mtkvdev as emulator;
