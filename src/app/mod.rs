//! Application bootstrap helpers extracted from `main.rs`.
//!
//! Keeps `main.rs` thin: only the crate-level lint attributes, module
//! declarations and `fn main()` remain there. These helpers are private to
//! the binary crate, so `pub(crate)` visibility is sufficient.

pub(crate) mod avb;
pub(crate) mod log_ring;
pub(crate) mod logger;
pub(crate) mod platform;

pub(crate) use avb::cmd_avb_offline;
#[cfg(not(target_os = "android"))]
pub(crate) use logger::TeeLogger;
pub(crate) use logger::TerminalLogger;
#[cfg(target_os = "android")]
pub(crate) use logger::LogcatLogger;
#[cfg(target_os = "windows")]
pub(crate) use platform::check_windows_version;

#[cfg(target_os = "windows")]
pub(crate) use platform::{SetConsoleCP, SetConsoleOutputCP};
