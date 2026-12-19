// Self-alias so the whole codebase can keep `use log::{info, ...}` and
// `log::LevelFilter` unchanged — `log` now resolves to our in-crate facade
// (src/logging.rs) instead of the external crate.
extern crate self as log;
pub use logging::{
    __log, LOGGER_ENABLED, Level, LevelFilter, Log, Metadata, Record, SetLoggerError,
    level_enabled, max_level, set_boxed_logger, set_max_level,
};
// The log macros are #[macro_export]-ed at the crate root, so no `use log::{...}`
// is needed here (and adding one would collide with the exports).

mod app;
mod cancel;
mod cmd;
mod color;
mod compress;
// Note: this was once mistakenly written as `#[path = "connection/mod.rs"] mod confirm;`,
// making `crate::confirm` actually point to the connection module while src/confirm/mod.rs was never compiled
// (effectively disabling the danger-operation confirmer). The two modules must be declared independently.
mod confirm;
mod connection;
mod core;
mod crypto;
mod da;
mod dynpart;
mod error;
mod exec;
mod exploit;
mod format;
mod fs;
mod fskit;
mod i18n;
mod logging;
mod ops;
mod partition;
mod planning;
mod preloader;
mod progress;
mod resume;
mod security;
mod session;
mod slot;
mod system;
mod trace;
mod transport;
pub mod usb;
mod util;

// Startup flow (banner, logging bootstrap, offline-command dispatch, device connect)
// is implemented in `src/app/startup.rs`. `app/mod.rs` does not declare it, so it is
// bound here with `#[path]`; `main.rs` keeps only the module wiring and the entry
// point below.
#[path = "app/startup.rs"]
mod startup;

#[cfg(any(target_os = "android", feature = "host-jni-test"))]
pub mod android_jni;

// Android keeps one DA session alive across UI commands (the device stays in
// DA VCOM PID 0x2001 after the first command; a new BROM handshake would fail).
#[cfg(target_os = "android")]
mod android_session;

/// Entry point shared by the CLI binary and the Android JNI bridge.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    startup::run()
}

/// Run with an explicit argument vector (Android: arguments come from Kotlin).
pub fn run_with_args(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    startup::run_with_args(args)
}
