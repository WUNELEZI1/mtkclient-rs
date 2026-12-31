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
mod auth;
mod cancel;
mod cases;
mod cmd;
mod color;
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
mod fskit;
mod i18n;
mod jsonparse;
mod logging;
mod ops;
mod output;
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
mod style;
mod system;
mod telemetry;
mod trace;
mod transport;
mod usb;
mod util;

// Startup flow (banner, logging bootstrap, offline-command dispatch, device connect)
// is implemented in `src/app/startup.rs`. `app/mod.rs` does not declare it, so it is
// bound here with `#[path]`; `main.rs` keeps only the module wiring and the entry
// point below.
#[path = "app/startup.rs"]
mod startup;

fn main() {
    // Print the top-level error with the same unified label as every other
    // diagnostic (M3) instead of Rust's default `Error: "..."` debug form.
    if let Err(e) = startup::run() {
        let msg = e.to_string();
        eprintln!("{}", style::Label::Error.plain(&msg));
        std::process::exit(crate::output::exit::classify(&msg).exit);
    }
}
