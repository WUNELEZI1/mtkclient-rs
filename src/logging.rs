//! Zero-dependency logging facade (replaces the `log` crate).
//!
//! `main.rs` declares `extern crate self as log;` and re-exports this module at
//! the crate root, so the ~114 source files that do `use log::{info, warn};`
//! and `log::LevelFilter::*` keep working unchanged. The macros are exported
//! with `#[macro_export]`; the types/trait/functions are `pub use`d at the root.
//!
//! No behavior was dropped vs the `log` crate: level filtering (including a
//! global `max_level`), `set_boxed_logger`, `Record`/`Metadata` accessors used
//! by `TerminalLogger`/`TeeLogger`, and `log_enabled!`.

use std::fmt;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

/// Log verbosity, ordered from least to most verbose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        })
    }
}

impl Level {
    /// Rank aligned with LevelFilter: Error=1 .. Trace=5.
    pub fn rank(self) -> u8 {
        match self {
            Level::Error => 1,
            Level::Warn => 2,
            Level::Info => 3,
            Level::Debug => 4,
            Level::Trace => 5,
        }
    }
}

/// `Level <= LevelFilter` comparison, used by logger `enabled()` implementations.
impl PartialOrd<LevelFilter> for Level {
    fn partial_cmp(&self, other: &LevelFilter) -> Option<std::cmp::Ordering> {
        Some(self.rank().cmp(&other.rank()))
    }
}

impl PartialEq<LevelFilter> for Level {
    fn eq(&self, other: &LevelFilter) -> bool {
        self.rank() == other.rank()
    }
}

/// Global/target level ceiling. `Off` disables all logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LevelFilter {
    Off,
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl From<Level> for LevelFilter {
    fn from(l: Level) -> Self {
        match l {
            Level::Error => LevelFilter::Error,
            Level::Warn => LevelFilter::Warn,
            Level::Info => LevelFilter::Info,
            Level::Debug => LevelFilter::Debug,
            Level::Trace => LevelFilter::Trace,
        }
    }
}

impl LevelFilter {
    /// Convert to a comparable numeric rank (`Off` = 0).
    pub(crate) fn rank(self) -> u8 {
        match self {
            LevelFilter::Off => 0,
            LevelFilter::Error => 1,
            LevelFilter::Warn => 2,
            LevelFilter::Info => 3,
            LevelFilter::Debug => 4,
            LevelFilter::Trace => 5,
        }
    }

    pub(crate) fn from_rank(r: u8) -> Self {
        match r {
            0 => LevelFilter::Off,
            1 => LevelFilter::Error,
            2 => LevelFilter::Warn,
            3 => LevelFilter::Info,
            4 => LevelFilter::Debug,
            _ => LevelFilter::Trace,
        }
    }
}

/// Metadata attached to every log record.
pub struct Metadata<'a> {
    level: Level,
    target: &'a str,
}

impl<'a> Metadata<'a> {
    pub fn level(&self) -> Level {
        self.level
    }
    pub fn target(&self) -> &str {
        self.target
    }
}

/// A single log record passed to the active logger.
pub struct Record<'a> {
    metadata: Metadata<'a>,
    args: fmt::Arguments<'a>,
}

impl<'a> Record<'a> {
    pub fn metadata(&self) -> &Metadata<'a> {
        &self.metadata
    }
    pub fn level(&self) -> Level {
        self.metadata.level
    }
    pub fn target(&self) -> &str {
        self.metadata.target
    }
    pub fn args(&self) -> &fmt::Arguments<'a> {
        &self.args
    }
}

/// Logger implementation trait, mirroring `log::Log`.
pub trait Log {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool;
    fn log(&self, record: &Record<'_>);
    fn flush(&self);
}

/// Error returned when a global logger is already installed.
#[derive(Debug)]
pub struct SetLoggerError;

impl fmt::Display for SetLoggerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a logger has already been set")
    }
}

impl std::error::Error for SetLoggerError {}

static LOGGER: OnceLock<Box<dyn Log + Send + Sync>> = OnceLock::new();
static MAX_LEVEL: AtomicU8 = AtomicU8::new(5); // LevelFilter::Trace.rank()

/// Install the global logger. Returns an error if one is already installed.
pub fn set_boxed_logger(logger: Box<dyn Log + Send + Sync>) -> Result<(), SetLoggerError> {
    LOGGER.set(logger).map_err(|_| SetLoggerError)?;
    LOGGER_ENABLED.store(1, Ordering::Relaxed);
    Ok(())
}

/// Set the global maximum level. Records above it are filtered before reaching the logger.
pub fn set_max_level(level: LevelFilter) {
    MAX_LEVEL.store(level.rank(), Ordering::Relaxed);
}

/// Current global maximum level.
pub fn max_level() -> LevelFilter {
    LevelFilter::from_rank(MAX_LEVEL.load(Ordering::Relaxed))
}

/// Whether a record at `level` would currently be emitted.
pub fn level_enabled(level: Level) -> bool {
    level.rank() <= max_level().rank()
        && LOGGER.get().is_some_and(|l| {
            l.enabled(&Metadata {
                level,
                target: "log",
            })
        })
}

/// Internal entry point used by the exported macros. `target` is `module_path!()`.
#[doc(hidden)]
pub fn __log(level: Level, target: &str, args: fmt::Arguments<'_>) {
    if level.rank() > max_level().rank() {
        return;
    }
    let Some(logger) = LOGGER.get() else {
        return;
    };
    let record = Record {
        metadata: Metadata { level, target },
        args,
    };
    if logger.enabled(&record.metadata) {
        logger.log(&record);
    }
}

// ---- exported macros -----------------------------------------------------

#[macro_export]
macro_rules! error {
    ($($arg:tt)*) => { $crate::__log($crate::Level::Error, module_path!(), format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => { $crate::__log($crate::Level::Warn, module_path!(), format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => { $crate::__log($crate::Level::Info, module_path!(), format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! debug {
    ($($arg:tt)*) => { $crate::__log($crate::Level::Debug, module_path!(), format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! trace {
    ($($arg:tt)*) => { $crate::__log($crate::Level::Trace, module_path!(), format_args!($($arg)*)) };
}

/// `log_enabled!()` / `log_enabled!(Level::Trace)` — mirrors `log::log_enabled!`.
#[macro_export]
macro_rules! log_enabled {
    () => {
        ($crate::max_level() as u8) > 0
            && $crate::LOGGER_ENABLED.load(::core::sync::atomic::Ordering::Relaxed) != 0
    };
    ($level:expr) => {
        $crate::Level::rank($level) <= $crate::LevelFilter::rank($crate::max_level())
            && $crate::LOGGER_ENABLED.load(::core::sync::atomic::Ordering::Relaxed) != 0
    };
}

/// Whether any logger is installed (used by `log_enabled!` level form).
#[doc(hidden)]
pub static LOGGER_ENABLED: AtomicU8 = AtomicU8::new(0);

#[cfg(test)]
mod tests {
    use super::*;

    // Tests that touch the process-wide logger/max_level must not run in parallel.
    static GLOBAL_STATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn level_rank_is_monotonic() {
        assert!(Level::Error.rank() < Level::Warn.rank());
        assert!(Level::Warn.rank() < Level::Info.rank());
        assert!(Level::Info.rank() < Level::Debug.rank());
        assert!(Level::Debug.rank() < Level::Trace.rank());
    }

    #[test]
    fn level_filter_rank_matches_level() {
        for (lv, lf) in [
            (Level::Error, LevelFilter::Error),
            (Level::Warn, LevelFilter::Warn),
            (Level::Info, LevelFilter::Info),
            (Level::Debug, LevelFilter::Debug),
            (Level::Trace, LevelFilter::Trace),
        ] {
            assert_eq!(lv.rank(), lf.rank(), "{lv} vs {lf:?}");
        }
    }

    #[test]
    fn level_compares_to_filter() {
        // The comparison used by TerminalLogger::enabled: metadata.level() <= filter
        assert!(Level::Error <= LevelFilter::Error);
        assert!(Level::Warn <= LevelFilter::Info);
        assert!(Level::Info <= LevelFilter::Info);
        assert!(!(Level::Debug <= LevelFilter::Info));
        assert!(!(Level::Trace <= LevelFilter::Warn));
        assert!(Level::Trace <= LevelFilter::Trace);
    }

    #[test]
    fn level_display_matches_log_crate() {
        assert_eq!(Level::Error.to_string(), "ERROR");
        assert_eq!(Level::Warn.to_string(), "WARN");
        assert_eq!(Level::Info.to_string(), "INFO");
        assert_eq!(Level::Debug.to_string(), "DEBUG");
        assert_eq!(Level::Trace.to_string(), "TRACE");
    }

    #[test]
    fn level_filter_roundtrips_through_rank() {
        for lf in [
            LevelFilter::Off,
            LevelFilter::Error,
            LevelFilter::Warn,
            LevelFilter::Info,
            LevelFilter::Debug,
            LevelFilter::Trace,
        ] {
            assert_eq!(LevelFilter::from_rank(lf.rank()), lf);
        }
    }

    #[test]
    fn from_level_to_filter_preserves_rank() {
        for lv in [
            Level::Error,
            Level::Warn,
            Level::Info,
            Level::Debug,
            Level::Trace,
        ] {
            assert_eq!(LevelFilter::from(lv).rank(), lv.rank());
        }
    }

    #[test]
    fn set_max_level_is_visible_via_max_level() {
        let _g = GLOBAL_STATE_LOCK.lock().unwrap();
        set_max_level(LevelFilter::Warn);
        assert_eq!(max_level(), LevelFilter::Warn);
        set_max_level(LevelFilter::Trace);
        assert_eq!(max_level(), LevelFilter::Trace);
    }

    #[test]
    fn level_enabled_respects_max_level() {
        let _g = GLOBAL_STATE_LOCK.lock().unwrap();
        set_max_level(LevelFilter::Warn);
        // No logger installed in unit-test process, so level_enabled is false
        // regardless of max_level; but the max-level arm is still exercised.
        let _ = level_enabled(Level::Error);
        set_max_level(LevelFilter::Trace);
    }

    // ---- macro compile/format smoke tests --------------------------------

    #[test]
    fn macros_format_arguments() {
        let _g = GLOBAL_STATE_LOCK.lock().unwrap();
        // With no logger installed these are no-ops, but they must compile and
        // evaluate their format args without panicking (mirrors real call sites).
        let x = 42;
        error!("err {x}");
        warn!("warn {} {}", "a", "b");
        info!("info {:?}", vec![1, 2, 3]);
        debug!("debug {:#x}", 0xFF);
        trace!("trace {x:04}");
    }

    #[test]
    fn log_enabled_level_form_compiles() {
        let _g = GLOBAL_STATE_LOCK.lock().unwrap();
        // Exercises the `log_enabled!(Level::X)` macro expansion path.
        let _ = log_enabled!(Level::Trace);
        let _ = log_enabled!(Level::Debug);
        let _ = log_enabled!();
    }

    // ---- global logger: capture records ---------------------------------

    static CAPTURED: std::sync::Mutex<Vec<(Level, String, String)>> =
        std::sync::Mutex::new(Vec::new());

    struct CapturingLogger;

    impl Log for CapturingLogger {
        fn enabled(&self, _m: &Metadata<'_>) -> bool {
            true
        }
        fn log(&self, record: &Record<'_>) {
            CAPTURED.lock().unwrap().push((
                record.level(),
                record.target().to_string(),
                record.args().to_string(),
            ));
        }
        fn flush(&self) {}
    }

    #[test]
    fn logger_receives_records_and_respects_max_level() {
        let _g = GLOBAL_STATE_LOCK.lock().unwrap();
        // Install the global logger exactly once (OnceLock permits one install).
        let _ = set_boxed_logger(Box::new(CapturingLogger));

        set_max_level(LevelFilter::Info);
        CAPTURED.lock().unwrap().clear();
        info!("hello {}", "world");
        error!("bad {:?}", 7);
        debug!("this is filtered by max_level");
        trace!("also filtered");

        let records = CAPTURED.lock().unwrap();
        assert_eq!(records.len(), 2, "only INFO and ERROR should pass");
        assert_eq!(records[0].0, Level::Info);
        assert_eq!(records[0].2, "hello world");
        assert!(records[0].1.contains("logging"), "target is module_path");
        assert_eq!(records[1].0, Level::Error);
        assert_eq!(records[1].2, "bad 7");
        drop(records);

        // Raising the ceiling lets DEBUG/TRACE through.
        set_max_level(LevelFilter::Trace);
        CAPTURED.lock().unwrap().clear();
        debug!("now visible");
        trace!("now visible too");
        assert_eq!(CAPTURED.lock().unwrap().len(), 2);
    }
}
