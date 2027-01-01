//! Stage 2: CLI parsing, global configuration, logging and worker pool setup.

#[cfg(target_os = "windows")]
use crate::app::check_windows_version;
#[cfg(target_os = "windows")]
use crate::app::{SetConsoleCP, SetConsoleOutputCP};
use crate::app::{TeeLogger, TerminalLogger};
use log::{debug, warn};
use std::sync::Mutex;

use super::trace_guard::{self, TraceDumpGuard};

/// Resolved configuration and process-wide guards held until command completion.
pub struct Setup {
    pub cli: crate::cmd::cli::Cli,
    pub app_config: crate::system::config::AppConfig,
    pub cmd: String,
    /// Held until function end (including `?` propagation); exports ring log on normal exit.
    _trace_dump_guard: TraceDumpGuard,
}

/// Parse CLI, apply global switches, validate the command and initialize logging.
pub fn setup(
    argv: Vec<String>,
    print_config: bool,
) -> Result<Option<Setup>, Box<dyn std::error::Error>> {
    let cli = match crate::cmd::cli::Cli::try_parse_from(argv.clone()) {
        Ok(cli) => cli,
        Err(e) => crate::output::emit::fatal_err(
            "cli",
            &crate::output::exit::ToolError::usage(format!("argument error: {e}")),
            &argv,
        ),
    };

    // === --data-dir override (extracted data directory passed in by the GUI) ===
    if let Some(ref data_dir) = cli.data_dir {
        let data_path = std::path::PathBuf::from(data_dir);
        if data_path.is_dir() {
            debug!("Using --data-dir: {}", data_path.display());
            crate::system::paths::set_data_dir(data_path);
        } else {
            warn!("{}", crate::i18n::tr("data_dir_missing", &[data_dir]));
        }
    }

    // Windows: driver installation (SetupAPI/CryptoAPI) requires admin, so elevate early
    // Use the MTKCLIENT_ELEVATED env var to prevent child processes from re-elevating in an infinite loop
    #[cfg(target_os = "windows")]
    {
        if !cli.no_elevate
            && !crate::connection::driver::is_admin()
            && std::env::var_os("MTKCLIENT_ELEVATED").is_none()
        {
            // Notify the user (the UAC dialog will cover this)
            eprintln!("{}", crate::i18n::t("elevate_request"));
            if let Err(e) = crate::connection::driver::restart_as_admin() {
                eprintln!("{}", crate::i18n::tr("elevate_failed", &[&e.to_string()]));
                eprintln!("{}", crate::i18n::t("elevate_hint"));
                return Err(e.into());
            }
            // restart_as_admin calls std::process::exit(0) internally and never returns here
        }
    }

    let app_config = cli.to_config();

    let progress_raw = app_config.progress.clone();
    let mut progress_mode = match progress_raw.as_deref() {
        Some(v) => match crate::progress_event::parse_progress_mode(v) {
            Ok(m) => m,
            Err(e) => crate::output::emit::fatal_err(
                "cli",
                &crate::output::exit::ToolError::usage(format!("argument error: {e}")),
                &argv,
            ),
        },
        None => crate::progress_event::ProgressMode::Text,
    };
    if cli.quiet_dump {
        progress_mode = crate::progress_event::ProgressMode::None;
    }
    crate::progress_event::set_progress_mode(progress_mode);

    if print_config {
        crate::cmd::capabilities::print_effective(&cli, &app_config, app_config.output_format)
            .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
        return Ok(None);
    }

    // === Data-parallel worker pool (M9 Step 1) ===
    // Pure CPU maps (offline imgcheck / diff CRC) use rayon. Device I/O, writes,
    // erases and the authorization layer stay strictly synchronous — no parallel
    // device access is introduced here. build_global is first-wins like the ring
    // log; a later call (e.g. library-style reuse in one process) is ignored.
    if let Some(n) = app_config.threads {
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build_global();
        debug!("Data-parallel pool set to {n} worker threads (--threads)");
    }

    // === Anti-reversing: debugger detection ===
    // Called unconditionally to keep the symbol reachable (satisfying zero dead_code); whether diagnostic output is reduced
    // depends on the build type, avoiding interference with step debugging during development. In release, a detected debugger
    // disables extra diagnostic output without changing any flashing functionality, only reducing internal details exposed to analysts.
    let debugger_attached = crate::security::obfuscate::debugger_present();
    let anti_analysis = debugger_attached && !cfg!(debug_assertions);
    if anti_analysis {
        eprintln!("[MAIN] debugger session detected: verbose diagnostic output disabled.");
        crate::progress_event::set_progress_mode(crate::progress_event::ProgressMode::None);
    }
    let effective_usb_log = cli.usb_log && !anti_analysis;

    crate::usb::set_usb_log_switch(effective_usb_log);

    // --quiet-dump: suppress USB read logs and the progress bar
    if cli.quiet_dump || anti_analysis {
        crate::usb::set_usb_read_quiet(true);
    }

    let log_level = if cli.quiet {
        log::LevelFilter::Error // --quiet: emit ERROR only
    } else {
        app_config.log_level
    };

    // Initialize the process-wide ring log (first call wins, fixed capacity). Default ~5MB.
    crate::app::log_ring::init(
        cli.trace_capacity
            .unwrap_or(crate::app::log_ring::DEFAULT_RING_CAPACITY),
    );

    let terminal_logger = TerminalLogger { level: log_level };

    if effective_usb_log || cli.log_file.is_some() {
        // TeeLogger: terminal + file. --usb_log writes tmp/usb_debug.log (truncate);
        // --log_file <path> writes the user-specified file (append, for cross-session archiving).
        let (path, append) = if let Some(ref p) = cli.log_file {
            (std::path::PathBuf::from(p), true)
        } else {
            (crate::system::paths::get_tmp_path("usb_debug.log"), false)
        };
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true);
        if append {
            opts.append(true);
        } else {
            opts.truncate(true);
        }
        let file = opts
            .open(&path)
            .map_err(|e| format!("Cannot create {}: {}", path.display(), e))?;

        let tee_logger = TeeLogger {
            terminal: terminal_logger,
            file: Mutex::new(file),
        };
        log::set_boxed_logger(Box::new(tee_logger))
            .map_err(|e| format!("Failed to set the global logger: {}", e))?;
    } else {
        log::set_boxed_logger(Box::new(terminal_logger))
            .map_err(|e| format!("Failed to set the global logger: {}", e))?;
    }
    // The global max level takes the maximum of the per-module filter directives (nusb=Warn may exceed the default)
    log::set_max_level(std::cmp::max(log_level, log::LevelFilter::Warn));

    // Held until function end (including `?` propagation); exports ring log on normal exit.
    let _trace_dump_guard = trace_guard::TraceDumpGuard {
        path: cli.dump_trace.as_ref().map(std::path::PathBuf::from),
    };

    let cmd = app_config.command.clone().unwrap_or_default();

    if cmd.is_empty() {
        print!("{}", crate::i18n::help());
        return Ok(None);
    }

    // Reject unknown commands before any device probing: a typo must fail fast
    // with a suggestion instead of waiting for a BROM/Preloader device.
    if crate::cmd::spec::canonicalize(&cmd).is_none() {
        let mut msg = format!("Unknown command: {cmd}");
        let suggestions = crate::cmd::spec::suggest(&cmd);
        if !suggestions.is_empty() {
            msg.push_str(&format!(" (did you mean: {})", suggestions.join(", ")));
        }
        return Err(Box::new(crate::output::exit::ToolError::usage(msg)));
    }

    Ok(Some(Setup {
        cli,
        app_config,
        cmd,
        _trace_dump_guard,
    }))
}
