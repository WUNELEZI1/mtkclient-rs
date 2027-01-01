//! Process startup flow extracted from `main.rs`.
//!
//! Holds the banner, logging bootstrap, offline-command dispatch and the real
//! device-connect path. `main.rs` keeps only the module wiring and a thin
//! `main()` that calls [`run`] here.

mod banner;
mod json_wrap;
mod offline_dispatch;
mod trace_guard;

use crate::app::TeeLogger;
use crate::app::TerminalLogger;
#[cfg(target_os = "windows")]
use crate::app::check_windows_version;
#[cfg(target_os = "windows")]
use crate::app::{SetConsoleCP, SetConsoleOutputCP};
use crate::color::Colorize;
use crate::connection::ConnectionManager;
use crate::usb::UsbContext;
use log::{debug, error, info, warn};
use std::sync::Mutex;

pub(crate) fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Config defaults are expanded into root flags before anything else, so
    // `--language` / `--json` coming from the profile participate in language
    // selection and machine-output detection exactly like CLI flags.
    let mut raw_argv: Vec<String> = std::env::args().collect();
    if let Err(e) = crate::system::profile::inject_defaults(&mut raw_argv) {
        crate::output::emit::fatal("cli", &e, &raw_argv);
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
            crate::output::emit::fatal(&json_wrap::active_command(), &e.to_string(), &raw_argv)
        }
    }
}

fn run_inner(
    argv: Vec<String>,
    json_mode: bool,
    print_config: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Language selection takes priority over all output: `--language <LANG>` may appear anywhere
    // (e.g. `mtkclient-rs help --language zh-CN`); falls back to the environment variable when unspecified.
    crate::i18n::detect_env();
    let argv: Vec<String> = crate::i18n::extract_from_args(argv);

    // Compile-time restriction: only the x86_64 architecture is supported
    #[cfg(not(target_arch = "x86_64"))]
    {
        eprintln!("{}", crate::i18n::t("arch_unsupported"));
        std::process::exit(1);
    }

    #[cfg(target_os = "windows")]
    {
        // 1. Runtime check of the Windows version (Windows 10+ required)
        if let Err(e) = check_windows_version() {
            eprintln!("{}", e);
            std::process::exit(1);
        }

        // 2. Force the console code page to UTF-8 (CP_UTF8 = 65001)
        //    Must be called before any output so Chinese characters display correctly
        unsafe {
            SetConsoleCP(65001);
            SetConsoleOutputCP(65001);
        }
        // 3. Enable Windows ANSI escape sequence support (disabled by default in CMD.exe)
        crate::color::enable_virtual_terminal();
    }

    #[cfg(not(target_os = "windows"))]
    {
        eprintln!("{}", crate::i18n::t("os_warning"));
    }

    crate::cancel::install_ctrlc_handler();
    // On an abnormal panic, re-save the last confirmed write checkpoint so the
    // crash point survives and print a one-line resume hint. Never resumes automatically.
    crate::ops::self_heal::install_panic_hook();

    // Machine-readable mode: the banner and all diagnostics go to stderr so
    // stdout carries exactly one strict-JSON object.
    // Print the version banner (stderr in JSON mode — never pollute stdout).
    // `MTK_NO_BANNER=1` silences it (used by child processes of `serve`).
    let no_banner = std::env::var("MTK_NO_BANNER")
        .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    if !no_banner {
        banner::print_banner(json_mode);
    }

    // Root `--capabilities`: print the machine-readable manifest and exit.
    if argv.iter().skip(1).any(|a| a == "--capabilities") {
        let args: Vec<String> = argv
            .iter()
            .skip(1)
            .filter(|a| *a != "--capabilities")
            .cloned()
            .collect();
        return crate::cmd::capabilities::cmd_capabilities(
            &args,
            crate::output::OutputFormat::Json,
        )
        .map_err(|e| e.to_string().into());
    }

    // Progressive disclosure: resolve the expert switch once, before AppConfig
    // exists, so help/help <group>/commands can filter by audience. The same two
    // levels (CLI flag + MTK_EXPERT=1) are resolved again in
    // AppConfig::from_cli for the rest of the program.
    let expert = argv.iter().any(|a| a == "--expert")
        || std::env::var("MTK_EXPERT").ok().as_deref() == Some("1");

    // Help tokens are searched anywhere in argv, not just argv[1]: global flags
    // such as `--no_elevate` or `--language` may precede them. A fixed argv[1]
    // check silently fell through into the device-connect path and hung.
    let help_pos = argv.iter().position(|a| a == "help");
    let helpall_pos = argv.iter().position(|a| a == "helpall");

    // `helpall` prints the full help plus the extended-options cheat sheet.
    if helpall_pos.is_some() {
        crate::cmd::print_help_all();
        return Ok(());
    }

    // C3: `help <group>` prints layered help for one group; bare `help` still
    // falls through to the full multilingual help below.
    if let Some(pos) = help_pos
        && let Some(group) = argv.get(pos + 1)
        && !group.starts_with('-')
    {
        if let Err(e) = crate::cmd::print_group_help_expert(group, expert) {
            eprintln!("{}", e);
            std::process::exit(2);
        }
        return Ok(());
    }

    // `--version`/`-V`: clap used to print the version and exit; the version banner
    // was already printed above, so a clean return reproduces that behavior.
    let is_version = argv.iter().skip(1).any(|a| a == "--version" || a == "-V");
    if is_version {
        return Ok(());
    }

    let is_help = argv.iter().skip(1).any(|a| a == "-h" || a == "--help")
        || argv.get(1).map(|a| a == "help").unwrap_or(false);
    if is_help {
        print!("{}", crate::i18n::help());
        // Supplementary English note for the M2.5 intent layer. Kept here
        // instead of editing the per-language i18n HELP tables (out of scope).
        println!(
            "\nIntent layer (read-only): doctor = health report with problem/cause/fix; \
             fix <symptom> = advisory recipe (never executes writes); \
             help <group> --expert = full developer list."
        );
        println!(
            "Toolbox: --capabilities (JSON manifest); serve (JSON-RPC/MCP); \
             twin / snapshot / devdb / diagpack; --progress json (NDJSON events)."
        );
        return Ok(());
    }

    let cli = match crate::cmd::cli::Cli::try_parse_from(argv.clone()) {
        Ok(cli) => cli,
        Err(e) => crate::output::emit::fatal("cli", &format!("argument error: {e}"), &argv),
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
            Err(e) => crate::output::emit::fatal("cli", &format!("argument error: {e}"), &argv),
        },
        None => crate::progress_event::ProgressMode::Text,
    };
    if cli.quiet_dump {
        progress_mode = crate::progress_event::ProgressMode::None;
    }
    crate::progress_event::set_progress_mode(progress_mode);

    if print_config {
        return crate::cmd::capabilities::print_effective(
            &cli,
            &app_config,
            app_config.output_format,
        )
        .map_err(|e| e.to_string().into());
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

    let cmd = app_config.command.as_deref().unwrap_or("");

    if cmd.is_empty() {
        print!("{}", crate::i18n::help());
        return Ok(());
    }

    // Reject unknown commands before any device probing: a typo must fail fast
    // with a suggestion instead of waiting for a BROM/Preloader device.
    if crate::cmd::spec::canonicalize(cmd).is_none() {
        let mut msg = format!("Unknown command: {cmd}");
        let suggestions = crate::cmd::spec::suggest(cmd);
        if !suggestions.is_empty() {
            msg.push_str(&format!(" (did you mean: {})", suggestions.join(", ")));
        }
        return Err(msg.into());
    }

    // Startup self-heal discovery. Advisory only — list unfinished breakpoints
    // found in the working directory and show the exact re-run hint. Never resumes by itself,
    // and stays silent under --quiet so scripts are unaffected.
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
            offline_dispatch::try_offline(cmd, &app_config)
        });
        if let Some(res) = outcome {
            json_wrap::finish_result(cmd, &res, &captured);
            return res;
        }
    } else if let Some(outcome) = offline_dispatch::try_offline(cmd, &app_config) {
        return outcome;
    }

    // Offline simulation (--sim / --port mock://...): no USB, goes through Executor → Orchestrator
    if let Some(spec) = cli.sim.clone() {
        if json_wrap::needs_wrap(cmd, json_mode) {
            return json_wrap::with_wrap(cmd, true, || {
                crate::cmd::sim::run_sim(&app_config, &spec, cli.log_level)
            });
        }
        if let Err(e) = crate::cmd::sim::run_sim(&app_config, &spec, cli.log_level) {
            eprintln!();
            eprintln!("{}", format!("[sim] failed: {}", e).red().bold());
            std::process::exit(1);
        }
        return Ok(());
    }

    let usb_context = UsbContext::new().inspect_err(|e| {
        error!("{}", e);
    })?;

    // COM port pre-handshake + libusb for subsequent communication
    let mut conn_mgr = ConnectionManager::new();

    // Work mode: brom / preloader / auto
    let work_mode = app_config.work_mode;
    debug!("[MAIN] working mode: {:?}", work_mode);

    // === DA session reuse is fully disabled ===
    // MTK device DA sessions do not survive across processes: whether BROM (PID=0x0003) or Preloader (PID=0x2000),
    // process exit resets the device and kills the DA; but the PID stays the same (BROM always 0x0003, Preloader always
    // 0x2000). The old logic used .state(da_loaded) + device_online() comparing only PID strings to decide reuse,
    // inevitably hitting a dead DA session and sending the next command to a device without a DA -> failure/hang.
    // So all modes uniformly go through smart_init re-handshake + DA reload; .state is kept only as cache metadata
    // (gpt_cache / optional_query_failures / preloader_path) and no longer reuses DA session connections.
    // See the smart_init_preloader comment in reconnect.rs and the device_online implementation in session.rs.
    // DA session reuse is fully disabled (see the comment above); all modes use smart_init re-handshake + DA reload.
    let (mut preloader, _mode) = conn_mgr.smart_init(&usb_context, work_mode)?;

    // Restore the preloader path cache from .state (unrelated to DA session reuse; only a default data source when the user specifies none).
    let restored_preloader_path = match crate::connection::SessionState::load() {
        Some(state) => match state.preloader_path {
            Some(ref path) if std::path::Path::new(path).exists() => {
                debug!("[MAIN] restored preloader path from .state: {}", path);
                Some(path.clone())
            }
            Some(ref path) => {
                warn!("[MAIN] preloader path in .state does not exist: {}", path);
                None
            }
            None => None,
        },
        None => None,
    };

    match work_mode {
        crate::system::config::WorkMode::Preloader => {
            info!("{}", crate::i18n::t("connected_preloader").green().bold());
        }
        _ => {
            info!("{}", crate::i18n::t("connected_brom").green().bold());
        }
    }

    // preloader_path determines the subsequent strategy:
    //   - Some(path): use the user-specified file as the EMI data source, skipping dump + bypass
    //   - None: force one preloader dump from the device (overwriting same-named files), then bypass as needed
    //
    // Note: dump + load + bypass + upload_da are all delegated to cmd::handle_command for unified handling,
    // avoiding double execution in main.rs and handle_command (previously it dumped twice).
    let final_preloader_path = app_config.preloader_path.clone().unwrap_or_default();
    if !final_preloader_path.is_empty() {
        debug!(
            "Using the specified preloader file: {}",
            final_preloader_path
        );
    } else {
        debug!("{}", crate::i18n::t("no_preloader_forced_dump").yellow());
    }

    // Pass the user-specified DA file path to preloader (for background-thread pre-parsing and upload_da)
    preloader.da_path = app_config.da_path.clone().unwrap_or_default();

    let mut da = crate::da::DAXFlash::new(&mut preloader);
    da.patch_da = cli.patch_da;
    da.da_x_speed = app_config.da_x_speed;

    // DA session reuse is disabled (see the comment above): upload_da inside handle_command always uses a fresh DA path.

    // preloader path priority: user-specified > restored from .state > dump from device
    let effective_preloader_path = if !final_preloader_path.is_empty() {
        final_preloader_path.clone()
    } else if let Some(ref path) = restored_preloader_path {
        path.clone()
    } else {
        String::new()
    };

    // dump + load + bypass + upload_da are all handled inside handle_command
    // dump_preloader_payload / load_preloader_emi / upload_da are no longer called here
    let handle_started = std::time::Instant::now();
    let handle_result = json_wrap::capture_result(cmd, json_mode, || {
        crate::cmd::handle_command(
            &mut da,
            &app_config,
            cli.log_level,
            cli.quiet_dump,
            &effective_preloader_path,
            &usb_context,
        )
    });
    let handle_err = handle_result.as_ref().err().map(|e| e.to_string());
    let facts = crate::telemetry::facts::from_da(&da);
    crate::telemetry::record_command_event(
        cmd,
        "device",
        app_config.expert,
        handle_started.elapsed().as_millis() as u64,
        handle_result.is_ok(),
        handle_err.as_deref(),
        &facts,
    );
    handle_result?;

    Ok(())
}
