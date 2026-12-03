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

use crate::app::TeeLogger;
use crate::app::TerminalLogger;
#[cfg(target_os = "windows")]
use crate::app::check_windows_version;
use crate::app::cmd_avb_offline;
#[cfg(target_os = "windows")]
use crate::app::{SetConsoleCP, SetConsoleOutputCP};
use crate::color::Colorize;
use std::sync::Mutex;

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
mod preloader;
mod progress;
mod resume;
mod security;
mod session;
mod slot;
mod system;
mod trace;
mod transport;
mod usb;
mod util;

use connection::ConnectionManager;
use usb::UsbContext;

/// Phase 3.1: RAII guard that exports the in-process ring log to JSONL on normal main exit (including `?` propagation).
/// The `std::process::exit` path skips Drop, which is expected (those branches are deliberate failure exits).
struct TraceDumpGuard {
    path: Option<std::path::PathBuf>,
}

impl Drop for TraceDumpGuard {
    fn drop(&mut self) {
        let Some(ref path) = self.path else {
            return;
        };
        let jsonl = crate::app::log_ring::to_jsonl();
        match std::fs::write(path, jsonl.as_bytes()) {
            Ok(()) => eprintln!(
                "[trace] 环形日志已导出: {}（{} 条）",
                path.display(),
                jsonl.lines().count()
            ),
            Err(e) => eprintln!("[trace] 环形日志导出失败: {}", e),
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Language selection takes priority over all output: `--language <LANG>` may appear anywhere
    // (e.g. `mtkclient-rs help --language zh-CN`); falls back to the environment variable when unspecified.
    i18n::detect_env();
    let argv: Vec<String> = i18n::extract_from_args(std::env::args().collect());

    // Compile-time restriction: only the x86_64 architecture is supported
    #[cfg(not(target_arch = "x86_64"))]
    {
        eprintln!("{}", i18n::t("arch_unsupported"));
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
        eprintln!("{}", i18n::t("os_warning"));
    }

    cancel::install_ctrlc_handler();
    // Phase 1.5.3: on an abnormal panic, re-save the last confirmed write checkpoint so the
    // crash point survives and print a one-line resume hint. Never resumes automatically.
    ops::self_heal::install_panic_hook();

    // Print the version (bump cargo.toml version +0.0.1 on every code update)
    println!(
        "{} {}",
        "mtkclient-rs".cyan().bold(),
        format!("v{}", env!("CARGO_PKG_VERSION")).yellow().bold()
    );
    println!(
        "{}",
        "Copyright (c) 无能乐子(wunelezi) | Licensed under GPL-3.0-or-later".dimmed()
    );
    println!(
        "{} {}",
        i18n::t("get_updates").dimmed(),
        "https://github.com/WUNELEZI1/mtkclient-rs/releases"
            .blue()
            .underline()
    );
    println!("{}", i18n::t("free_tool_notice").red().dimmed());
    println!();

    // Help tokens are searched anywhere in argv, not just argv[1]: global flags
    // such as `--no_elevate` or `--language` may precede them. A fixed argv[1]
    // check silently fell through into the device-connect path and hung.
    let help_pos = argv.iter().position(|a| a == "help");
    let helpall_pos = argv.iter().position(|a| a == "helpall");

    // Phase 4.3: helpall prints the full help plus the extended-options cheat sheet.
    if helpall_pos.is_some() {
        cmd::print_help_all();
        return Ok(());
    }

    // C3: `help <group>` prints layered help for one group; bare `help` still
    // falls through to the full multilingual help below.
    if let Some(pos) = help_pos
        && let Some(group) = argv.get(pos + 1)
        && !group.starts_with('-')
    {
        if let Err(e) = cmd::print_group_help(group) {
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
        print!("{}", i18n::help());
        return Ok(());
    }

    let cli = cmd::cli::Cli::parse_from(argv);

    // === --data-dir override (extracted data directory passed in by the GUI) ===
    if let Some(ref data_dir) = cli.data_dir {
        let data_path = std::path::PathBuf::from(data_dir);
        if data_path.is_dir() {
            debug!("使用 --data-dir: {}", data_path.display());
            system::paths::set_data_dir(data_path);
        } else {
            warn!("{}", i18n::tr("data_dir_missing", &[data_dir]));
        }
    }

    // Windows: driver installation (pnputil / wdi-rs) requires admin, so elevate early
    // Use the MTKCLIENT_ELEVATED env var to prevent child processes from re-elevating in an infinite loop
    #[cfg(target_os = "windows")]
    {
        if !cli.no_elevate
            && !connection::driver::is_admin()
            && std::env::var_os("MTKCLIENT_ELEVATED").is_none()
        {
            // Notify the user (the UAC dialog will cover this)
            eprintln!("{}", i18n::t("elevate_request"));
            if let Err(e) = connection::driver::restart_as_admin() {
                eprintln!("{}", i18n::tr("elevate_failed", &[&e.to_string()]));
                eprintln!("{}", i18n::t("elevate_hint"));
                return Err(e.into());
            }
            // restart_as_admin calls std::process::exit(0) internally and never returns here
        }
    }

    let app_config = system::config::AppConfig::from_cli(&cli);

    // === Anti-reversing: debugger detection ===
    // Called unconditionally to keep the symbol reachable (satisfying zero dead_code); whether diagnostic output is reduced
    // depends on the build type, avoiding interference with step debugging during development. In release, a detected debugger
    // disables extra diagnostic output without changing any flashing functionality, only reducing internal details exposed to analysts.
    let debugger_attached = security::obfuscate::debugger_present();
    let anti_analysis = debugger_attached && !cfg!(debug_assertions);
    if anti_analysis {
        eprintln!("[MAIN] 检测到调试器会话：已关闭详细诊断输出。");
    }
    let effective_usb_log = cli.usb_log && !anti_analysis;

    usb::set_usb_log_switch(effective_usb_log);

    // --quiet-dump: suppress USB read logs and the progress bar
    if cli.quiet_dump || anti_analysis {
        usb::set_usb_read_quiet(true);
    }

    let log_level = if cli.quiet {
        log::LevelFilter::Error // --quiet: emit ERROR only
    } else {
        app_config.log_level
    };

    // Phase 3.1: initialize the process-wide ring log (first call wins, fixed capacity). Default ~5MB.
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
            .map_err(|e| format!("无法创建 {}: {}", path.display(), e))?;

        let tee_logger = TeeLogger {
            terminal: terminal_logger,
            file: Mutex::new(file),
        };
        log::set_boxed_logger(Box::new(tee_logger))
            .map_err(|e| format!("设置全局 logger 失败: {}", e))?;
    } else {
        log::set_boxed_logger(Box::new(terminal_logger))
            .map_err(|e| format!("设置全局 logger 失败: {}", e))?;
    }
    // The global max level takes the maximum of the per-module filter directives (nusb=Warn may exceed the default)
    log::set_max_level(std::cmp::max(log_level, log::LevelFilter::Warn));

    // Phase 3.1: held until function end (including `?` propagation); exports ring log on normal exit.
    let _trace_dump_guard = TraceDumpGuard {
        path: cli.dump_trace.as_ref().map(std::path::PathBuf::from),
    };

    let cmd = app_config.command.as_deref().unwrap_or("");

    if cmd.is_empty() {
        print!("{}", i18n::help());
        return Ok(());
    }

    // Phase 1.5.3: startup self-heal discovery. Advisory only — list unfinished breakpoints
    // found in the working directory and show the exact re-run hint. Never resumes by itself,
    // and stays silent under --quiet so scripts are unaffected.
    if !cli.quiet {
        let hints = ops::self_heal::scan_all_resume_cwd();
        if !hints.is_empty() {
            eprintln!("{}", "检测到未完成的断点（可续传）:".yellow().bold());
            for h in &hints {
                eprintln!("{}", ops::self_heal::format_resume_hint(h).dimmed());
            }
        }
    }

    // Phase E1: heapb8 — offline exploit planning from DA1/DA2 files (no device connection).
    if cmd == "heapb8" {
        return cmd::heapb8::cmd_heapb8(&app_config.cmd_args, app_config.exploit)
            .map_err(|e| e.to_string().into());
    }

    // Phase U1: genkey — offline RPMB key generation (no device connection needed).
    if cmd == "genkey" {
        return cmd::genkey::cmd_genkey(&app_config.cmd_args).map_err(|e| e.to_string().into());
    }

    // cryptinfo — offline FBE/metadata encryption triage (no device connection).
    if cmd == "cryptinfo" {
        return cmd::cryptinfo::cmd_cryptinfo(&app_config.cmd_args)
            .map_err(|e| e.to_string().into());
    }

    // fs_shell userdata ... --key — offline gate-1 decrypted browsing (no device).
    // Only claims this path when --key is present; otherwise fs_shell keeps its
    // normal device-driven behaviour.
    if cmd == "fs_shell"
        && app_config.cmd_args.first().map(|s| s.as_str()) == Some("userdata")
        && app_config.cmd_args.iter().any(|a| a == "--key")
    {
        let outcome = ops::fsshell::cmd_fs_shell_decrypt(&app_config.cmd_args)
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        info!("{}", outcome.summary);
        return Ok(());
    }

    // Phase 4.3: serial — enumerate local COM ports (offline, no device handshake).
    if cmd == "serial" {
        return cmd::serial::cmd_serial().map_err(|e| e.to_string().into());
    }

    // C3: commands — developer-facing command inventory, optionally JSON/grouped.
    if cmd == "commands" {
        let a = &app_config.cmd_args;
        let group = a
            .iter()
            .position(|x| x == "--group")
            .and_then(|p| a.get(p + 1))
            .map(|s| s.as_str());
        let json = a.iter().any(|x| x == "--json");
        return cmd::print_commands(group, json).map_err(|e| e.to_string().into());
    }

    // zyb detect needs no device connection; go straight to Preloader serial probing
    if cmd == "zyb" && app_config.cmd_args.first().map(|s| s.as_str()) == Some("detect") {
        return cmd::detect::cmd_detect().map_err(|e| e.to_string().into());
    }

    // boot / proinfo are offline image parsing commands that need no device connection; go straight to file parsing
    if cmd == "boot" {
        return cmd::bootimg::cmd_boot(&app_config.cmd_args).map_err(|e| e.to_string().into());
    }
    if cmd == "proinfo" {
        return cmd::proinfo::cmd_proinfo(&app_config.cmd_args).map_err(|e| e.to_string().into());
    }

    // zyb seccfg info `<file>`: offline seccfg image parsing (no device needed)
    if cmd == "zyb"
        && app_config.cmd_args.first().map(|s| s.as_str()) == Some("seccfg")
        && app_config.cmd_args.get(1).map(|s| s.as_str()) == Some("info")
        && let Some(path) = app_config.cmd_args.get(2)
    {
        return crate::security::seccfg::seccfg_info_file(path).map_err(|e| e.to_string().into());
    }

    // avb offline command: parse / disable vbmeta image files (in-house avbtool, no device needed)
    // plan: offline view of planning results (no device connection)
    if cmd == "plan" {
        let plan_mode = match app_config.work_mode {
            crate::system::config::WorkMode::Brom => "brom",
            crate::system::config::WorkMode::Preloader => "preloader",
            crate::system::config::WorkMode::Auto => "auto",
        };
        return cmd::plan::cmd_plan(
            &app_config.cmd_args,
            app_config.da_path.as_deref(),
            plan_mode,
        )
        .map_err(|e| e.to_string().into());
    }

    if cmd == "avb" {
        return cmd_avb_offline(&app_config.cmd_args);
    }

    // Phase 3.2: replay <file.jsonl> — offline analysis of traces exported by --dump-trace (no device).
    if cmd == "replay" {
        let path = app_config
            .cmd_args
            .first()
            .ok_or_else(|| "用法: replay <轨迹文件.jsonl>".to_string())?;
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("读取轨迹文件 {} 失败: {}", path, e))?;
        let report =
            crate::trace::replay::replay(&text).map_err(|e| format!("轨迹解析失败: {}", e))?;
        print!("{}", crate::trace::replay::format_report(&report));
        // Optional keyword filter: replay <file> --filter <needle>
        if let Some(pos) = app_config.cmd_args.iter().position(|a| a == "--filter")
            && let Some(needle) = app_config.cmd_args.get(pos + 1)
        {
            let entries = crate::trace::replay::parse_jsonl(&text)
                .map_err(|e| format!("轨迹解析失败: {}", e))?;
            let matched = crate::trace::replay::filter(&entries, needle);
            println!("\n过滤 '{}' 命中 {} 条：", needle, matched.len());
            for e in matched.iter().take(50) {
                println!(
                    "  [{}] [{}] {}: {}",
                    e.seq, e.timestamp, e.target, e.message
                );
            }
        }
        return Ok(());
    }

    // Offline simulation (--sim / --port mock://...): no USB, goes through Executor → Orchestrator
    if let Some(spec) = cli.sim.clone() {
        if let Err(e) = cmd::sim::run_sim(&app_config, &spec, cli.log_level) {
            eprintln!();
            eprintln!("{}", format!("[sim] 失败: {}", e).red().bold());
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
    debug!("[MAIN] 工作模式: {:?}", work_mode);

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
                debug!("[MAIN] 从 .state 恢复 preloader 路径: {}", path);
                Some(path.clone())
            }
            Some(ref path) => {
                warn!("[MAIN] .state 中的 preloader 路径不存在: {}", path);
                None
            }
            None => None,
        },
        None => None,
    };

    match work_mode {
        crate::system::config::WorkMode::Preloader => {
            info!("{}", i18n::t("connected_preloader").green().bold());
        }
        _ => {
            info!("{}", i18n::t("connected_brom").green().bold());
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
        debug!("使用指定的 preloader 文件: {}", final_preloader_path);
    } else {
        debug!("{}", i18n::t("no_preloader_forced_dump").yellow());
    }

    // Pass the user-specified DA file path to preloader (for background-thread pre-parsing and upload_da)
    preloader.da_path = app_config.da_path.clone().unwrap_or_default();

    let mut da = da::DAXFlash::new(&mut preloader);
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
    cmd::handle_command(
        &mut da,
        &app_config,
        cli.log_level,
        cli.quiet_dump,
        &effective_preloader_path,
        &usb_context,
    )?;

    Ok(())
}
