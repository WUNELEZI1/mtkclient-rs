//! Stage 1: process bootstrap (language, platform checks, signal hooks, banner, early exits).

use super::banner;

#[cfg(target_os = "windows")]
use crate::app::{SetConsoleCP, SetConsoleOutputCP, check_windows_version};

/// Prepare the argv and run environment. Returns `None` when an early-exit
/// command (`--capabilities`, help, `--version`) has already produced output.
pub fn prepare(argv: Vec<String>, json_mode: bool) -> Option<Vec<String>> {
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
        let res =
            crate::cmd::capabilities::cmd_capabilities(&args, crate::output::OutputFormat::Json);
        if let Err(e) = res {
            eprintln!("{}", e);
        }
        return None;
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
        return None;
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
        return None;
    }

    // `--version`/`-V`: clap used to print the version and exit; the version banner
    // was already printed above, so a clean return reproduces that behavior.
    let is_version = argv.iter().skip(1).any(|a| a == "--version" || a == "-V");
    if is_version {
        return None;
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
        return None;
    }

    Some(argv)
}
