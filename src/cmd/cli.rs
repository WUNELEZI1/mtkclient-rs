// `ExploitKind` is a pure domain enum living in `core` (zero internal deps).
// Re-exported here so existing `cmd::cli::ExploitKind` call sites keep working.
pub use crate::core::ExploitKind;

pub struct Cli {
    /// Path of the DA2 file.
    pub da2_path: Option<String>,
    /// Path of the preloader file.
    pub preloader_path: Option<String>,
    /// Path of the DA loader file.
    pub loader_path: Option<String>,
    /// Partition type to operate on.
    pub parttype: Option<String>,
    /// Offset address.
    pub offset: Option<u64>,
    /// Length.
    pub length: Option<u64>,
    /// Sector number.
    pub sector: Option<u32>,
    /// Number of sectors.
    pub sectors: Option<u32>,
    /// Verify after writing.
    pub verify: bool,
    /// Log level: 1 = INFO (default), 2 = DEBUG (diagnostic detail), 3 = TRACE (full raw hex dump).
    pub log_level: u8,
    /// Quiet mode: skip every info output, print only errors and the final result.
    pub quiet: bool,
    /// Quiet dump mode: do not print the progress bar or the USB read logs.
    pub quiet_dump: bool,
    /// Enable USB traffic tracing (written to usb_debug.log).
    pub usb_log: bool,
    /// Tee all logs synchronously into the given file (append mode; independent of `--usb_log`).
    pub log_file: Option<String>,
    /// In-process ring-log capacity in records (default 20000, roughly 5 MB). The capacity is
    /// fixed: the oldest records are overwritten and sequence numbers stay contiguous.
    pub trace_capacity: Option<usize>,
    /// After the run, export the in-process ring log to a JSONL file (failure diagnosis / replay).
    pub dump_trace: Option<String>,
    /// Whether to patch the DA (enabled by default).
    pub patch_da: bool,
    /// Skip the administrator elevation check (for runs already elevated manually).
    pub no_elevate: bool,
    /// Work mode: `auto` (default — auto-detect BROM then Preloader), `brom`
    /// (forced BROM flow), `preloader` (Preloader VCOM). Auto is fully
    /// implemented in `ConnectionManager::smart_init`.
    pub mode: String,
    /// Exploit: kamakiri2 (default) | carbonara (DA2 hash overwrite) | heapb8 (V6/XML heap
    /// overflow, requires the XML path).
    pub exploit: Option<String>,
    /// DA load speed: 1 = full protocol, 2 = fast (skip the optional queries), 3 = maximum
    /// speed (default, skips all optional queries).
    pub da_x_speed: u8,
    /// Partition names skipped by the `rl` command (comma-separated), e.g.
    /// `--skip userdata,metadata,super`.
    pub skip_partitions: Option<String>,
    /// Command to execute.
    pub command: Option<String>,
    /// Data directory (supplied by the GUI; by default the `data/` directory next to the
    /// program, which holds the `payload/` and `bin/` subdirectories).
    pub data_dir: Option<String>,
    /// Let dangerous operations (writing/erasing critical partitions, seccfg, vbmeta) through
    /// directly: skips the prompts and warnings. Meant for scripted/programmatic callers;
    /// interactive use should confirm with y/N.
    pub yes: bool,
    /// Progressive disclosure: reveal developer commands in help/listings.
    /// Also settable via `MTK_EXPERT=1`; resolved once in `AppConfig::from_cli`.
    pub expert: bool,
    /// Worker threads for data-parallel pure computation (`--threads`), e.g. 4.
    /// `None` means rayon's default (logical CPU count). A value of 0 is clamped
    /// to 1. Only affects order-preserving CPU maps; device I/O never parallelizes.
    /// Also settable via `MTK_THREADS`; resolved once in `AppConfig::from_cli`.
    pub threads: Option<usize>,
    /// Offline simulation: a built-in preset name (v5-clean/v5-sla/v5-daa/v6/v6-heapb8/ufs-ab/
    /// flaky/unplug/no-emmc-info/v5-eol-warning/v5-eol-urgent) or a `.sim` profile file; the
    /// `--port mock://<SPEC>` form is also accepted.
    pub sim: Option<String>,
    /// Simulated device flash-state file: keeps write/erase results across processes
    /// (demonstrates resume after interruption and simulated unplug/reconnect).
    pub sim_state: Option<String>,
    /// Chaos simulation: random packet loss / silence / transient timeouts / bit flips, to
    /// surface interference-resistance defects in reads, writes and resume (disabled by
    /// default, which is the most stable setting).
    pub sim_chaos: bool,
    /// Random seed for chaos simulation (a fixed seed replays the same fault sequence; a
    /// built-in fixed seed is used when omitted).
    pub sim_chaos_seed: Option<u64>,
    /// Bounded retry count for transient timeouts (read direction only; disconnects and
    /// silences always fail immediately). Defaults to 3.
    pub max_retries: u32,
    /// Machine-readable output format (`text` default, `json` for GUI/scripts).
    /// Also accepted after the command inside `args`; resolved in `AppConfig`.
    pub format: Option<String>,
    /// Shorthand for `--format json` (global, may appear before or after the command).
    pub json: bool,
    /// Disable ANSI colors even on a TTY (`--no-color` / `MTK_NO_COLOR=1`).
    pub no_color: bool,
    /// Never prompt on stdin; dangerous operations require an explicit `--yes`.
    pub non_interactive: bool,
    /// Progress output mode (`text` default, `json`/`jsonl` NDJSON events on stderr, `none`).
    pub progress: Option<String>,
    /// Command arguments.
    pub args: Vec<String>,
}

impl Cli {
    /// Defaults mirror the old `#[arg(default_value_t = ...)]` attributes.
    pub fn default() -> Self {
        Self {
            da2_path: None,
            preloader_path: None,
            loader_path: None,
            parttype: None,
            offset: None,
            length: None,
            sector: None,
            sectors: None,
            verify: false,
            log_level: 1,
            quiet: false,
            quiet_dump: false,
            usb_log: false,
            log_file: None,
            trace_capacity: None,
            dump_trace: None,
            patch_da: true,
            no_elevate: false,
            // Smart default: auto-probe BROM (PID 0x0003) then fall back to
            // Preloader (0x2000). Beginners no longer need to know which mode
            // their chip is in; V6/patched-BROM devices work out of the box.
            mode: "auto".to_string(),
            exploit: None,
            da_x_speed: 3,
            skip_partitions: None,
            command: None,
            data_dir: None,
            yes: false,
            expert: false,
            threads: None,
            sim: None,
            sim_state: None,
            sim_chaos: false,
            sim_chaos_seed: None,
            max_retries: 3,
            format: None,
            json: false,
            no_color: false,
            non_interactive: false,
            progress: None,
            args: Vec::new(),
        }
    }

    /// Parse an argv slice without exiting; the caller decides how to report errors.
    pub fn try_parse_from(argv: Vec<String>) -> Result<Self, String> {
        super::argparse::parse_from(argv).map_err(|e| e.to_string())
    }

    /// Parse an argv slice (`argv[0]` included), replacing `clap::Parser::parse_from`.
    #[allow(dead_code)]
    pub fn parse_from(argv: Vec<String>) -> Self {
        match Self::try_parse_from(argv) {
            Ok(cli) => cli,
            Err(e) => {
                eprintln!(
                    "{}",
                    crate::style::Label::Error.plain(&format!("argument error: {e}"))
                );
                std::process::exit(2);
            }
        }
    }

    /// Resolve this CLI into the runtime `AppConfig`.
    ///
    /// This conversion lives in the `cmd` layer (not in `system::config`): it
    /// consumes the `Cli` type and calls command-name canonicalization, so
    /// placing it here keeps `system` free of any dependency on `cmd` and
    /// breaks the `system \<-\> cmd` cycle. Data flow stays one-way: `cmd -\> system`.
    pub fn to_config(&self) -> crate::system::config::AppConfig {
        use crate::system::config::{AppConfig, WorkMode};
        let cli = self;
        let log_level = match cli.log_level {
            2 => log::LevelFilter::Debug,
            3 => log::LevelFilter::Trace,
            _ => log::LevelFilter::Info,
        };
        let work_mode = WorkMode::from_str(&cli.mode).unwrap_or(WorkMode::Brom);
        AppConfig {
            log_level,
            da_path: cli.loader_path.clone(),
            preloader_path: cli.preloader_path.clone(),
            work_mode,
            da_x_speed: cli.da_x_speed,
            skip_partitions: cli.skip_partitions.clone(),
            verify: cli.verify,
            // Normalize the top-level command alias to its canonical token; unknown
            // tokens are preserved so the validator reports a precise error.
            command: cli
                .command
                .as_deref()
                .map(|c| super::spec::canonicalize_ref(c).to_string()),
            cmd_args: {
                let mut args = cli.args.clone();
                if resolved_output_format(cli).is_json() {
                    // `--json` is global: once folded into output_format it must not
                    // reach command parsers that would treat it as an unknown option.
                    args.retain(|a| a != "--json");
                }
                strip_progress_tokens(&mut args);
                args.retain(|a| a != "--no-color" && a != "--non-interactive");
                args
            },
            // Global switches may be swallowed by the args positional; accept both.
            assume_yes: cli.yes || has_flag(&cli.args, "--yes"),
            data_dir: cli.data_dir.clone(),
            sim: cli
                .sim
                .clone()
                .or_else(|| arg_value(&cli.args, "--sim"))
                .or_else(|| arg_value(&cli.args, "--port")),
            sim_state: cli
                .sim_state
                .clone()
                .or_else(|| arg_value(&cli.args, "--sim-state")),
            sim_chaos: cli.sim_chaos || has_flag(&cli.args, "--sim-chaos"),
            sim_chaos_seed: cli
                .sim_chaos_seed
                .or_else(|| arg_value(&cli.args, "--sim-chaos-seed").and_then(|v| v.parse().ok())),
            max_retries: arg_value(&cli.args, "--max-retries")
                .and_then(|v| v.parse().ok())
                .unwrap_or(cli.max_retries),
            // `--exploit` may be swallowed by the args positional too.
            exploit: {
                let from_args = arg_value(&cli.args, "--exploit");
                cli.exploit
                    .as_deref()
                    .or(from_args.as_deref())
                    .and_then(crate::core::ExploitKind::from_cli)
            },
            // Two override levels (CLI + environment); CLI wins.
            expert: cli.expert
                || has_flag(&cli.args, "--expert")
                || std::env::var("MTK_EXPERT").ok().as_deref() == Some("1"),
            // Three override levels, CLI wins; clamp 0 up to 1.
            threads: cli
                .threads
                .or_else(|| arg_value(&cli.args, "--threads").and_then(|v| v.parse().ok()))
                .or_else(|| {
                    std::env::var("MTK_THREADS")
                        .ok()
                        .and_then(|v| v.parse().ok())
                })
                .map(|n| n.max(1)),
            progress: cli
                .progress
                .clone()
                .or_else(|| arg_value(&cli.args, "--progress"))
                .or_else(|| std::env::var("MTK_PROGRESS").ok()),
            output_format: resolved_output_format(cli),
            interactive: !(cli.non_interactive || has_flag(&cli.args, "--non-interactive"))
                && std::io::IsTerminal::is_terminal(&std::io::stdin()),
        }
    }
}

/// Resolve the effective output format once: root `--format`/`--json`, then
/// flags after the command, then `MTK_JSON` / `MTK_FORMAT`, then text.
fn resolved_output_format(cli: &Cli) -> crate::output::OutputFormat {
    use crate::output::OutputFormat;
    if let Some(f) = cli
        .format
        .as_deref()
        .and_then(|v| OutputFormat::parse(v).ok())
    {
        return f;
    }
    if cli.json {
        return OutputFormat::Json;
    }
    if let Some(v) = arg_value(&cli.args, "--format")
        && let Ok(f) = OutputFormat::parse(&v)
    {
        return f;
    }
    if let Ok(f) = OutputFormat::from_args(&cli.args)
        && f.is_json()
    {
        return f;
    }
    if std::env::var("MTK_JSON")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
    {
        return OutputFormat::Json;
    }
    std::env::var("MTK_FORMAT")
        .ok()
        .and_then(|v| OutputFormat::parse(&v).ok())
        .unwrap_or_default()
}

/// Remove `--progress X`, `--progress=X` from swallowed command arguments.
fn strip_progress_tokens(args: &mut Vec<String>) {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--progress" {
            i += 2;
            continue;
        }
        if a.starts_with("--progress=") {
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    *args = out;
}

/// Look up a boolean switch (`--flag`) among the positional arguments.
fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// Look up the value of `--flag value` or `--flag=value` among the positional arguments.
fn arg_value(args: &[String], flag: &str) -> Option<String> {
    let eq = format!("{}=", flag);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == flag {
            return it.next().cloned();
        }
        if let Some(v) = a.strip_prefix(&eq) {
            return Some(v.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_after_command_are_recognised() {
        // Positional arguments swallow global switches written after the command; accept both positions.
        let args: Vec<String> = ["w", "boot_a", "x.img", "--yes", "--sim-state", "/tmp/s.bin"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(has_flag(&args, "--yes"));
        assert_eq!(
            arg_value(&args, "--sim-state").as_deref(),
            Some("/tmp/s.bin")
        );
        assert_eq!(arg_value(&args, "--sim-state=/tmp/t.bin"), None);
        let eq_args: Vec<String> = ["w", "--sim-state=/tmp/t.bin"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            arg_value(&eq_args, "--sim-state").as_deref(),
            Some("/tmp/t.bin")
        );
    }

    #[test]
    fn expert_defaults_off_and_cli_enables() {
        // Do not mutate MTK_EXPERT here: env is process-global under parallel tests.
        let cfg = Cli::default().to_config();
        assert!(!cfg.expert);
        let mut cli = Cli::default();
        cli.expert = true;
        assert!(cli.to_config().expert);
    }

    #[test]
    fn threads_resolve_cli_wins_and_zero_is_clamped() {
        // Do not mutate MTK_THREADS here: env is process-global under parallel tests.
        let base = Cli::default().to_config();
        assert_eq!(base.threads, None, "threads default to rayon auto");

        let mut cli = Cli::default();
        cli.threads = Some(6);
        cli.args = vec!["imgcheck".into(), "--threads".into(), "2".into()];
        assert_eq!(cli.to_config().threads, Some(6), "root flag wins");

        let mut cli = Cli::default();
        cli.args = vec!["imgcheck".into(), "--threads".into(), "3".into()];
        assert_eq!(cli.to_config().threads, Some(3), "swallowed args accepted");

        let mut cli = Cli::default();
        cli.threads = Some(0);
        assert_eq!(cli.to_config().threads, Some(1), "zero clamped to one");
    }

    #[test]
    fn output_format_resolves_root_then_swallowed_args() {
        use crate::output::OutputFormat;
        // Default is text.
        assert_eq!(Cli::default().to_config().output_format, OutputFormat::Text);
        // Root flag wins.
        let mut cli = Cli::default();
        cli.format = Some("json".into());
        assert_eq!(cli.to_config().output_format, OutputFormat::Json);
        // A `--format` swallowed by the args positional is still honoured.
        let mut cli2 = Cli::default();
        cli2.args = vec!["--format".into(), "json".into()];
        assert_eq!(cli2.to_config().output_format, OutputFormat::Json);
        // Invalid value is ignored (each command reports it precisely).
        let mut cli3 = Cli::default();
        cli3.format = Some("yaml".into());
        assert_eq!(cli3.to_config().output_format, OutputFormat::Text);
    }
    #[test]
    fn global_progress_and_non_interactive_flags_work_after_the_command() {
        let mut cli = Cli::default();
        cli.args = [
            "boot_a",
            "--progress",
            "json",
            "--no-color",
            "--non-interactive",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let cfg = cli.to_config();
        assert_eq!(cfg.progress.as_deref(), Some("json"));
        assert_eq!(cfg.cmd_args, vec!["boot_a".to_string()]);
        assert!(!cfg.interactive);

        let mut cli2 = Cli::default();
        cli2.args = vec!["--progress=jsonl".into(), "x".into()];
        let cfg2 = cli2.to_config();
        assert_eq!(cfg2.progress.as_deref(), Some("jsonl"));
        assert_eq!(cfg2.cmd_args, vec!["x".to_string()]);
    }
}
