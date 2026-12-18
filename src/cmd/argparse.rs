//! Zero-dependency CLI argument parser (replaces `clap` derive).
//!
//! It deliberately reproduces the exact semantics the project relied on:
//!
//! - Root flags are parsed **only before** the first positional token (the
//!   command). Everything after the command goes into `Cli::args` verbatim,
//!   including tokens that look like `--flag` (clap's
//!   `allow_hyphen_values = true` on the trailing `Vec<String>`). This is the
//!   single most important behavior: `system::config::AppConfig::from_cli`
//!   relies on it and explicitly re-reads `--yes`/`--sim-state`/`--exploit`
//!   from `args`. Changing it would silently break those switches.
//! - `--flag value` and `--flag=value` are both accepted.
//! - Boolean switches take no value; a bare `--flag` sets them true.
//! - Typed values (`u8`/`u32`/`u64`/`usize`) are parsed with a clear error.
//! - Defaults mirror the old `#[arg(default_value_t = ...)]` attributes.
//!
//! `--help` / `-h` / `--version` are handled by `main` before this parser runs,
//! so there is no help/usage rendering here (matching the previous effective
//! behavior).

use super::cli::{Cli, ExploitKind};

/// Parse error carrying a human-readable message (clap used to print + exit 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// Pull the value for a flag: from `--flag=VALUE` (inline) or the next argv token.
fn take_value<'a>(
    args: &'a [String],
    i: &mut usize,
    inline: Option<&'a str>,
    flag: &str,
) -> Result<&'a str, ParseError> {
    match inline {
        Some(v) => Ok(v),
        None => {
            *i += 1;
            args.get(*i)
                .map(String::as_str)
                .ok_or_else(|| ParseError(format!("{flag} is missing a value")))
        }
    }
}

fn parse_typed<T: std::str::FromStr>(raw: &str, flag: &str) -> Result<T, ParseError> {
    raw.parse::<T>()
        .map_err(|_| ParseError(format!("Argument '{raw}' for {flag} is not a valid number")))
}

/// Parse an argv slice (including `argv[0]`) into [`Cli`].
pub fn parse_from(argv: Vec<String>) -> Result<Cli, ParseError> {
    let mut cli = Cli::default();
    let args = &argv;
    let mut i = 1usize;

    while i < args.len() {
        let tok = args[i].as_str();

        // The first non-flag token is the command. Everything after it is raw args.
        if !tok.starts_with('-') {
            cli.command = Some(tok.to_string());
            cli.args.extend_from_slice(&args[i + 1..]);
            break;
        }

        // Split --flag=value into (name, inline value).
        let (name, inline): (&str, Option<&str>) = match tok.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (tok, None),
        };

        // Helper macros to reduce repetition (opt vs plain fields differ in type).
        macro_rules! str_opt {
            ($field:ident, $flag:literal) => {{
                let v = take_value(args, &mut i, inline, $flag)?;
                cli.$field = Some(v.to_string());
            }};
        }
        macro_rules! bool_flag {
            ($field:ident, $flag:literal) => {{
                debug_assert_eq!(name, $flag);
                cli.$field = true;
            }};
        }
        macro_rules! typed_opt {
            ($field:ident, $flag:literal, $ty:ty) => {{
                let v = take_value(args, &mut i, inline, $flag)?;
                cli.$field = Some(parse_typed::<$ty>(v, $flag)?);
            }};
        }
        macro_rules! typed_plain {
            ($field:ident, $flag:literal, $ty:ty) => {{
                let v = take_value(args, &mut i, inline, $flag)?;
                cli.$field = parse_typed::<$ty>(v, $flag)?;
            }};
        }

        match name {
            "--da2" => str_opt!(da2_path, "--da2"),
            "--preloader" => str_opt!(preloader_path, "--preloader"),
            "--da" => str_opt!(loader_path, "--da"),
            "--parttype" => str_opt!(parttype, "--parttype"),
            "--offset" => typed_opt!(offset, "--offset", u64),
            "--length" => typed_opt!(length, "--length", u64),
            "--sector" => typed_opt!(sector, "--sector", u32),
            "--sectors" => typed_opt!(sectors, "--sectors", u32),
            "--verify" => bool_flag!(verify, "--verify"),
            "--log" => typed_plain!(log_level, "--log", u8),
            "--quiet" => bool_flag!(quiet, "--quiet"),
            "--quiet_dump" => bool_flag!(quiet_dump, "--quiet_dump"),
            "--usb_log" => bool_flag!(usb_log, "--usb_log"),
            "--log_file" => str_opt!(log_file, "--log_file"),
            "--trace_capacity" => typed_opt!(trace_capacity, "--trace_capacity", usize),
            "--dump_trace" => str_opt!(dump_trace, "--dump_trace"),
            "--patch_da" => {
                let v = take_value(args, &mut i, inline, "--patch_da")?;
                cli.patch_da = match v {
                    "true" | "1" => true,
                    "false" | "0" => false,
                    _ => {
                        return Err(ParseError(format!(
                            "Invalid --patch_da argument '{v}' (true/false)"
                        )));
                    }
                };
            }
            "--no_elevate" => bool_flag!(no_elevate, "--no_elevate"),
            "--mode" => {
                let v = take_value(args, &mut i, inline, "--mode")?;
                if !matches!(
                    v.to_ascii_lowercase().as_str(),
                    "brom" | "preloader" | "auto"
                ) {
                    return Err(ParseError(format!(
                        "Invalid --mode argument '{v}' (brom/preloader/auto)"
                    )));
                }
                cli.mode = v.to_ascii_lowercase();
            }
            "--exploit" => {
                let v = take_value(args, &mut i, inline, "--exploit")?;
                // Accept every registry technique + CVE alias; see `exploit list`.
                if ExploitKind::from_cli(v).is_none() {
                    return Err(ParseError(format!(
                        "Invalid --exploit argument '{v}'; use `exploit list` to list all techniques; common values: kamakiri2/carbonara/heapb8/cve-20069"
                    )));
                }
                cli.exploit = Some(v.to_string());
            }
            "--da_x_speed" => {
                let v = take_value(args, &mut i, inline, "--da_x_speed")?;
                let speed = parse_typed::<u8>(v, "--da_x_speed")?;
                if !(1..=3).contains(&speed) {
                    return Err(ParseError("--da_x_speed must be in 1..=3".into()));
                }
                cli.da_x_speed = speed;
            }
            "--skip" => str_opt!(skip_partitions, "--skip"),
            "--data-dir" => str_opt!(data_dir, "--data-dir"),
            "--yes" => bool_flag!(yes, "--yes"),
            "--expert" => bool_flag!(expert, "--expert"),
            "--threads" => {
                let v = take_value(args, &mut i, inline, "--threads")?;
                let n = parse_typed::<usize>(v, "--threads")?;
                // A generous upper bound prevents accidental oversubscription
                // (e.g. `--threads 100000`) while leaving real many-core hosts usable.
                if n > 1024 {
                    return Err(ParseError("--threads must be in 0..=1024".into()));
                }
                cli.threads = Some(n);
            }
            "--sim" | "--port" => str_opt!(sim, "--sim"),
            "--sim-state" => str_opt!(sim_state, "--sim-state"),
            "--sim-chaos" => bool_flag!(sim_chaos, "--sim-chaos"),
            "--sim-chaos-seed" => typed_opt!(sim_chaos_seed, "--sim-chaos-seed", u64),
            "--max-retries" => typed_plain!(max_retries, "--max-retries", u32),
            "--format" => {
                let v = take_value(args, &mut i, inline, "--format")?;
                if !matches!(v.to_ascii_lowercase().as_str(), "text" | "json") {
                    return Err(ParseError(format!(
                        "Invalid --format argument '{v}' (text|json)"
                    )));
                }
                cli.format = Some(v.to_ascii_lowercase());
            }
            // Unknown root flag: mirror clap's strict behavior (error, don't silently ignore).
            other => {
                return Err(ParseError(format!("Unknown option: {other}")));
            }
        }
        i += 1;
    }

    Ok(cli)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(rest: &[&str]) -> Vec<String> {
        let mut a = vec!["mtkclient-rs".to_string()];
        a.extend(rest.iter().map(|s| s.to_string()));
        a
    }

    // ---- defaults -------------------------------------------------------

    #[test]
    fn defaults_match_old_clap_attributes() {
        let cli = parse_from(argv(&[])).unwrap();
        assert_eq!(cli.log_level, 1);
        assert!(!cli.quiet);
        assert!(!cli.quiet_dump);
        assert!(!cli.usb_log);
        assert!(cli.patch_da);
        assert!(!cli.no_elevate);
        assert_eq!(
            cli.mode, "auto",
            "The beginner-friendly default should be auto-detection"
        );
        assert_eq!(cli.da_x_speed, 3);
        assert!(!cli.sim_chaos);
        assert_eq!(cli.max_retries, 3);
        assert_eq!(cli.threads, None, "threads default to rayon auto");
        assert!(cli.command.is_none());
        assert!(cli.args.is_empty());
        assert!(cli.da2_path.is_none());
    }

    // ---- flag forms -----------------------------------------------------

    #[test]
    fn separate_and_inline_values_are_equivalent() {
        let sep = parse_from(argv(&["--offset", "4096", "--log", "2"])).unwrap();
        let inline = parse_from(argv(&["--offset=4096", "--log=2"])).unwrap();
        assert_eq!(sep.offset, Some(4096));
        assert_eq!(inline.offset, Some(4096));
        assert_eq!(sep.log_level, 2);
        assert_eq!(inline.log_level, 2);
    }

    #[test]
    fn boolean_switches_take_no_value() {
        let cli = parse_from(argv(&["--verify", "--quiet", "--yes", "--sim-chaos"])).unwrap();
        assert!(cli.verify);
        assert!(cli.quiet);
        assert!(cli.yes);
        assert!(cli.sim_chaos);
    }

    #[test]
    fn format_flag_is_parsed_before_command_and_validated() {
        // Root position: before the command -> parsed into Cli::format.
        let cli = parse_from(argv(&["--format", "json", "recipe", "list"])).unwrap();
        assert_eq!(cli.format.as_deref(), Some("json"));
        assert_eq!(cli.command.as_deref(), Some("recipe"));
        // `--format=json` form is also accepted.
        let cli2 = parse_from(argv(&["--format=text", "doctor"])).unwrap();
        assert_eq!(cli2.format.as_deref(), Some("text"));
        // Invalid values are rejected at the root.
        assert!(parse_from(argv(&["--format", "xml", "doctor"])).is_err());
        // After the command it is swallowed into args verbatim (M2 commands
        // parse it themselves).
        let cli3 = parse_from(argv(&["doctor", "--format", "json"])).unwrap();
        assert_eq!(cli3.format, None);
        assert_eq!(cli3.args, vec!["--format", "json"]);
    }

    #[test]
    fn expert_flag_is_parsed_before_command() {
        let cli = parse_from(argv(&["--expert", "doctor", "--format", "json"])).unwrap();
        assert!(cli.expert);
        assert_eq!(cli.command.as_deref(), Some("doctor"));
        // Flags after the command still land in args verbatim (allow_hyphen_values).
        assert_eq!(cli.args, vec!["--format", "json"]);
        assert!(!parse_from(argv(&["doctor"])).unwrap().expert);
    }

    #[test]
    fn all_root_flags_parse() {
        let cli = parse_from(argv(&[
            "--da2",
            "da2.bin",
            "--preloader",
            "pre.bin",
            "--da",
            "da.bin",
            "--parttype",
            "eMMC",
            "--offset",
            "1",
            "--length",
            "2",
            "--sector",
            "3",
            "--sectors",
            "4",
            "--log_file",
            "log.txt",
            "--trace_capacity",
            "500",
            "--dump_trace",
            "trace.jsonl",
            "--mode",
            "preloader",
            "--exploit",
            "carbonara",
            "--da_x_speed",
            "2",
            "--threads",
            "8",
            "--skip",
            "userdata,metadata",
            "--data-dir",
            "/tmp/data",
            "--sim",
            "v6",
            "--sim-state",
            "state.bin",
            "--sim-chaos-seed",
            "42",
            "--max-retries",
            "7",
        ]))
        .unwrap();
        assert_eq!(cli.da2_path.as_deref(), Some("da2.bin"));
        assert_eq!(cli.preloader_path.as_deref(), Some("pre.bin"));
        assert_eq!(cli.loader_path.as_deref(), Some("da.bin"));
        assert_eq!(cli.parttype.as_deref(), Some("eMMC"));
        assert_eq!(cli.offset, Some(1));
        assert_eq!(cli.length, Some(2));
        assert_eq!(cli.sector, Some(3));
        assert_eq!(cli.sectors, Some(4));
        assert_eq!(cli.log_file.as_deref(), Some("log.txt"));
        assert_eq!(cli.trace_capacity, Some(500));
        assert_eq!(cli.dump_trace.as_deref(), Some("trace.jsonl"));
        assert_eq!(cli.mode, "preloader");
        assert_eq!(cli.exploit.as_deref(), Some("carbonara"));
        assert_eq!(cli.da_x_speed, 2);
        assert_eq!(cli.threads, Some(8));
        assert_eq!(cli.skip_partitions.as_deref(), Some("userdata,metadata"));
        assert_eq!(cli.data_dir.as_deref(), Some("/tmp/data"));
        assert_eq!(cli.sim.as_deref(), Some("v6"));
        assert_eq!(cli.sim_state.as_deref(), Some("state.bin"));
        assert_eq!(cli.sim_chaos_seed, Some(42));
        assert_eq!(cli.max_retries, 7);
    }

    #[test]
    fn port_is_alias_for_sim() {
        let cli = parse_from(argv(&["--port", "mock://v6"])).unwrap();
        assert_eq!(cli.sim.as_deref(), Some("mock://v6"));
    }

    #[test]
    fn mode_is_validated_and_normalized() {
        assert_eq!(parse_from(argv(&["--mode", "AUTO"])).unwrap().mode, "auto");
        assert_eq!(
            parse_from(argv(&["--mode", "Preloader"])).unwrap().mode,
            "preloader"
        );
        assert!(parse_from(argv(&["--mode", "typo"])).is_err());
    }

    #[test]
    fn exploit_accepts_full_registry() {
        for name in [
            "cve-20069",
            "CVE-2022-20069",
            "cve-2023-20696",
            "heapb8",
            "amonet",
            "hashimoto",
        ] {
            assert!(
                parse_from(argv(&["--exploit", name])).is_ok(),
                "Should accept --exploit {name}"
            );
        }
        assert!(parse_from(argv(&["--exploit", "nonsense"])).is_err());
    }

    // ---- the critical allow_hyphen_values behavior ----------------------

    #[test]
    fn command_swallows_everything_after_it() {
        // This is the #1 semantics to preserve: tokens after the command,
        // even --flag-shaped ones, go verbatim into `args`. AppConfig::from_cli
        // re-reads --yes/--sim-state/--exploit from there.
        let cli = parse_from(argv(&[
            "r",
            "boot",
            "boot.img",
            "--yes",
            "--sim-state",
            "s.bin",
            "--exploit",
            "heapb8",
        ]))
        .unwrap();
        assert_eq!(cli.command.as_deref(), Some("r"));
        assert_eq!(
            cli.args,
            vec![
                "boot",
                "boot.img",
                "--yes",
                "--sim-state",
                "s.bin",
                "--exploit",
                "heapb8"
            ]
        );
        // Root-level fields stay at defaults — the swallowed flags did NOT set them.
        assert!(!cli.yes);
        assert!(cli.sim_state.is_none());
        assert!(cli.exploit.is_none());
    }

    #[test]
    fn root_flags_before_command_are_parsed() {
        let cli = parse_from(argv(&["--quiet", "--log", "3", "printgpt"])).unwrap();
        assert!(cli.quiet);
        assert_eq!(cli.log_level, 3);
        assert_eq!(cli.command.as_deref(), Some("printgpt"));
        assert!(cli.args.is_empty());
    }

    #[test]
    fn negative_number_after_command_is_not_a_flag() {
        // A hyphen-leading token after the command must still land in args
        // (clap allow_hyphen_values), not be treated as an unknown root flag.
        let cli = parse_from(argv(&["poke", "0x1000", "--", "-1"])).unwrap();
        assert_eq!(cli.command.as_deref(), Some("poke"));
        assert_eq!(cli.args, vec!["0x1000", "--", "-1"]);
    }

    // ---- validation -----------------------------------------------------

    #[test]
    fn rejects_bad_exploit() {
        assert!(parse_from(argv(&["--exploit", "nonsense"])).is_err());
    }

    #[test]
    fn rejects_da_x_speed_out_of_range() {
        assert!(parse_from(argv(&["--da_x_speed", "0"])).is_err());
        assert!(parse_from(argv(&["--da_x_speed", "4"])).is_err());
        assert!(parse_from(argv(&["--da_x_speed", "1"])).is_ok());
        assert!(parse_from(argv(&["--da_x_speed", "3"])).is_ok());
    }

    #[test]
    fn rejects_non_numeric_and_missing_values() {
        assert!(parse_from(argv(&["--offset", "abc"])).is_err());
        assert!(parse_from(argv(&["--offset"])).is_err());
        assert!(parse_from(argv(&["--log=xyz"])).is_err());
    }

    #[test]
    fn rejects_unknown_option() {
        assert!(parse_from(argv(&["--definitely-not-a-flag"])).is_err());
    }

    #[test]
    fn patch_da_accepts_bool_forms() {
        assert!(!parse_from(argv(&["--patch_da", "false"])).unwrap().patch_da);
        assert!(!parse_from(argv(&["--patch_da=0"])).unwrap().patch_da);
        assert!(parse_from(argv(&["--patch_da", "true"])).unwrap().patch_da);
        assert!(parse_from(argv(&["--patch_da=1"])).unwrap().patch_da);
        assert!(parse_from(argv(&["--patch_da", "yes"])).is_err());
    }

    #[test]
    fn typed_overflow_is_an_error() {
        // u8 log level overflows.
        assert!(parse_from(argv(&["--log", "256"])).is_err());
    }

    #[test]
    fn threads_is_bounded_and_inline_form_works() {
        assert_eq!(
            parse_from(argv(&["--threads", "4"])).unwrap().threads,
            Some(4)
        );
        assert_eq!(parse_from(argv(&["--threads=0"])).unwrap().threads, Some(0));
        assert!(parse_from(argv(&["--threads", "1025"])).is_err());
        assert!(parse_from(argv(&["--threads", "abc"])).is_err());
        assert!(parse_from(argv(&["--threads"])).is_err());
    }
}
