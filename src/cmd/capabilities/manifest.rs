//! Static capability tables and JSON helpers (data only).

use crate::cmd::spec::CommandSpec;
use std::fmt::Write as _;

/// Commands that never touch USB/DA (intercepted in the offline dispatcher).
pub const OFFLINE: &[&str] = &[
    "zpd",
    "patch",
    "heapb8",
    "genkey",
    "cryptinfo",
    "imgcheck",
    "inspect",
    "diff",
    "preflight",
    "exploit",
    "strategy",
    "guide",
    "recipe",
    "telemetry",
    "cases",
    "remote",
    "serial",
    "commands",
    "capabilities",
    "boot",
    "proinfo",
    "plan",
    "avb",
    "replay",
    "helpall",
    "doctor",
    "fix",
    "twin",
    "snapshot",
    "devdb",
    "diagpack",
    "serve",
];

/// Commands that can emit a strict-JSON envelope when asked with `--json` /
/// `--format json`. Commands not listed here only produce human text.
pub const JSON_NATIVE: &[&str] = &[
    "capabilities",
    "commands",
    "doctor",
    "fix",
    "imgcheck",
    "inspect",
    "patch",
    "recipe",
    "remote",
    "cases",
    "telemetry",
    "zpd",
    "strategy",
    "twin",
    "snapshot",
    "devdb",
    "diagpack",
];

/// Global flags accepted before the command (some also work after it).
pub const GLOBAL_FLAGS: &[(&str, &str, &str)] = &[
    (
        "--format",
        "text|json",
        "output format; `--json` is a shorthand for `--format json`",
    ),
    (
        "--json",
        "flag",
        "shorthand for `--format json`; accepted anywhere in argv",
    ),
    (
        "--yes",
        "flag",
        "auto-approve safe/standard confirmations (L0/L1); elevated levels still prompt",
    ),
    (
        "--non-interactive",
        "flag",
        "never read stdin for confirmation; requires --yes for writes",
    ),
    (
        "--quiet",
        "flag",
        "suppress info logs; errors and the final result remain",
    ),
    (
        "--quiet_dump",
        "flag",
        "suppress the progress bar and USB read logs",
    ),
    (
        "--no-color",
        "flag",
        "disable ANSI colors (also honours NO_COLOR)",
    ),
    (
        "--progress",
        "text|json|none",
        "progress output: ANSI bar, NDJSON events on stderr, or silent",
    ),
    ("--log", "1..3", "log level: 1=INFO 2=DEBUG 3=TRACE"),
    ("--log_file", "FILE", "tee all logs to a file (append)"),
    (
        "--usb_log",
        "flag",
        "write the USB traffic trace to usb_debug.log",
    ),
    (
        "--trace_capacity",
        "N",
        "in-process ring-log capacity (default 20000)",
    ),
    (
        "--dump_trace",
        "FILE",
        "export the ring log as JSONL at exit",
    ),
    (
        "--threads",
        "0..1024",
        "worker threads for CPU-only parallel maps",
    ),
    (
        "--expert",
        "flag",
        "reveal developer commands in help/listings",
    ),
    ("--language", "LANG", "UI language (e.g. zh-CN, en)"),
    (
        "--config",
        "FILE",
        "load defaults from a TOML-subset config file",
    ),
    ("--no-config", "flag", "ignore --config and MTK_CONFIG"),
    (
        "--capabilities",
        "flag",
        "print this manifest as JSON and exit",
    ),
    (
        "--print-config",
        "flag",
        "print the effective resolved configuration and exit",
    ),
    ("--mode", "brom|preloader|auto", "connection mode"),
    (
        "--exploit",
        "KIND",
        "exploit technique (see `exploit list`)",
    ),
    ("--da", "FILE", "DA loader file"),
    ("--da2", "FILE", "DA2 file"),
    ("--preloader", "FILE", "preloader file"),
    ("--da_x_speed", "1..3", "DA load speed"),
    ("--data-dir", "DIR", "override the data directory"),
    ("--skip", "p1,p2", "partitions skipped by `rl`"),
    ("--verify", "flag", "verify after writing"),
    (
        "--no_elevate",
        "flag",
        "skip the administrator elevation check",
    ),
    (
        "--patch_da",
        "true|false",
        "patch the DA before upload (default true)",
    ),
    (
        "--max-retries",
        "N",
        "transient read-timeout retry count (default 3)",
    ),
    ("--sim", "SPEC", "offline simulation preset/profile/mock://"),
    ("--sim-state", "FILE", "simulated flash-state file"),
    ("--sim-chaos", "flag", "chaos fault injection in simulation"),
    ("--sim-chaos-seed", "N", "chaos seed (reproducible faults)"),
    ("--help", "flag", "show help and exit"),
    ("--version", "flag", "show version and exit"),
];

/// Environment variables understood by the binary.
pub const ENV_VARS: &[(&str, &str)] = &[
    ("MTK_JSON", "set to 1 to default to JSON output"),
    ("MTK_FORMAT", "default output format (text|json)"),
    (
        "MTK_CONFIG",
        "config file path (lower precedence than --config)",
    ),
    ("MTK_NO_COLOR", "set to 1 to disable ANSI colors"),
    ("NO_COLOR", "standard no-color convention"),
    ("MTK_EXPERT", "set to 1 to reveal developer commands"),
    ("MTK_THREADS", "default worker-thread count"),
    ("MTK_PARTITIONS_CONFIG", "partition override TOML path"),
];

pub(super) fn json_str_array(items: &[&str]) -> String {
    let mut out = String::from("[");
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\"", crate::output::json_escape(s));
    }
    out.push(']');
    out
}

/// Shape of the JSON written on stdout when `json` support is advertised:
/// `envelope` = standard `{schema_version, command, status, data, ...}`;
/// `report` = command-specific object (doctor/fix); `array` = JSON array.
fn json_shape(name: &str) -> &'static str {
    match name {
        "doctor" | "fix" => "report",
        "imgcheck" | "commands" => "array",
        "capabilities" | "inspect" | "patch" | "recipe" | "remote" | "cases" | "telemetry"
        | "zpd" | "strategy" | "twin" | "snapshot" | "devdb" | "diagpack" => "envelope",
        _ => "none",
    }
}

pub(super) fn command_entry(spec: &CommandSpec) -> String {
    let aliases = json_str_array(spec.aliases);
    let offline = OFFLINE.contains(&spec.name);
    let json = JSON_NATIVE.contains(&spec.name);
    format!(
        "{{\"name\":\"{}\",\"aliases\":{},\"group\":\"{}\",\"risk\":\"{}\",\"audience\":\"{}\",\
         \"summary\":\"{}\",\"offline\":{},\"json\":{},\"json_shape\":\"{}\"}}",
        spec.name,
        aliases,
        spec.group.token(),
        spec.risk.token(),
        crate::cmd::spec::audience_token(spec.audience),
        crate::output::json_escape(spec.summary),
        offline,
        json,
        json_shape(spec.name)
    )
}
