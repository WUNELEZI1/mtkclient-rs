//! Machine-readable capability manifest (`capabilities` / `--capabilities`).
//!
//! A toolbox calls this once at startup to discover the binary version, the
//! command surface, which commands are offline-only or JSON-native, the global
//! flags / env / config keys, and the stable exit-code and error taxonomy.
//! Everything is pure data derived from the spec registry and static tables;
//! no device access and no filesystem I/O.

use crate::cmd::spec::COMMANDS;
use crate::output::{Envelope, Json, OutputFormat, emit, exit};
use std::fmt::Write as _;

mod config;
mod manifest;

pub use config::print_effective;
pub use manifest::{ENV_VARS, GLOBAL_FLAGS, JSON_NATIVE, OFFLINE};

use manifest::command_entry;

/// Build the manifest JSON object (used by the envelope's `data`).
pub fn manifest_json() -> String {
    let mut out = String::from("{\"name\":\"mtkclient-rs\",");
    let _ = write!(
        out,
        "\"version\":\"{}\",\"schema_version\":1,",
        env!("CARGO_PKG_VERSION")
    );
    let _ = write!(
        out,
        "\"platform\":{{\"os\":\"{}\",\"arch\":\"{}\"}},",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    out.push_str("\"envelope\":{\"schema_version\":1,\"stdout\":\"single strict-JSON object\",\"stderr\":\"progress, warnings and diagnostics\"},");
    out.push_str("\"serve\":{\"protocols\":[\"jsonl\",\"jsonrpc-2.0\",\"mcp\"],\"methods\":[\"ping\",\"capabilities\",\"command\",\"initialize\",\"tools/list\",\"tools/call\",\"shutdown\"],\"batch\":true},");

    out.push_str("\"commands\":[");
    for (i, spec) in COMMANDS.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&command_entry(spec));
    }
    out.push_str("],");

    out.push_str("\"global_flags\":[");
    for (i, (name, value, summary)) in GLOBAL_FLAGS.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"name\":\"{}\",\"value\":\"{}\",\"summary\":\"{}\"}}",
            name,
            value,
            crate::output::json_escape(summary)
        );
    }
    out.push_str("],");

    out.push_str("\"env\":[");
    for (i, (name, summary)) in ENV_VARS.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"name\":\"{}\",\"summary\":\"{}\"}}",
            name,
            crate::output::json_escape(summary)
        );
    }
    out.push_str("],");

    out.push_str("\"config_keys\":[");
    for (i, (key, flag)) in crate::system::profile::CONFIG_KEYS.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"key\":\"{}\",\"flag\":\"{}\"}}",
            key,
            crate::output::json_escape(flag)
        );
    }
    out.push_str("],");

    let _ = write!(out, "\"errors\":{},", exit::catalog_json());
    out.push_str("\"exit_codes\":[");
    let mut seen: Vec<i32> = Vec::new();
    for f in exit::CATALOG {
        if seen.contains(&f.exit) {
            continue;
        }
        if !seen.is_empty() {
            out.push(',');
        }
        seen.push(f.exit);
        let _ = write!(out, "{{\"code\":{},\"means\":\"{}\"}}", f.exit, f.code);
    }
    let _ = write!(out, "],\"exit_ok\":{}}}", exit::EXIT_OK);
    out
}

fn render_text() -> String {
    let mut s = format!(
        "mtkclient-rs {} — capability manifest\nschema_version: 1\nplatform: {} / {}\n\nCommands:\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    for spec in COMMANDS {
        let offline = if OFFLINE.contains(&spec.name) {
            "offline"
        } else {
            "device"
        };
        let json = if JSON_NATIVE.contains(&spec.name) {
            "json"
        } else {
            "text"
        };
        let _ = writeln!(
            s,
            "  {:<14} {:<8} {:<8} {:<8} {:<6} {}",
            spec.name,
            spec.group.token(),
            spec.risk.token(),
            offline,
            json,
            spec.summary
        );
    }
    s.push_str("\nExit codes: 0 ok, 1 generic, 2 usage, 3 not_found, 4 permission, 5 timeout, 6 conflict, 7 unsupported, 8 cancelled, 9 device, 10 security\n");
    s
}

/// `capabilities [--format text|json] [--json]` (offline, no device).
/// `default_format` is used when the args contain no explicit format flag.
pub fn cmd_capabilities(args: &[String], default_format: OutputFormat) -> Result<(), String> {
    let explicit = args
        .iter()
        .any(|a| a == "--format" || a.starts_with("--format=") || a == "--json");
    let fmt = if explicit {
        OutputFormat::from_args(args)?
    } else {
        default_format
    };
    match fmt {
        OutputFormat::Json => {
            let env = Envelope::ok("capabilities").data("manifest", Json::raw(manifest_json()));
            emit::data(&env, fmt, "");
        }
        OutputFormat::Text => print!("{}", render_text()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_offline_and_json_list_entry_is_registered() {
        for name in OFFLINE.iter().chain(JSON_NATIVE.iter()) {
            assert!(
                COMMANDS.iter().any(|c| c.name == *name),
                "manifest lists unregistered command: {name}"
            );
        }
    }

    #[test]
    fn manifest_contains_all_registered_commands_and_taxonomy() {
        let m = manifest_json();
        for spec in COMMANDS {
            assert!(
                m.contains(&format!("\"name\":\"{}\"", spec.name)),
                "manifest missing command {}",
                spec.name
            );
        }
        assert!(m.contains("\"exit_codes\":["));
        assert!(m.contains("\"code\":\"timeout\""));
        assert!(m.contains("\"config_keys\":["));
        assert!(m.contains("\"global_flags\":["));
        assert!(m.contains("\"offline\":true"));
        assert!(m.contains("\"json\":true"));
        assert!(m.contains("\"json_shape\":\"envelope\""));
        assert!(m.contains("\"json_shape\":\"report\""));
    }

    #[test]
    fn text_and_json_rendering_work_for_capabilities() {
        let fmt = OutputFormat::from_args(&["--json".to_string()]).unwrap();
        assert_eq!(fmt, OutputFormat::Json);
        let text = render_text();
        assert!(text.contains("capabilities"));
        assert!(text.contains("Exit codes:"));
    }
}
