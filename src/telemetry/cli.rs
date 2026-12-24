//! `telemetry` — offline, opt-in local case records (M4.1).
//!
//! Subcommands:
//!   telemetry status          show opt-in state, key source, data location
//!   telemetry on | off        enable/disable local collection (default off)
//!   telemetry keygen          generate an X25519 keypair for the aggregator
//!   telemetry preview         show a sample redacted plaintext record (review)
//!   telemetry export          seal a sample record into local JSONL (opt-in)
//!   telemetry list            count locally sealed envelopes
//!   telemetry plan            show the Worker delivery plan (dry-run, no I/O)
//!   telemetry clear           delete all local telemetry data
//!
//! No network. Envelopes are only written locally; a future milestone adds the
//! Worker-proxy upload. Follows M2 output contract (stdout data, stderr notices).

use crate::output::{Envelope, Json, OutputFormat, emit};
use crate::style::Label;
use crate::telemetry::{
    CaseRecord, Outcome, build_and_seal, current_environment, from_command, generate_keypair,
    now_timestamps, store, transport::Transport,
};

fn usage() -> String {
    "telemetry <status|on|off|keygen|preview|export|list|send|outbox|plan|clear> [--format text|json]\n\
     \n\
     Opt-in, local-first usage telemetry. Default OFF. Nothing is sent over the\n\
     network in this build: records are redacted, sealed and queued locally for\n\
     review and deletion. See SECURITY notes in the repository.\n\
     \n\
     Subcommands:\n\
       status    show opt-in state, key fingerprint, transport and data location\n\
       on / off  enable or disable local collection\n\
       keygen    generate an X25519 keypair (public to embed, private keep safe)\n\
       preview   print a sample REDACTED plaintext record for review\n\
       export    seal a sample record into the local encrypted JSONL (requires on)\n\
       list      count locally sealed envelopes\n\
       send      deliver pending envelopes via the active transport (stub: local only)\n\
       outbox    show outbox queue state\n\
       plan      show the Worker delivery plan for a sample envelope (dry-run)\n\
       clear     delete all local telemetry data\n\
     \n\
     Options:\n\
       --format text|json   Machine-readable output (default: text)"
        .to_string()
}

fn positional(args: &[String]) -> Vec<String> {
    args.iter()
        .filter(|a| !a.starts_with('-'))
        .cloned()
        .collect()
}

fn format_from(args: &[String], root: OutputFormat) -> OutputFormat {
    if let Some(v) = args
        .iter()
        .position(|a| a == "--format")
        .and_then(|i| args.get(i + 1))
    {
        return OutputFormat::parse(v).unwrap_or(root);
    }
    if let Some(a) = args.iter().find(|a| a.starts_with("--format=")) {
        let v = &a["--format=".len()..];
        return OutputFormat::parse(v).unwrap_or(root);
    }
    root
}

/// Build a deterministic sample record for preview/export demonstration.
/// A later milestone replaces this with a real captured run + planner result.
fn sample_record() -> CaseRecord {
    let (ts_unix, ts_utc) = now_timestamps();
    let env = current_environment(env!("CARGO_PKG_VERSION"), false);
    CaseRecord {
        schema_version: 1,
        timestamp_unix: ts_unix,
        timestamp_utc: ts_utc,
        env,
        chip: "MT6768".into(),
        preloader_ver: None,
        da_ver: Some("v5".into()),
        layout_digest: None,
        command_path: "doctor".into(),
        outcome: Outcome::Success,
        error_code: None,
        elapsed_ms: 120,
        case_title: from_command("doctor", "Firmware", 120),
    }
}

fn text_status() -> String {
    let opted = store::is_opted_in();
    let state = if opted { "on" } else { "off" };
    let key = if crate::telemetry::using_placeholder_key() {
        "placeholder (set MTK_TELEMETRY_PUBKEY or embed a real key)".to_string()
    } else {
        let kid = crate::telemetry::recipient_kid().unwrap_or_else(|_| "k1".into());
        let fp = crate::telemetry::recipient_fingerprint().unwrap_or_default();
        format!("configured (kid={kid}, fp={fp})")
    };
    let count = store::read_envelopes().map(|v| v.len()).unwrap_or(0);
    let outbox = crate::telemetry::transport::read_outbox()
        .map(|v| v.len())
        .unwrap_or(0);
    let transport = crate::telemetry::transport::active_transport();
    let endpoint_line = match crate::telemetry::transport::configured_endpoint() {
        Some(url) => format!("future endpoint configured (stub, inactive): {url}\n"),
        None => String::new(),
    };
    format!(
        "telemetry: {state}\nkey: {key}\ntransport: {} (network={})\ndata: {}\nsealed envelopes: {count}\noutbox entries: {outbox}\n{endpoint_line}note: stub transport only; no network upload.",
        transport.name(),
        transport.is_network(),
        store::store_path()
    )
}

/// Emit a result envelope (or error) respecting the output format.
/// `data` is `(field_name, value)` so JSON consumers get a named field rather
/// than an ambiguous nested `data.data`.
fn emit_result(
    command: &str,
    format: OutputFormat,
    text: impl Into<String>,
    data: Option<(&str, Json)>,
) {
    let mut env = Envelope::ok(command);
    if let Some((key, value)) = data {
        env = env.data(key, value);
    }
    emit::data(&env, format, &text.into());
}

fn emit_err(command: &str, format: OutputFormat, message: &str) {
    emit::error(command, message, format);
}

/// Main entry for the `telemetry` command.
pub fn cmd_telemetry(args: &[String], root_format: OutputFormat) -> Result<(), String> {
    let format = format_from(args, root_format);
    let pos = positional(args);
    let sub = pos.first().map(|s| s.as_str()).unwrap_or("status");
    let command = format!("telemetry-{sub}");

    match sub {
        "status" => {
            let opted = store::is_opted_in();
            let count = store::read_envelopes().map(|v| v.len()).unwrap_or(0);
            let data = crate::output::json_object(&[
                ("opted_in".into(), Json::b(opted)),
                (
                    "placeholder_key".into(),
                    Json::b(crate::telemetry::using_placeholder_key()),
                ),
                (
                    "key_kid".into(),
                    Json::s(crate::telemetry::recipient_kid().unwrap_or_else(|_| "k1".into())),
                ),
                (
                    "key_fingerprint".into(),
                    Json::s(crate::telemetry::recipient_fingerprint().unwrap_or_default()),
                ),
                ("data_dir".into(), Json::s(store::store_path())),
                ("envelopes".into(), Json::n(count)),
                (
                    "transport".into(),
                    Json::s(crate::telemetry::transport::active_transport().name()),
                ),
                ("network".into(), Json::b(false)),
                (
                    "endpoint".into(),
                    match crate::telemetry::transport::configured_endpoint() {
                        Some(url) => Json::s(url),
                        None => Json::raw("null"),
                    },
                ),
            ]);
            emit_result(
                "telemetry-status",
                format,
                text_status(),
                Some(("status", Json::raw(data))),
            );
            Ok(())
        }
        "on" | "off" => {
            let on = sub == "on";
            store::set_opt_in(on)?;
            emit_result(
                &command,
                format,
                format!(
                    "telemetry {} (local only)",
                    if on { "enabled" } else { "disabled" }
                ),
                Some(("enabled", Json::b(on))),
            );
            Ok(())
        }
        "keygen" => {
            let (sk, pk) = generate_keypair();
            let pk_bytes = crate::telemetry::parse_key_hex(&pk)?;
            let fp = crate::telemetry::fingerprint(&pk_bytes);
            // Private key goes to stderr (not the data stream); never logged.
            eprintln!(
                "{}",
                Label::Warn.plain("private key (save in secrets, NEVER in the binary or repo):")
            );
            eprintln!("{sk}");
            let text = format!(
                "public key (embed in tool or set MTK_TELEMETRY_PUBKEY):\n{pk}\nfingerprint (pin in docs): {fp}"
            );
            let data = crate::output::json_object(&[
                ("public_key".into(), Json::s(&pk)),
                ("fingerprint".into(), Json::s(&fp)),
            ]);
            emit_result(
                "telemetry-keygen",
                format,
                text,
                Some(("keypair", Json::raw(data))),
            );
            Ok(())
        }
        "preview" => {
            let rec = sample_record();
            let json = rec.to_json();
            if format == OutputFormat::Json {
                // Structured preview in the envelope data field.
                emit_result(
                    "telemetry-preview",
                    format,
                    json.clone(),
                    Some(("record", Json::raw(json))),
                );
            } else {
                // Human preview to stdout; warn to stderr that it is plaintext.
                eprintln!(
                    "{}",
                    Label::Info.plain("redacted plaintext preview (not encrypted, not sent)")
                );
                emit_result("telemetry-preview", format, json, None);
            }
            Ok(())
        }
        "export" => {
            if !store::is_opted_in() {
                emit_err(
                    "telemetry-export",
                    format,
                    "telemetry is off; run `telemetry on` first (default is off)",
                );
                return Ok(());
            }
            let rec = sample_record();
            let sealed = build_and_seal(&rec)?;
            store::append_envelope(&sealed)?;
            let count = store::read_envelopes()?.len();
            if crate::telemetry::using_placeholder_key() {
                eprintln!(
                    "{}",
                    Label::Warn.plain("using placeholder key: envelopes cannot be decrypted; run `telemetry keygen` and embed the real public key")
                );
            }
            emit_result(
                "telemetry-export",
                format,
                format!("sealed 1 envelope locally (total {count}); no network"),
                Some(("count", Json::n(count))),
            );
            Ok(())
        }
        "list" => {
            let count = store::read_envelopes()?.len();
            emit_result(
                "telemetry-list",
                format,
                format!("{count} sealed envelopes"),
                Some(("count", Json::n(count))),
            );
            Ok(())
        }
        "send" => {
            if !store::is_opted_in() {
                emit_err(
                    "telemetry-send",
                    format,
                    "telemetry is off; run `telemetry on` first (default is off)",
                );
                return Ok(());
            }
            let envelopes = store::read_envelopes()?;
            let transport = crate::telemetry::transport::active_transport();
            let mut queued = 0usize;
            let mut last_outcome = "";
            for env in &envelopes {
                let outcome = transport.submit(env)?;
                last_outcome = outcome.as_str();
                if outcome == crate::telemetry::transport::SubmitOutcome::QueuedLocally
                    || outcome == crate::telemetry::transport::SubmitOutcome::PlannedForWorker
                {
                    queued += 1;
                }
            }
            eprintln!(
                "{}",
                Label::Warn.plain(
                    "stub transport: queued locally, no network upload (cloud backend not configured)"
                )
            );
            emit_result(
                "telemetry-send",
                format,
                format!(
                    "{queued} envelope(s) queued via {} (outcome={last_outcome}, no network)",
                    transport.name()
                ),
                Some(("queued", Json::n(queued))),
            );
            Ok(())
        }
        "plan" => match crate::telemetry::transport::WorkerConfig::from_env() {
            None => {
                emit_err(
                    "telemetry-plan",
                    format,
                    "no HTTPS endpoint configured (set MTK_TELEMETRY_ENDPOINT)",
                );
                Ok(())
            }
            Some(cfg) => {
                let env = build_and_seal(&sample_record())?;
                let plan = crate::telemetry::transport::DeliveryPlan::new(&cfg, &env)?;
                let json = plan.to_json();
                emit_result(
                    "telemetry-plan",
                    format,
                    format!(
                        "dry-run plan: POST {} (kid={}, body={}B, no network)",
                        plan.endpoint, plan.kid, plan.body_len
                    ),
                    Some(("plan", Json::raw(json))),
                );
                Ok(())
            }
        },
        "outbox" => {
            let entries = crate::telemetry::transport::read_outbox()?;
            let data = crate::output::json_object(&[
                (
                    "transport".into(),
                    Json::s(crate::telemetry::transport::active_transport().name()),
                ),
                ("entries".into(), Json::n(entries.len())),
                ("network".into(), Json::b(false)),
            ]);
            emit_result(
                "telemetry-outbox",
                format,
                format!("{} outbox entries (stub, no network)", entries.len()),
                Some(("outbox", Json::raw(data))),
            );
            Ok(())
        }
        "clear" => {
            store::clear()?;
            emit_result(
                "telemetry-clear",
                format,
                "local telemetry data removed",
                Some(("cleared", Json::b(true))),
            );
            Ok(())
        }
        _ => {
            emit_err("telemetry", format, &format!("unknown subcommand: {sub}"));
            eprintln!("{}", usage());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_lists_all_subcommands() {
        let u = usage();
        for s in [
            "status", "on", "off", "keygen", "preview", "export", "list", "send", "outbox", "plan",
            "clear",
        ] {
            assert!(u.contains(s), "usage missing {s}");
        }
    }

    #[test]
    fn format_from_root_and_local() {
        let args: Vec<String> = vec!["export".into(), "--format".into(), "json".into()];
        assert_eq!(format_from(&args, OutputFormat::Text), OutputFormat::Json);
        let args2: Vec<String> = vec!["status".into()];
        assert_eq!(format_from(&args2, OutputFormat::Json), OutputFormat::Json);
    }

    #[test]
    fn sample_record_is_redactable() {
        let rec = sample_record();
        assert!(crate::telemetry::validate(&rec).is_ok());
    }
}
