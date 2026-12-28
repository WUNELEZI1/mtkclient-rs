//! Experimental patch commands: `patch boot magisk` and `patch lk unlock`.
//!
//! Both are offline-first and never bypass the M0 authorization sandbox: the
//! patched image is written locally first, and flashing requires an explicit
//! prompt (device mode) followed by the standard `w` M0-authorized write.

mod boot_args;
pub mod boot_magisk;

use std::path::{Path, PathBuf};

use crate::da::DAXFlash;
use crate::security::{lk, zpd};
use crate::system::config::AppConfig;

const USAGE: &str = "Usage:\n\
  patch boot inspect <boot.img>
  patch boot magisk <boot.img|boot_a|boot_b> [--slot a|b] [--out <path>] [--magisk-apk <apk>] [--adb [--adb-port 5555] [--adb-insecure] [--adb-su]] [--script <sh>] [--flash] [--yes] [--format text|json]\n\
  patch lk unlock <lk.img> [out.img] [--zpd <model>] [--format text|json]\n\
Both commands are EXPERIMENTAL and do not flash unless explicitly confirmed.";

/// Offline entry point (no device connected).
pub fn cmd_patch_offline(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    match args.first().map(|s| s.as_str()) {
        Some("lk") => cmd_lk_unlock(&args[1..]),
        Some("boot") => match args.get(1).map(|s| s.as_str()) {
            Some("inspect") => boot_magisk::cmd_boot_inspect(&args[2..]),
            Some("magisk") => boot_magisk::run_offline(&args[2..]),
            _ => Err(USAGE.into()),
        },
        _ => Err(USAGE.into()),
    }
}

/// Device-connected entry point (allows reading the active A/B boot partition).
pub fn cmd_patch_device(
    da: &mut DAXFlash,
    args: &[String],
    app_config: &AppConfig,
    log_level: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut args = args.to_vec();
    if app_config.output_format == crate::output::OutputFormat::Json
        && !args.iter().any(|a| a == "--format")
    {
        args.push("--format".into());
        args.push("json".into());
    }
    match args.first().map(|s| s.as_str()) {
        Some("boot") => {
            if args.get(1).map(|s| s.as_str()) == Some("magisk") {
                boot_magisk::run_device(da, &args[2..], app_config, log_level)
            } else {
                Err(USAGE.into())
            }
        }
        Some("lk") => cmd_lk_unlock(&args[1..]),
        _ => Err(USAGE.into()),
    }
}

fn cmd_lk_unlock(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut positional: Vec<String> = Vec::new();
    let mut json = false;
    let mut zpd_query: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "unlock" => i += 1,
            "--zpd" => {
                zpd_query = Some(
                    args.get(i + 1)
                        .cloned()
                        .ok_or("--zpd needs a model (for example ZPD1203)")?,
                );
                i += 2;
            }
            "--format" => {
                let value = args.get(i + 1).ok_or("--format needs text|json")?;
                json = match value.as_str() {
                    "text" => false,
                    "json" => true,
                    _ => return Err(format!("Invalid format: {value}").into()),
                };
                i += 2;
            }
            other if !other.starts_with('-') => {
                positional.push(other.to_string());
                i += 1;
            }
            other => return Err(format!("Unknown argument: {other} ({USAGE})").into()),
        }
    }
    let input = positional
        .first()
        .ok_or("Usage: patch lk unlock <lk.img> [out.img] [--format text|json]")?;
    let bytes = std::fs::read(input).map_err(|e| format!("Failed to read {input}: {e}"))?;
    let explicit_profile = match zpd_query.as_deref() {
        Some(q) => Some(
            zpd::find(q).ok_or_else(|| format!("unknown ZPD profile '{q}' (run `zpd list`)"))?,
        ),
        None => None,
    };
    let mut result = lk::patch(&bytes)?;
    let header_profile = result
        .header
        .as_ref()
        .and_then(|h| zpd::match_lk(h.load_addr, Some(h.data_size)));
    let profile = explicit_profile
        .or(header_profile)
        .or_else(|| zpd::from_path(input));
    if let Some(p) = profile
        && let Some(warn) = zpd::lk_slot_warning(p, input)
    {
        result.warnings.push(warn);
    }
    let out = positional
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| default_lk_output(input));
    let same_file = out == Path::new(input);
    let mut written = false;
    if !same_file && result.changed() {
        std::fs::write(&out, &result.patched)
            .map_err(|e| format!("Failed to write {}: {e}", out.display()))?;
        // Read back the written file and verify it matches the verified patch ledger.
        let readback = std::fs::read(&out)
            .map_err(|e| format!("Failed to read back {}: {e}", out.display()))?;
        if readback != result.patched {
            let _ = std::fs::remove_file(&out);
            return Err(format!("LK output readback mismatch for {}", out.display()).into());
        }
        written = true;
    }
    if json {
        let rows: Vec<String> = result
            .outcomes
            .iter()
            .map(|o| {
                format!(
                    "{{\"category\":{},\"summary\":{},\"offset\":{}}}",
                    jstr(&o.category),
                    jstr(&o.summary),
                    o.offset
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "null".into())
                )
            })
            .collect();
        let warnings: Vec<String> = result.warnings.iter().map(|w| jstr(w)).collect();
        let zpd_json = profile
            .map(|p| jstr(p.model))
            .unwrap_or_else(|| "null".into());
        println!(
            "{{\"ok\":true,\"applied\":{},\"skipped\":{},\"out\":{},\"written\":{},\"mtk_header\":{},\"cert2\":{},\"zpd\":{},\"warnings\":[{}],\"rules\":[{}]}}",
            result.applied_count(),
            result.outcomes.len() - result.applied_count(),
            jstr(&out.display().to_string()),
            written,
            result.header.is_some(),
            result.header.as_ref().is_some_and(|h| h.has_cert2),
            zpd_json,
            warnings.join(","),
            rows.join(",")
        );
    } else {
        print!("{}", lk::render_text(&result));
        if let Some(p) = profile {
            println!(
                "zpd profile  : {} ({}){}",
                p.model,
                p.aliases.join("/"),
                p.lk.map(|l| format!(
                    "; target {} ({} MiB), LK base=0x{:X}",
                    l.partition,
                    l.partition_size / (1024 * 1024),
                    l.load_addr
                ))
                .unwrap_or_default()
            );
        }
        println!();
        if same_file && result.changed() {
            eprintln!("Refusing to overwrite the input LK image; choose a different output path.");
        } else if !result.changed() {
            eprintln!("No rules matched; no output image was written.");
        } else {
            eprintln!(
                "Patched LK written to {}. Flash with `w lk {}` (M0 confirmation required).",
                out.display(),
                out.display()
            );
        }
    }
    Ok(())
}

fn default_lk_output(input: &str) -> PathBuf {
    let path = Path::new(input);
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "lk".into());
    let ext = path
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_else(|| ".img".into());
    path.with_file_name(format!("{stem}.unlocked{ext}"))
}

fn jstr(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}
