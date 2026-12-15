//! `rpmb` command: RPMB key programming and partition read/write.
//!
//! Usage:
//! ```text
//! rpmb info                              show RPMB capacity and session availability
//! rpmb init [--rpmbkey <hex>]            init RPMB session (optionally program key first)
//! rpmb set-key <hex|random> --confirm "<word>"   program a 32-byte RPMB key (irreversible)
//! rpmb read `<file>` [--sector N] [--sectors N]
//! rpmb write `<file>` [--sector N] --confirm "<word>"
//! ```
//!
//! Note: once written, the RPMB key **cannot be read back**, and it cannot be changed
//! without erasing the RPMB partition. `set-key` / `write` are L3 Critical: `--yes`
//! cannot approve them. The command prints the exact confirmation word to pass via
//! `--confirm` (fingerprint check), which is scope-bound to the RPMB write operation.

use crate::color::Colorize;
use log::info;

use crate::auth::{self, AuthLevel, Operation, Resource};
use crate::da::DAXFlash;
use crate::da::xflash::protocol::rpmb as proto;

/// Extract `--confirm <word>` from args, returning (word, args-without-option).
fn take_confirm(args: &[String]) -> (Option<String>, Vec<String>) {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0;
    let mut word = None;
    while i < args.len() {
        if args[i] == "--confirm" && i + 1 < args.len() {
            word = Some(args[i + 1].clone());
            i += 2;
        } else {
            out.push(args[i].clone());
            i += 1;
        }
    }
    (word, out)
}

/// M0: RPMB writes are L3 Critical. `--yes` can no longer approve them; the
/// caller must supply the exact fingerprint confirmation word. On denial we
/// print the required word so the user can re-run with `--confirm <word>`.
fn require_rpmb_auth(confirm: Option<&str>, what: &str) -> Result<(), String> {
    let resource = Resource::Partition("rpmb".into());
    let expected =
        auth::direct_confirmation(resource.clone(), Operation::Write, AuthLevel::Critical);
    match auth::authorize_direct(AuthLevel::Critical, resource, Operation::Write, confirm) {
        Ok(_) => Ok(()),
        Err(e) => Err(format!(
            "{what} requires strict authorization (L3). Re-run with --confirm \"{expected}\" ({e})"
        )),
    }
}

/// Parse an option of the form `--key value`, returning (value, remaining args)
fn take_opt<'a>(args: &'a [String], name: &str) -> Option<(&'a str, Vec<String>)> {
    let mut out = Vec::with_capacity(args.len());
    let mut found = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            if let Some(v) = args.get(i + 1) {
                found = Some(v.as_str());
                i += 2;
                continue;
            }
        } else if let Some(v) = args[i].strip_prefix(&format!("{name}=")) {
            found = Some(v);
            i += 1;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    found.map(|v| (v, out))
}

fn parse_u32(v: &str, what: &str) -> Result<u32, String> {
    let s = v.trim();
    let h = crate::util::strip_hex_prefix(s);
    let parsed = if h.len() < s.len() {
        u32::from_str_radix(h, 16)
    } else {
        s.parse::<u32>()
    };
    parsed.map_err(|_| format!("{} is not a valid integer: {}", what, v))
}

/// Handle `rpmb` subcommands
pub fn cmd_rpmb(da: &mut DAXFlash, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("info");
    let rest = &args[1.min(args.len())..];

    match sub {
        "info" => cmd_info(da),
        "init" => cmd_init(da, rest),
        "set-key" | "setkey" => cmd_set_key(da, rest),
        "read" | "r" => cmd_read(da, rest),
        "write" | "w" => cmd_write(da, rest),
        other => Err(format!(
            "Unknown rpmb subcommand: {} (available: info/init/set-key/read/write)",
            other
        )),
    }
}

fn cmd_info(da: &mut DAXFlash) -> Result<(), String> {
    let size = da.rpmb_size().unwrap_or(0);
    println!("{}", "═══ RPMB info ═══".bold());
    println!("  capacity      : {}", proto::fmt_rpmb_size(size));
    println!("  frame size    : {} bytes", proto::RPMB_FRAME_LEN);
    if size > 0 {
        println!("  sector count  : {}", size / proto::RPMB_FRAME_LEN as u64);
    }
    println!(
        "  DA extension  : {}",
        if da.daext {
            "Enabled".green()
        } else {
            "Not enabled (RPMB commands unavailable)".red()
        }
    );
    println!();
    Ok(())
}

fn cmd_init(da: &mut DAXFlash, args: &[String]) -> Result<(), String> {
    let key = take_opt(args, "--rpmbkey").map(|(v, _)| v);
    let parsed = match key {
        Some(v) => {
            let k = proto::parse_key_hex(v)?;
            println!("{}", "  Warning: the specified RPMB key will be programmed first; this operation is irreversible".yellow());
            Some(k)
        }
        None => None,
    };
    let derived = da.custom_rpmb_init(parsed.as_ref().map(|k| k.as_slice()))?;
    match derived {
        Some(k) => println!("  {} {}", "Derived key:".dimmed(), proto_hex(&k)),
        None => println!("  {}", "RPMB session initialized".green()),
    }
    Ok(())
}

fn cmd_set_key(da: &mut DAXFlash, args: &[String]) -> Result<(), String> {
    let (confirm, args) = take_confirm(args);
    let positional: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let spec = positional
        .iter()
        .find(|s| !s.starts_with("--"))
        .copied()
        .ok_or("Usage: rpmb set-key <32-byte hex|random> --confirm \"<word>\"")?;

    let key = if spec.eq_ignore_ascii_case("random") {
        let k = proto::generate_key();
        println!("  {} {}", "Generated a random key:".dimmed(), proto_hex(&k));
        println!(
            "{}",
            "  transcribe and save it now; it cannot be read back after being written to the device".yellow().bold()
        );
        k
    } else {
        proto::parse_key_hex(spec)?
    };

    require_rpmb_auth(confirm.as_deref(), "RPMB key write")?;
    println!("  key to write: {}", proto_hex(&key));

    da.custom_rpmb_set_key(&key)?;
    println!("{}", "RPMB key written and echo-verified".green().bold());
    Ok(())
}

fn cmd_read(da: &mut DAXFlash, args: &[String]) -> Result<(), String> {
    let (sector, args) = match take_opt(args, "--sector") {
        Some((v, a)) => (parse_u32(v, "--sector")?, a),
        None => (0, args.to_vec()),
    };
    let (sectors, args) = match take_opt(&args, "--sectors") {
        Some((v, a)) => (Some(parse_u32(v, "--sectors")?), a),
        None => (None, args),
    };
    let file = args
        .iter()
        .find(|s| !s.starts_with("--"))
        .ok_or("Usage: rpmb read <file> [--sector N] [--sectors N]")?;

    let sectors = match sectors {
        Some(n) => n,
        None => {
            // Read the whole partition when not specified
            let size = da.rpmb_size().unwrap_or(0);
            if size == 0 {
                return Err(
                    "Cannot determine RPMB capacity; use --sectors to specify the sector count"
                        .to_string(),
                );
            }
            (size / proto::RPMB_FRAME_LEN as u64).min(u32::MAX as u64) as u32
        }
    };
    info!(
        "Reading RPMB: sector=0x{:X}, sectors={} ({})",
        sector,
        sectors,
        proto::fmt_rpmb_size(sectors as u64 * 0x100)
    );
    let data = da.custom_rpmb_read(sector, sectors)?;
    std::fs::write(file, &data).map_err(|e| format!("Failed to write {}: {}", file, e))?;
    println!(
        "{}",
        format!("RPMB read to {} ({} bytes)", file, data.len()).green()
    );
    Ok(())
}

fn cmd_write(da: &mut DAXFlash, args: &[String]) -> Result<(), String> {
    let (sector, args) = match take_opt(args, "--sector") {
        Some((v, a)) => (parse_u32(v, "--sector")?, a),
        None => (0, args.to_vec()),
    };
    let (confirm, args) = take_confirm(&args);
    let file = args
        .iter()
        .find(|s| !s.starts_with("--"))
        .ok_or("Usage: rpmb write <file> [--sector N] --confirm \"<word>\"")?;

    let mut data = std::fs::read(file).map_err(|e| format!("Failed to read {}: {}", file, e))?;
    if !data.len().is_multiple_of(proto::RPMB_FRAME_LEN) {
        let pad = proto::RPMB_FRAME_LEN - data.len() % proto::RPMB_FRAME_LEN;
        println!(
            "{}",
            format!(
                "File length is not a multiple of 0x100; appending 0x{:X} bytes of 0x00",
                pad
            )
            .yellow()
        );
        data.resize(data.len() + pad, 0);
    }

    require_rpmb_auth(confirm.as_deref(), "RPMB write")?;
    println!(
        "{}",
        format!(
            "About to write {} bytes to RPMB sector 0x{:X}",
            data.len(),
            sector
        )
        .yellow()
        .bold()
    );

    da.custom_rpmb_write(sector, &data)?;
    println!(
        "{}",
        format!("RPMB write complete ({} bytes)", data.len()).green()
    );
    Ok(())
}

fn proto_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02X}", x)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_opt_supports_both_forms() {
        let args: Vec<String> = ["f.bin", "--sector", "0x10"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (v, rest) = take_opt(&args, "--sector").unwrap();
        assert_eq!(v, "0x10");
        assert_eq!(rest, vec!["f.bin".to_string()]);

        let args2: Vec<String> = ["--sectors=8", "f.bin"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (v2, rest2) = take_opt(&args2, "--sectors").unwrap();
        assert_eq!(v2, "8");
        assert_eq!(rest2, vec!["f.bin".to_string()]);
    }

    #[test]
    fn parse_u32_hex_and_dec() {
        assert_eq!(parse_u32("0x20", "s").unwrap(), 32);
        assert_eq!(parse_u32("32", "s").unwrap(), 32);
        assert!(parse_u32("zz", "s").is_err());
    }
}
