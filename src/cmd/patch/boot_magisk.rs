//! `patch boot magisk` — experimental Magisk boot patcher (AB-aware).
//!
//! Steps: resolve the latest stable Magisk release from GitHub (direct + China
//! proxies) or `--magisk-apk`, extract only the three injectable arm64 binaries,
//! read & inspect the boot image (offline file or active A/B slot on device),
//! inject via our own magiskboot (`fs_toolkit`), write the patched image, and
//! ask the user whether to flash it (flashing goes through the M0 sandbox).

use std::io::BufRead;
use std::path::{Path, PathBuf};

use super::boot_args::{
    BootMagiskArgs, build_extras, default_output, emit, extras_json, jstr, meta_json, parse_args,
    resolve_zpd, zpd_from_boot, zpd_report,
};
use crate::da::DAXFlash;
use crate::ops::checkpoint::WriteCheckpoint;
use crate::security::magisk::boot::BootState;
use crate::security::magisk::{boot, payload};
use crate::security::zpd;
use crate::system::config::AppConfig;

fn ask_flash(assume_yes: bool, part: &str, out: &Path) -> Result<bool, String> {
    if assume_yes {
        return Ok(true);
    }
    eprintln!(
        "Warning: flashing a patched boot to '{part}' can brick the device if the image does not match this exact firmware.\n\
         Patched image saved at: {}\n\
         Flash patched boot to {part}? [y/N] ",
        out.display()
    );
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(_) => {
            let answer = line.trim().to_ascii_lowercase();
            Ok(answer == "y" || answer == "yes")
        }
        Err(_) => Ok(false),
    }
}

/// Offline file mode: patch a local boot image. Flashing is not available here.
pub fn run_offline(raw_args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args(raw_args)?;
    let path = Path::new(&args.target);
    if !path.is_file() {
        return Err(format!(
            "File '{}' not found. For a device partition name such as boot_a, connect a device first.",
            args.target
        )
        .into());
    }
    if args.flash {
        return Err("--flash requires a device connection (partition target)".into());
    }
    let input = std::fs::read(path)?;
    let profile = resolve_zpd(&args)?.or_else(|| zpd_from_boot(&input));
    let payload = payload::resolve(args.apk.as_deref(), args.timeout_ms)?;
    let built_extras = build_extras(&args)?;
    let patched =
        boot::patch_boot_bytes_checked(&input, &payload, &built_extras, args.allow_recovery)?;
    let source = payload.source.clone();
    drop(payload); // wipe ephemeral Magisk binaries before touching the output
    let out = args
        .out
        .clone()
        .unwrap_or_else(|| default_output(&args.target));
    std::fs::write(&out, &patched.bytes)?;
    let part_guess = boot::partition_from_filename(&args.target).unwrap_or_else(|| "boot".into());
    let (zpd_text, zpd_json) = zpd_report(profile, &part_guess);
    let text = format!(
        "{}{zpd_text}",
        boot::render_report(&patched, &out.display().to_string(), &source)
    );
    let json_body = format!(
        "{{\"ok\":true,\"source\":{},\"part\":{},\"out\":{},\"version\":{},\"ramdisk_format\":{},\"entries\":{},\"patched_bytes\":{}{},\"recovery_style\":{}{},\"meta\":{}}}",
        jstr(&source),
        jstr(&part_guess),
        jstr(&out.display().to_string()),
        jstr(&patched.inspection.version),
        jstr(&patched.inspection.ramdisk_format),
        patched.added_entries.len(),
        patched.bytes.len(),
        extras_json(&built_extras),
        patched.inspection.recovery_style,
        zpd_json,
        meta_json(&patched.inspection.metadata)
    );
    emit(&args, text, json_body);
    eprintln!(
        "Not connected to a device. To flash: mtkclient w {part_guess} {} (M0 confirmation required).",
        out.display()
    );
    Ok(())
}

fn stock_backup_path(part: &str) -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(format!("{part}.stock.img"))
}

fn resume_is_valid(out: &Path) -> bool {
    let out_str = out.to_string_lossy();
    if !WriteCheckpoint::path_for(&out_str).is_file() || !out.is_file() {
        return false;
    }
    std::fs::read(out)
        .ok()
        .and_then(|bytes| boot::inspect(&bytes).ok())
        .is_some_and(|info| info.state == BootState::AlreadyMagiskPatched)
}

fn flash_patched(
    da: &mut DAXFlash,
    args: &BootMagiskArgs,
    part: &str,
    out: &Path,
    stock: &Path,
    app_config: &AppConfig,
    log_level: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    if args.flash || ask_flash(args.yes, part, out)? {
        eprintln!("Flashing patched boot to {part} via M0-authorized write...");
        let write = crate::cmd::dispatch::run_op(
            da,
            &crate::ops::write::WriteOp {
                part: part.to_string(),
                file: out.to_string_lossy().into_owned(),
                verify: true,
            },
            app_config,
            log_level,
        );
        match write {
            Ok(()) => {
                if let Err(e) = std::fs::remove_file(out) {
                    eprintln!(
                        "Warning: write verified but could not remove patched boot {}: {e}",
                        out.display()
                    );
                } else {
                    eprintln!(
                        "Write verified; cleaned patched boot {}. Original backup kept at {}.",
                        out.display(),
                        stock.display()
                    );
                }
                Ok(())
            }
            Err(e) => {
                // Keep the exact patched file (and its .resume checkpoint) for a later resume.
                eprintln!(
                    "Write interrupted/failed; patched boot kept for resume at {} (original backup: {}).\nRe-run the same command to resume.",
                    out.display(),
                    stock.display()
                );
                Err(e.into())
            }
        }
    } else {
        eprintln!(
            "Flash declined. Patched boot kept at {}; original backup kept at {}.",
            out.display(),
            stock.display()
        );
        Ok(())
    }
}

/// Device mode: ALWAYS dump the original boot into the run directory first, patch
/// (or reuse a checkpointed patched image), optionally flash, then clean up only
/// after a fully verified write succeeded.
pub fn run_device(
    da: &mut DAXFlash,
    raw_args: &[String],
    app_config: &AppConfig,
    log_level: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args(raw_args)?;
    if Path::new(&args.target).is_file() {
        return run_offline(raw_args);
    }

    let part =
        if args.slot.is_some() || matches!(args.target.as_str(), "boot" | "boot_a" | "boot_b") {
            match args.target.as_str() {
                "boot_a" => "boot_a".to_string(),
                "boot_b" => "boot_b".to_string(),
                _ => boot::resolve_boot_partition(args.slot, da.active_slot),
            }
        } else {
            args.target.clone()
        };
    let out = args.out.clone().unwrap_or_else(|| default_output(&part));
    let out_str = out.to_string_lossy().into_owned();
    let stock = stock_backup_path(&part);
    let stock_str = stock.to_string_lossy().into_owned();

    // Requirement: regardless of patch/resume/flash outcome, read original boot
    // into the program run directory before doing anything else.
    da.read_partition(&part, &stock_str)
        .map_err(|e| format!("Failed to read original {part} into {stock_str}: {e}"))?;
    let input = std::fs::read(&stock)?;

    if resume_is_valid(&out) {
        let existing = std::fs::read(&out)?;
        let info = boot::inspect(&existing)?;
        let text = format!(
            "Magisk boot patch (experimental, resume)\n\
             boot version : {}\n\
             ramdisk      : {} ({} entries)\n\
             resume       : reusing existing patched boot (checkpoint found)\n\
             original     : {}\n\
             output       : {} ({} bytes)\n",
            info.version,
            info.ramdisk_format,
            info.cpio_entries,
            stock_str,
            out_str,
            existing.len()
        );
        let json_body = format!(
            "{{\"ok\":true,\"source\":\"resume\",\"part\":{},\"out\":{},\"stock\":{},\"version\":{},\"ramdisk_format\":{},\"entries\":{},\"patched_bytes\":{},\"resumed\":true}}",
            jstr(&part),
            jstr(&out_str),
            jstr(&stock_str),
            jstr(&info.version),
            jstr(&info.ramdisk_format),
            info.cpio_entries,
            existing.len()
        );
        emit(&args, text, json_body);
        return flash_patched(da, &args, &part, &out, &stock, app_config, log_level);
    }
    if WriteCheckpoint::path_for(&out_str).exists() {
        eprintln!("Ignoring stale resume checkpoint for {out_str}; rebuilding patched boot.");
        WriteCheckpoint::clear(&out_str);
    }

    let profile = resolve_zpd(&args)?.or_else(|| zpd_from_boot(&input));
    let payload = payload::resolve(args.apk.as_deref(), args.timeout_ms)?;
    let source = payload.source.clone();
    let built_extras = build_extras(&args)?;
    let patched =
        boot::patch_boot_bytes_checked(&input, &payload, &built_extras, args.allow_recovery)?;
    drop(payload); // "clean binaries": zeroize extracted components before writing/flashing
    std::fs::write(&out, &patched.bytes)?;

    let mut text = boot::render_report(&patched, &out_str, &source);
    let (zpd_text, zpd_json) = zpd_report(profile, &part);
    text.push_str(&zpd_text);
    text.push_str(&format!("\noriginal     : {stock_str} (kept)"));
    let json_body = format!(
        "{{\"ok\":true,\"source\":{},\"part\":{},\"out\":{},\"stock\":{},\"version\":{},\"ramdisk_format\":{},\"entries\":{},\"patched_bytes\":{}{},\"recovery_style\":{}{}}}",
        jstr(&source),
        jstr(&part),
        jstr(&out_str),
        jstr(&stock_str),
        jstr(&patched.inspection.version),
        jstr(&patched.inspection.ramdisk_format),
        patched.added_entries.len(),
        patched.bytes.len(),
        extras_json(&built_extras),
        patched.inspection.recovery_style,
        zpd_json
    );
    emit(&args, text, json_body);
    flash_patched(da, &args, &part, &out, &stock, app_config, log_level)
}

/// `patch boot inspect <boot.img>` — read-only boot inspection (no patch, no device).
pub fn cmd_boot_inspect(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let file = args.first().ok_or("Usage: patch boot inspect <boot.img>")?;
    let bytes = std::fs::read(file)?;
    let info = boot::inspect(&bytes)?;
    println!(
        "boot version : {}\npage size    : {}\nramdisk      : {} ({} entries)\nstate        : {:?}\ncmdline      : {}",
        info.version,
        info.page_size,
        info.ramdisk_format,
        info.cpio_entries,
        info.state,
        info.cmdline
    );
    let m = &info.metadata;
    if let Some(v) = &m.android_version {
        println!("android      : {v}");
    }
    if let Some(v) = &m.build_fingerprint {
        println!("fingerprint  : {v}");
    }
    if let Some(v) = &m.build_incremental {
        println!("build id     : {v}");
    }
    if let Some(v) = &m.product_model {
        println!("product      : {v}");
    }
    if let Some(v) = &m.product_device {
        println!("device       : {v}");
    }
    if let Some(v) = &m.hardware {
        println!("hardware     : {v}");
    }
    if let Some(v) = &m.slot_suffix {
        println!("slot suffix  : {v}");
    }
    if let Some(p) = m
        .product_model
        .as_deref()
        .and_then(zpd::find)
        .or_else(|| m.product_device.as_deref().and_then(zpd::find))
    {
        println!(
            "zpd profile  : {} ({}) boot target={}",
            p.model,
            p.aliases.join("/"),
            p.boot_target.as_str()
        );
    }
    if info.recovery_style {
        println!("recovery-style ramdisk: yes (normal boot likely uses vendor_boot)");
    }
    Ok(())
}
