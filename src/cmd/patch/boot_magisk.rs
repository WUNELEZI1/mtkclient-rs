//! `patch boot magisk` — experimental Magisk boot patcher (AB-aware).
//!
//! Steps: resolve the latest stable Magisk release from GitHub (direct + China
//! proxies) or `--magisk-apk`, extract only the three injectable arm64 binaries,
//! read & inspect the boot image (offline file or active A/B slot on device),
//! inject via our own magiskboot (`fs_toolkit`), write the patched image, and
//! ask the user whether to flash it (flashing goes through the M0 sandbox).

use std::io::BufRead;
use std::path::{Path, PathBuf};

use crate::da::DAXFlash;
use crate::security::magisk::{boot, extras, payload};
use crate::system::config::AppConfig;

const DEFAULT_TIMEOUT_MS: u64 = 15_000;

pub struct BootMagiskArgs {
    pub target: String,
    pub out: Option<PathBuf>,
    pub slot: Option<char>,
    pub apk: Option<PathBuf>,
    pub adb: bool,
    pub adb_port: u16,
    pub adb_insecure: bool,
    pub adb_su: bool,
    pub script: Option<PathBuf>,
    pub flash: bool,
    pub yes: bool,
    pub timeout_ms: u64,
    pub json: bool,
}

pub fn parse_args(args: &[String]) -> Result<BootMagiskArgs, String> {
    let mut target: Option<String> = None;
    let mut out = None;
    let mut slot = None;
    let mut apk = None;
    let mut adb = false;
    let mut adb_port = extras::DEFAULT_ADB_PORT;
    let mut adb_insecure = false;
    let mut adb_su = false;
    let mut script = None;
    let mut flash = false;
    let mut yes = false;
    let mut json = false;
    let mut timeout_ms = DEFAULT_TIMEOUT_MS;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                out = Some(
                    args.get(i + 1)
                        .map(PathBuf::from)
                        .ok_or_else(|| "--out needs a path".to_string())?,
                );
                i += 2;
            }
            "--slot" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "--slot needs a|b".to_string())?
                    .to_ascii_lowercase();
                slot = match value.as_str() {
                    "a" => Some('a'),
                    "b" => Some('b'),
                    _ => return Err(format!("Invalid slot: {value} (expected a or b)")),
                };
                i += 2;
            }
            "--magisk-apk" => {
                apk = Some(
                    args.get(i + 1)
                        .map(PathBuf::from)
                        .ok_or_else(|| "--magisk-apk needs a path".to_string())?,
                );
                i += 2;
            }
            "--timeout-ms" => {
                timeout_ms = args
                    .get(i + 1)
                    .ok_or_else(|| "--timeout-ms needs a number".to_string())?
                    .parse()
                    .map_err(|_| "invalid --timeout-ms")?;
                i += 2;
            }
            "--adb" => {
                adb = true;
                i += 1;
            }
            "--adb-port" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "--adb-port needs 1..65535".to_string())?;
                adb_port = value
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid --adb-port: {value}"))?;
                if adb_port == 0 {
                    return Err("--adb-port must be 1..65535".into());
                }
                adb = true;
                i += 2;
            }
            "--adb-insecure" => {
                adb = true;
                adb_insecure = true;
                i += 1;
            }
            "--adb-su" => {
                adb = true;
                adb_su = true;
                i += 1;
            }
            "--script" => {
                script = Some(
                    args.get(i + 1)
                        .map(PathBuf::from)
                        .ok_or_else(|| "--script needs a shell script path".to_string())?,
                );
                i += 2;
            }
            "--flash" => {
                flash = true;
                i += 1;
            }
            "--yes" | "-y" => {
                yes = true;
                i += 1;
            }
            "--format" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "--format needs text|json".to_string())?;
                json = match value.as_str() {
                    "text" => false,
                    "json" => true,
                    _ => return Err(format!("Invalid format: {value}")),
                };
                i += 2;
            }
            other if !other.starts_with('-') && target.is_none() => {
                target = Some(other.to_string());
                i += 1;
            }
            other => return Err(format!("Unknown argument: {other}")),
        }
    }
    let target = target.ok_or(
        "Usage: patch boot magisk <boot.img|boot_a|boot_b> [--slot a|b] [--out <path>] [--magisk-apk <apk>] [--adb [--adb-port 5555] [--adb-insecure] [--adb-su]] [--script <sh>] [--flash] [--yes] [--format text|json]",
    )?;
    Ok(BootMagiskArgs {
        target,
        out,
        slot,
        apk,
        adb,
        adb_port,
        adb_insecure,
        adb_su,
        script,
        flash,
        yes,
        timeout_ms,
        json,
    })
}

fn build_extras(args: &BootMagiskArgs) -> Result<extras::BootExtras, String> {
    let script = match &args.script {
        Some(path) => Some(
            std::fs::read_to_string(path)
                .map_err(|e| format!("Failed to read boot script {}: {e}", path.display()))?,
        ),
        None => None,
    };
    let built = extras::BootExtras {
        adb: args.adb,
        adb_port: args.adb_port,
        adb_insecure: args.adb_insecure,
        adb_su: args.adb_su,
        script,
    };
    built.validate()?;
    Ok(built)
}

fn extras_json(built: &extras::BootExtras) -> String {
    if built.active() {
        format!(
            ",\"adb\":{},\"adb_port\":{},\"user_script\":{}",
            built.adb,
            built.adb_port,
            built.script.is_some()
        )
    } else {
        String::new()
    }
}

fn default_output(target: &str) -> PathBuf {
    let path = Path::new(target);
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "boot".into());
    let ext = path
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_else(|| ".img".into());
    path.with_file_name(format!("{stem}.magisk{ext}"))
}

fn emit(args: &BootMagiskArgs, text: String, json_body: String) {
    if args.json {
        println!("{json_body}");
    } else {
        print!("{text}");
    }
}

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
    let payload = payload::resolve(args.apk.as_deref(), args.timeout_ms)?;
    let built_extras = build_extras(&args)?;
    let patched = boot::patch_boot_bytes_with_extras(&input, &payload, &built_extras)?;
    let out = args
        .out
        .clone()
        .unwrap_or_else(|| default_output(&args.target));
    std::fs::write(&out, &patched.bytes)?;
    let part_guess = boot::partition_from_filename(&args.target).unwrap_or_else(|| "boot".into());
    let text = boot::render_report(&patched, &out.display().to_string(), &payload.source);
    let json_body = format!(
        "{{\"ok\":true,\"source\":{},\"part\":{},\"out\":{},\"version\":{},\"ramdisk_format\":{},\"entries\":{},\"patched_bytes\":{}{}}}",
        jstr(&payload.source),
        jstr(&part_guess),
        jstr(&out.display().to_string()),
        jstr(&patched.inspection.version),
        jstr(&patched.inspection.ramdisk_format),
        patched.added_entries.len(),
        patched.bytes.len(),
        extras_json(&built_extras)
    );
    emit(&args, text, json_body);
    eprintln!(
        "Not connected to a device. To flash: mtkclient w {part_guess} {} (M0 confirmation required).",
        out.display()
    );
    Ok(())
}

/// Device mode: read boot from the active A/B slot, patch, and optionally flash.
pub fn run_device(
    da: &mut DAXFlash,
    raw_args: &[String],
    app_config: &AppConfig,
    log_level: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args(raw_args)?;
    let local = Path::new(&args.target);
    if local.is_file() {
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

    let tmp = std::env::temp_dir().join(format!("mtkclient_{part}_stock.img"));
    da.read_partition(&part, &tmp.to_string_lossy())
        .map_err(|e| format!("Failed to read {part}: {e}"))?;
    let input = std::fs::read(&tmp)?;
    let _ = std::fs::remove_file(&tmp);

    let payload = payload::resolve(args.apk.as_deref(), args.timeout_ms)?;
    let built_extras = build_extras(&args)?;
    let patched = boot::patch_boot_bytes_with_extras(&input, &payload, &built_extras)?;
    let out = args.out.clone().unwrap_or_else(|| default_output(&part));
    std::fs::write(&out, &patched.bytes)?;
    let text = boot::render_report(&patched, &out.display().to_string(), &payload.source);
    let json_body = format!(
        "{{\"ok\":true,\"source\":{},\"part\":{},\"out\":{},\"version\":{},\"ramdisk_format\":{},\"entries\":{},\"patched_bytes\":{}{}}}",
        jstr(&payload.source),
        jstr(&part),
        jstr(&out.display().to_string()),
        jstr(&patched.inspection.version),
        jstr(&patched.inspection.ramdisk_format),
        patched.added_entries.len(),
        patched.bytes.len(),
        extras_json(&built_extras)
    );
    emit(&args, text, json_body);

    if args.flash || ask_flash(args.yes, &part, &out)? {
        eprintln!("Flashing patched boot to {part} via M0-authorized write...");
        let out_str = out.to_string_lossy().into_owned();
        crate::cmd::dispatch::run_op(
            da,
            &crate::ops::write::WriteOp {
                part: part.clone(),
                file: out_str,
                verify: true,
            },
            app_config,
            log_level,
        )?;
    } else {
        eprintln!(
            "Flash declined. To flash later: mtkclient w {part} {} (M0 confirmation required).",
            out.display()
        );
    }
    Ok(())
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
    Ok(())
}
