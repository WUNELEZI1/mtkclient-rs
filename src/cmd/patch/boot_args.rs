//! Argument parsing and small helpers for `patch boot magisk`.

use std::path::{Path, PathBuf};

use crate::security::magisk::boot;
use crate::security::magisk::boot_meta::BootMetadata;
use crate::security::magisk::extras;
use crate::security::zpd;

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
    pub zpd: Option<String>,
    pub allow_recovery: bool,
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
    let mut zpd_model = None;
    let mut allow_recovery = false;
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
            "--zpd" => {
                zpd_model = Some(
                    args.get(i + 1)
                        .cloned()
                        .ok_or_else(|| "--zpd needs a model (for example ZPD1203)".to_string())?,
                );
                i += 2;
            }
            "--allow-recovery-ramdisk" => {
                allow_recovery = true;
                i += 1;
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
        "Usage: patch boot magisk <boot.img|boot_a|boot_b> [--slot a|b] [--out <path>] [--magisk-apk <apk>] [--adb [--adb-port 5555] [--adb-insecure] [--adb-su]] [--script <sh>] [--zpd <model>] [--allow-recovery-ramdisk] [--flash] [--yes] [--format text|json]",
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
        zpd: zpd_model,
        allow_recovery,
        flash,
        yes,
        timeout_ms,
        json,
    })
}

pub(super) fn resolve_zpd(
    args: &BootMagiskArgs,
) -> Result<Option<&'static zpd::ZpdProfile>, String> {
    if let Some(query) = &args.zpd {
        return zpd::find(query)
            .map(Some)
            .ok_or_else(|| format!("unknown ZPD profile '{query}' (run `zpd list`)"));
    }
    Ok(zpd::from_path(&args.target))
}

pub(super) fn zpd_warning(p: &zpd::ZpdProfile, part: &str) -> Option<String> {
    if p.recovery_as_boot && (part.starts_with("boot") || part.starts_with("init_boot")) {
        return Some(format!(
            "ZPD profile {}: normal boot uses vendor_boot (recovery_as_boot=true); patching {} is recovery-only. Use vendor_boot when supported.",
            p.model, part
        ));
    }
    None
}

pub(super) fn zpd_report(p: Option<&zpd::ZpdProfile>, part: &str) -> (String, String) {
    match p {
        Some(p) => {
            let mut text = format!(
                "\nzpd profile  : {} ({}, {}, boot target={})",
                p.model,
                p.aliases.join("/"),
                p.soc,
                p.boot_target.as_str()
            );
            if let Some(w) = zpd_warning(p, part) {
                text.push_str(&format!("\nzpd warning  : {w}"));
            }
            (text, format!(",\"zpd\":{}", jstr(p.model)))
        }
        None => (String::new(), ",\"zpd\":null".into()),
    }
}

pub(super) fn build_extras(args: &BootMagiskArgs) -> Result<extras::BootExtras, String> {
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

pub(super) fn extras_json(built: &extras::BootExtras) -> String {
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

pub(super) fn default_output(target: &str) -> PathBuf {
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

pub(super) fn emit(args: &BootMagiskArgs, text: String, json_body: String) {
    if args.json {
        println!("{json_body}");
    } else {
        print!("{text}");
    }
}

pub(super) fn jstr(s: &str) -> String {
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

/// Serialize boot build metadata for JSON patch reports.
pub(super) fn meta_json(m: &BootMetadata) -> String {
    let opt = |v: &Option<String>| v.as_deref().map(jstr).unwrap_or_else(|| "null".into());
    format!(
        "{{\"android_version\":{},\"build_fingerprint\":{},\"build_incremental\":{},\"product_model\":{},\"product_device\":{},\"hardware\":{},\"slot_suffix\":{}}}",
        opt(&m.android_version),
        opt(&m.build_fingerprint),
        opt(&m.build_incremental),
        opt(&m.product_model),
        opt(&m.product_device),
        opt(&m.hardware),
        opt(&m.slot_suffix)
    )
}

/// Infer a ZPD profile from boot ramdisk metadata (`ro.product.model` / device).
pub(super) fn zpd_from_boot(input: &[u8]) -> Option<&'static zpd::ZpdProfile> {
    let info = boot::inspect(input).ok()?;
    info.metadata
        .product_model
        .as_deref()
        .and_then(zpd::find)
        .or_else(|| info.metadata.product_device.as_deref().and_then(zpd::find))
}
