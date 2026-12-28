//! In-house magiskboot: inspect and inject Magisk into a boot / init_boot image.
//!
//! Uses `fs_toolkit::image::bootimg` (v0~v4 unpack/pack),
//! `fs_toolkit::archive::cpio::CpioEditor`, and `fs_toolkit::compress::xz_compress`.
//! The ramdisk edits follow Magisk's official `boot_patch.sh` allowlist:
//! replace `init` with magiskinit, add `overlay.d/sbin/{magisk.xz,init-ld.xz}`,
//! back up the original ramdisk under `.backup/`, and write `.backup/.magisk`.
//!
//! This is an **experimental offline patcher**: it does not execute any patched
//! image and never flashes without an explicit user confirmation routed through
//! the M0 authorization sandbox.

use fs_toolkit::archive::cpio::{CpioEditor, CpioEntry};
use fs_toolkit::compress::xz_compress;
use fs_toolkit::image::bootimg::{
    BootHeader, BootParts, PackOptions, compress_cpio, pack_from_parts, parse_header, part,
    ramdisk_format,
};
use fs_toolkit::io::MemImage;

use super::boot_meta::{self, BootMetadata};
use super::extras::{self, BootExtras};
use super::payload::MagiskPayload;

/// Maximum accepted boot image size (128 MiB).
pub const MAX_BOOT_SIZE: usize = 128 * 1024 * 1024;

/// Result of inspecting a boot image prior to patching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootInspection {
    pub version: String,
    pub page_size: u32,
    pub ramdisk_format: String,
    pub cpio_entries: usize,
    pub state: BootState,
    pub cmdline: String,
    /// True when the ramdisk carries a recovery-style init (MTK recovery-as-boot).
    pub recovery_style: bool,
    /// Build version / fingerprint metadata recovered from header + ramdisk.
    pub metadata: BootMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootState {
    Stock,
    AlreadyMagiskPatched,
    UnsupportedPatch,
}

/// Result of a successful Magisk injection.
#[derive(Debug, Clone)]
pub struct PatchedBoot {
    pub bytes: Vec<u8>,
    pub inspection: BootInspection,
    pub added_entries: Vec<String>,
    /// Optional `overlay.d` boot extras injection summary (empty when none).
    pub extras: Vec<String>,
}

/// Resolve the boot partition name for A/B devices.
///
/// If `slot` is given, returns `boot_a` / `boot_b`; otherwise uses the active
/// slot cached in the DA session (defaulting to `a` on A/B layouts).
pub fn resolve_boot_partition(slot: Option<char>, active_slot: Option<char>) -> String {
    match slot.or(active_slot) {
        Some('b' | 'B') => "boot_b".to_string(),
        Some('a' | 'A') => "boot_a".to_string(),
        _ => "boot".to_string(),
    }
}

/// Guess the partition name from a local boot image filename (`boot_a.img` -> `boot_a`).
pub fn partition_from_filename(path: &str) -> Option<String> {
    let base = path.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
    let stem = base.split('.').next()?;
    match stem {
        "boot_a" | "boot_b" | "boot" | "init_boot" | "init_boot_a" | "init_boot_b" => {
            Some(stem.to_string())
        }
        _ => None,
    }
}

/// Detect a recovery-as-boot style ramdisk using strong recovery-only markers
/// (ported from XuanShi-MTK `BootInitPatcher.isRecoveryStyle`).
///
/// MTK `recovery_as_boot` devices such as ZPD1202 keep a recovery init in
/// `boot.img` while normal boot uses `vendor_boot`. Rooting that recovery
/// ramdisk would look successful but never affect normal boot.
fn is_recovery_style(editor: &CpioEditor) -> bool {
    let entries = editor.entries();
    let init = [
        "init.rc",
        "system/etc/init/hw/init.rc",
        "vendor/etc/init/hw/init.rc",
    ]
    .iter()
    .find_map(|name| {
        entries
            .iter()
            .find(|e| e.name.trim_start_matches("./") == *name)
    })
    .or_else(|| {
        entries.iter().find(|e| {
            let name = e.name.trim_start_matches("./");
            !name.contains('/')
                && name.starts_with("init.")
                && name.ends_with(".rc")
                && !["recovery", "sideload", "fastboot", "usb", "charger"]
                    .iter()
                    .any(|b| name.contains(b))
        })
    });
    if entries.iter().any(|e| {
        e.name
            .trim_start_matches("./")
            .starts_with("init.recovery.")
    }) {
        return true;
    }
    let Some(init) = init else {
        return false;
    };
    let text = String::from_utf8_lossy(&init.data);
    text.contains("service recovery ")
        || text.contains("--device_banner=recovery")
        || text.contains("import /init.recovery.")
        || text.contains("on fs && property:sys.usb.configfs=1")
}

fn parse_and_inspect(input: &[u8]) -> Result<(BootHeader, BootInspection, Vec<u8>), String> {
    if input.is_empty() {
        return Err("boot image is empty".into());
    }
    if input.len() > MAX_BOOT_SIZE {
        return Err(format!("boot image too large ({} bytes)", input.len()));
    }
    let mut io = MemImage::new(input);
    let header = parse_header(input).map_err(|e| format!("invalid boot header: {e}"))?;
    let raw_ramdisk =
        part(&mut io, &header, "ramdisk").map_err(|e| format!("cannot read ramdisk: {e}"))?;
    let fmt = ramdisk_format(&mut io, &header)
        .map_err(|e| format!("cannot detect ramdisk format: {e}"))?
        .to_string();
    let cpio_bytes = if raw_ramdisk.is_empty() {
        Vec::new()
    } else {
        fs_toolkit::compress::decompress_auto(&raw_ramdisk)
            .map_err(|e| format!("ramdisk decompression failed: {e}"))?
    };
    let editor = if cpio_bytes.is_empty() {
        CpioEditor::from_entries(Vec::new())
    } else {
        CpioEditor::from_bytes(&cpio_bytes)
            .map_err(|e| format!("ramdisk CPIO parse failed: {e}"))?
    };
    let state = if editor
        .get(".backup/.magisk")
        .map_err(|e| format!("ramdisk inspection failed: {e}"))?
        .is_some()
    {
        BootState::AlreadyMagiskPatched
    } else if editor
        .get("overlay.d/sbin/magisk.xz")
        .map_err(|e| format!("ramdisk inspection failed: {e}"))?
        .is_some()
        || editor
            .get(".backup/init")
            .map_err(|e| format!("ramdisk inspection failed: {e}"))?
            .is_some()
    {
        BootState::UnsupportedPatch
    } else {
        BootState::Stock
    };
    let metadata = boot_meta::extract(
        &format!("{} {}", header.cmdline, header.extra_cmdline),
        &editor,
        header.os_version,
    );
    let inspection = BootInspection {
        version: format!("{:?}", header.version),
        page_size: header.page_size,
        ramdisk_format: fmt,
        cpio_entries: editor.len(),
        state,
        cmdline: header.cmdline.clone(),
        recovery_style: is_recovery_style(&editor),
        metadata,
    };
    Ok((header, inspection, cpio_bytes))
}

/// Inspect a boot image without modifying it.
pub fn inspect(input: &[u8]) -> Result<BootInspection, String> {
    let (_, info, _) = parse_and_inspect(input)?;
    Ok(info)
}

fn mode_entry(mut entry: CpioEntry, mode: u32) -> CpioEntry {
    entry.mode = mode;
    entry
}

/// Inject Magisk plus optional `overlay.d` boot extras (ADB enable / user script),
/// with an explicit override for
/// recovery-as-boot style ramdisks. By default they are refused because the
/// real normal-boot ramdisk lives in `vendor_boot` on those devices.
pub fn patch_boot_bytes_checked(
    input: &[u8],
    payload: &MagiskPayload,
    extras: &BootExtras,
    allow_recovery_ramdisk: bool,
) -> Result<PatchedBoot, String> {
    extras.validate()?;
    let (header, inspection, original_cpio) = parse_and_inspect(input)?;
    if inspection.recovery_style && !allow_recovery_ramdisk {
        return Err(
            "detected recovery-as-boot style ramdisk (service recovery / recovery banner / init.recovery import). \
             This is not a normal-boot root target: on ZPD1202/P20 and GKI devices the normal ramdisk is in vendor_boot. \
             Refusing to patch; patch vendor_boot instead (vendor_boot support is not implemented yet) or pass --allow-recovery-ramdisk only if you understand the risk."
                .into(),
        );
    }
    match inspection.state {
        BootState::AlreadyMagiskPatched => {
            return Err(
                "Boot image is already Magisk-patched; restore the stock boot first".into(),
            );
        }
        BootState::UnsupportedPatch => {
            return Err(
                "Boot image was patched by an unsupported tool; restore stock first".into(),
            );
        }
        BootState::Stock => {}
    }

    let mut editor = CpioEditor::from_bytes(&original_cpio)
        .map_err(|e| format!("ramdisk CPIO parse failed: {e}"))?;

    let magisk_xz =
        xz_compress(&payload.magisk).map_err(|e| format!("cannot xz-compress magisk: {e}"))?;
    let init_ld_xz =
        xz_compress(&payload.init_ld).map_err(|e| format!("cannot xz-compress init-ld: {e}"))?;
    let backup_xz = xz_compress(&original_cpio)
        .map_err(|e| format!("cannot xz-compress ramdisk backup: {e}"))?;

    let config = format!(
        "KEEPVERITY=false\nKEEPFORCEENCRYPT=false\nRECOVERYMODE=false\nVENDORBOOT=false\nMAGISK_SOURCE={}\n",
        payload.source
    );

    let mut added = Vec::new();
    let mut apply = |entry: CpioEntry, description: &str| -> Result<(), String> {
        editor
            .replace_entry(entry)
            .map_err(|e| format!("ramdisk edit failed for {description}: {e}"))?;
        added.push(description.to_string());
        Ok(())
    };

    apply(
        mode_entry(
            CpioEntry::file("init", payload.magiskinit.clone()),
            0o100750,
        ),
        "init (magiskinit)",
    )?;
    apply(
        mode_entry(CpioEntry::dir("overlay.d"), 0o040750),
        "overlay.d/",
    )?;
    apply(
        mode_entry(CpioEntry::dir("overlay.d/sbin"), 0o040750),
        "overlay.d/sbin/",
    )?;
    apply(
        CpioEntry::file("overlay.d/sbin/magisk.xz", magisk_xz),
        "overlay.d/sbin/magisk.xz",
    )?;
    apply(
        CpioEntry::file("overlay.d/sbin/init-ld.xz", init_ld_xz),
        "overlay.d/sbin/init-ld.xz",
    )?;
    apply(mode_entry(CpioEntry::dir(".backup"), 0o040000), ".backup/")?;
    apply(
        mode_entry(
            CpioEntry::file(".backup/.magisk", config.into_bytes()),
            0o100000,
        ),
        ".backup/.magisk",
    )?;
    apply(
        mode_entry(
            CpioEntry::file(".backup/ramdisk.cpio.xz", backup_xz),
            0o100000,
        ),
        ".backup/ramdisk.cpio.xz",
    )?;

    let mut extra_summary = Vec::new();
    for (name, entry) in extras.entries()? {
        apply(entry, &name)?;
        extra_summary.push(name);
    }
    let extras_summary = if extras.active() {
        vec![extras.summary()]
    } else {
        Vec::new()
    };

    let new_cpio = editor
        .build()
        .map_err(|e| format!("cannot rebuild ramdisk CPIO: {e}"))?;
    let fmt = if inspection.ramdisk_format == "none" {
        "raw"
    } else {
        inspection.ramdisk_format.as_str()
    };
    let new_ramdisk = compress_cpio(&new_cpio, fmt)
        .map_err(|e| format!("cannot recompress ramdisk ({fmt}): {e}"))?;

    let mut io = MemImage::new(input);
    let mut parts = BootParts::from_image(&mut io, &header)
        .map_err(|e| format!("cannot read boot parts: {e}"))?;
    parts.ramdisk = new_ramdisk;
    let opts = PackOptions {
        ramdisk_compression: fs_toolkit::image::bootimg::RamdiskCompression::Keep,
        ..PackOptions::default()
    };
    let bytes = pack_from_parts(&header, &parts, &opts)
        .map_err(|e| format!("cannot repack boot image: {e}"))?;
    let _verified = verify_patched_image(&bytes, extras)?;

    Ok(PatchedBoot {
        bytes,
        inspection,
        added_entries: added,
        extras: extras_summary,
    })
}

/// Re-open and verify a freshly repacked patched image before it is written.
///
/// Mirrors MagiskBoot's `cpio test` gate: the image must parse as a boot image,
/// report `AlreadyMagiskPatched`, and contain the mandatory payload/backup
/// entries (plus injected extras when requested).
pub fn verify_patched_image(bytes: &[u8], extras: &BootExtras) -> Result<BootInspection, String> {
    let (_, info, cpio) = parse_and_inspect(bytes)?;
    if info.state != BootState::AlreadyMagiskPatched {
        return Err("repacked boot image is not detected as Magisk-patched".into());
    }
    let editor = CpioEditor::from_bytes(&cpio)
        .map_err(|e| format!("repacked ramdisk CPIO parse failed: {e}"))?;
    for name in [
        "overlay.d/sbin/magisk.xz",
        "overlay.d/sbin/init-ld.xz",
        ".backup/.magisk",
        ".backup/ramdisk.cpio.xz",
    ] {
        if editor
            .get(name)
            .map_err(|e| format!("repacked ramdisk inspection failed: {e}"))?
            .is_none()
        {
            return Err(format!("repacked boot image is missing {name}"));
        }
    }
    if extras.active() {
        for name in [extras::RC_ENTRY, extras::SCRIPT_ENTRY] {
            if editor
                .get(name)
                .map_err(|e| format!("repacked ramdisk inspection failed: {e}"))?
                .is_none()
            {
                return Err(format!("repacked boot image is missing {name}"));
            }
        }
    }
    Ok(info)
}

fn push_meta(out: &mut String, m: &BootMetadata) {
    if let Some(v) = &m.android_version {
        out.push_str(&format!("android      : {v}\n"));
    }
    if let Some(v) = &m.build_fingerprint {
        out.push_str(&format!("fingerprint  : {v}\n"));
    }
    if let Some(v) = &m.build_incremental {
        out.push_str(&format!("build id     : {v}\n"));
    }
    if let Some(v) = &m.product_model {
        out.push_str(&format!("product      : {v}\n"));
    }
    if let Some(v) = &m.product_device {
        out.push_str(&format!("device       : {v}\n"));
    }
}

/// Render a concise inspection + patch summary.
pub fn render_report(patched: &PatchedBoot, out_path: &str, source: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Magisk boot patch (experimental, source={source})\n\
         boot version : {}\n\
         page size    : {}\n\
         ramdisk      : {} ({} entries)\n",
        patched.inspection.version,
        patched.inspection.page_size,
        patched.inspection.ramdisk_format,
        patched.inspection.cpio_entries
    ));
    push_meta(&mut out, &patched.inspection.metadata);
    out.push_str("injected     : ");
    out.push_str(&patched.added_entries.join(", "));
    if !patched.extras.is_empty() {
        out.push_str("\nboot extras  : ");
        out.push_str(&patched.extras.join("; "));
    }
    out.push_str(&format!(
        "\noutput       : {out_path} ({} bytes)\n",
        patched.bytes.len()
    ));
    out.push_str("Next: verify the patched boot, then flash with `w <boot_part> <patched>` (M0 confirmation required).");
    out
}

#[cfg(test)]
#[path = "boot_tests.rs"]
mod tests;
