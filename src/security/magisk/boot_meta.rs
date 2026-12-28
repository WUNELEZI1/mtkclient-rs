//! Extract Android build version and fingerprint metadata from a boot image.
//!
//! Sources, in priority order:
//! 1. boot header `os_version` (Android version + build year/month);
//! 2. kernel cmdline `androidboot.*` values (hardware, slot suffix);
//! 3. ramdisk property files (`build.prop`, `prop.default`, `default.prop`)
//!    containing `ro.build.fingerprint`, `ro.build.version.incremental`,
//!    `ro.product.model`, etc.

use fs_toolkit::archive::cpio::CpioEditor;

/// Build metadata recovered from a boot image (all fields optional).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootMetadata {
    /// Decoded from header `os_version` or ramdisk `ro.build.version.release`.
    pub android_version: Option<String>,
    /// Preferred build fingerprint (`ro.build.fingerprint` and friends).
    pub build_fingerprint: Option<String>,
    /// `ro.build.version.incremental` (build ID / internal build number).
    pub build_incremental: Option<String>,
    /// Product model, e.g. `ZPD1202`.
    pub product_model: Option<String>,
    /// Product device/board name, e.g. `tb8788p1_64_wifi_k419`.
    pub product_device: Option<String>,
    /// Hardware platform, e.g. `mt6768` / `mt8788`.
    pub hardware: Option<String>,
    /// Active A/B slot suffix from cmdline, e.g. `_a`.
    pub slot_suffix: Option<String>,
}

/// Decode the packed 32-bit `os_version` field:
/// bits 31..25 major, 24..18 minor, 17..11 patch, 10..4 year-2000, 3..0 month.
pub fn decode_os_version(os_version: u32) -> Option<String> {
    let major = (os_version >> 25) & 0x7f;
    let minor = (os_version >> 18) & 0x7f;
    let patch = (os_version >> 11) & 0x7f;
    let year = ((os_version >> 4) & 0x7f) + 2000;
    let month = os_version & 0x0f;
    if major == 0 && year == 2000 {
        return None;
    }
    if (1..=12).contains(&month) {
        Some(format!(
            "Android {major}.{minor}.{patch} ({year:04}-{month:02})"
        ))
    } else {
        Some(format!("Android {major}.{minor}.{patch} ({year:04})"))
    }
}

fn prop_like(name: &str) -> bool {
    let base = name
        .trim_start_matches("./")
        .rsplit('/')
        .next()
        .unwrap_or(name);
    matches!(base, "build.prop" | "prop.default" | "default.prop")
}

fn parse_props(editor: &CpioEditor) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in editor.entries() {
        if !prop_like(&entry.name) || entry.data.len() > 2 * 1024 * 1024 {
            continue;
        }
        let text = String::from_utf8_lossy(&entry.data);
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=')
                && !k.trim().is_empty()
                && !v.trim().is_empty()
            {
                out.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
    }
    out
}

fn first_prop(props: &[(String, String)], keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some((_, v)) = props.iter().find(|(k, _)| k == key) {
            return Some(v.clone());
        }
    }
    None
}

fn cmdline_value(cmdline: &str, key: &str) -> Option<String> {
    cmdline
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix(key)?.strip_prefix('=').map(str::to_string))
        .filter(|v| !v.is_empty())
}

/// Extract metadata from a parsed boot image.
pub fn extract(cmdline: &str, editor: &CpioEditor, os_version: u32) -> BootMetadata {
    let props = parse_props(editor);
    let release = first_prop(&props, &["ro.build.version.release"]);
    let android_version =
        decode_os_version(os_version).or_else(|| release.map(|r| format!("Android {r}")));
    let build_fingerprint = first_prop(
        &props,
        &[
            "ro.build.fingerprint",
            "ro.system.build.fingerprint",
            "ro.vendor.build.fingerprint",
            "ro.product.build.fingerprint",
            "ro.odm.build.fingerprint",
            "ro.bootimage.build.fingerprint",
        ],
    );
    let build_incremental = first_prop(
        &props,
        &[
            "ro.build.version.incremental",
            "ro.system.build.version.incremental",
            "ro.vendor.build.version.incremental",
        ],
    );
    let product_model = first_prop(
        &props,
        &[
            "ro.product.model",
            "ro.product.system.model",
            "ro.product.vendor.model",
            "ro.product.odm.model",
        ],
    );
    let product_device = first_prop(
        &props,
        &[
            "ro.product.device",
            "ro.product.system.device",
            "ro.product.vendor.device",
            "ro.product.board",
        ],
    );
    let hardware = cmdline_value(cmdline, "androidboot.hardware")
        .or_else(|| first_prop(&props, &["ro.hardware", "ro.board.platform"]));
    let slot_suffix = cmdline_value(cmdline, "androidboot.slot_suffix");
    BootMetadata {
        android_version,
        build_fingerprint,
        build_incremental,
        product_model,
        product_device,
        hardware,
        slot_suffix,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prop_editor(body: &str) -> CpioEditor {
        let mut e = CpioEditor::from_entries(Vec::new());
        e.add_file("system/etc/ramdisk/build.prop", body.as_bytes().to_vec())
            .unwrap();
        e
    }

    #[test]
    fn decodes_packed_os_version() {
        // Android 12.0.0, 2024-09
        let packed = (12 << 25) | ((2024 - 2000) << 4) | 9;
        assert_eq!(
            decode_os_version(packed).as_deref(),
            Some("Android 12.0.0 (2024-09)")
        );
        assert_eq!(decode_os_version(0), None);
    }

    #[test]
    fn extracts_fingerprint_model_and_incremental_from_ramdisk_props() {
        let body = "ro.build.fingerprint=qti/zpd1202/zpd1202:12/SP1A.210812.016/85:user/release-keys\n\
                    ro.system.build.fingerprint=qti/zpd1202/zpd1202:12/SP1A.210812.016/85:user/release-keys\n\
                    ro.build.version.incremental=85\n\
                    ro.product.model=ZPD1202\n\
                    ro.product.device=tb8788p1_64_wifi_k419\n\
                    ro.hardware=mt8788\n";
        let meta = extract(
            "console=ttyMSM0 androidboot.hardware=mt8788 androidboot.slot_suffix=_b",
            &prop_editor(body),
            0,
        );
        assert_eq!(meta.product_model.as_deref(), Some("ZPD1202"));
        assert_eq!(
            meta.product_device.as_deref(),
            Some("tb8788p1_64_wifi_k419")
        );
        assert_eq!(meta.build_incremental.as_deref(), Some("85"));
        assert!(
            meta.build_fingerprint
                .as_deref()
                .unwrap()
                .starts_with("qti/zpd1202/zpd1202:12/")
        );
        assert_eq!(meta.hardware.as_deref(), Some("mt8788"));
        assert_eq!(meta.slot_suffix.as_deref(), Some("_b"));
        assert_eq!(meta.android_version, None);
    }

    #[test]
    fn ignores_non_prop_entries_and_reads_prop_default() {
        let mut e = CpioEditor::from_entries(Vec::new());
        e.add_file("init", vec![0xAA; 64]).unwrap();
        e.add_file(
            "prop.default",
            b"ro.product.model=ZPD1203\nro.build.fingerprint=test/fp\n".to_vec(),
        )
        .unwrap();
        let meta = extract("", &e, (12 << 25) | ((2025 - 2000) << 4) | 10);
        assert_eq!(meta.product_model.as_deref(), Some("ZPD1203"));
        assert_eq!(
            meta.android_version.as_deref(),
            Some("Android 12.0.0 (2025-10)")
        );
        assert_eq!(meta.build_fingerprint.as_deref(), Some("test/fp"));
        assert!(meta.slot_suffix.is_none());
    }
}
