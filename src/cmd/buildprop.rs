//! Lightweight build.prop reader
//!
//! Strategy (by priority):
//! 1. ext4 filesystem parsing (reuses fs_shell explorer): locate /system/build.prop exactly
//! 2. Raw data search: read the first 64MB and search for key=value strings
//! 3. Virtual A/B COW merge: if ext4 parsing or raw search fails, try merging the COW partition
//!
//! Supports reading from a device partition or a local image file.

use crate::color::Colorize;
use log::{info, warn};
use std::collections::HashMap;

use crate::da::DAXFlash;
use crate::partition::explorer;

/// Key properties to extract and their display names
const BUILDPROP_KEYS: &[(&str, &str)] = &[
    // Treble system properties (preferred; Android 10+ system partition standard)
    ("ro.product.system.model", "Product model"),
    ("ro.product.system.brand", "Brand"),
    ("ro.product.system.name", "Product name"),
    ("ro.product.system.device", "Device codename"),
    ("ro.product.system.manufacturer", "Manufacturer"),
    // Generic properties (runtime merged values)
    ("ro.product.model", "Product model (merged)"),
    ("ro.product.brand", "Brand (merged)"),
    ("ro.product.name", "Product name (merged)"),
    ("ro.product.device", "Device codename (merged)"),
    ("ro.product.manufacturer", "Manufacturer (merged)"),
    // System version
    ("ro.build.version.release", "Android version"),
    ("ro.build.version.os", "System version"),
    ("ro.build.version.sdk", "SDK version"),
    ("ro.build.version.incremental", "Build ID"),
    ("ro.build.version.security_patch", "Security patch"),
    ("ro.build.display.id", "Display version"),
    ("ro.build.fingerprint", "Build fingerprint"),
    ("ro.system.build.fingerprint", "System build fingerprint"),
    ("ro.build.type", "Build type"),
    ("ro.build.tags", "Build tags"),
    ("ro.build.date", "Build date"),
    ("ro.system.build.date", "System build date"),
    ("ro.hardware", "Hardware platform"),
    ("ro.board.platform", "SoC platform"),
    ("ro.product.property_source_order", "Property priority"),
    ("ro.product.first_api_level", "First API level"),
    // Treble and security
    ("ro.treble.enabled", "Treble enabled"),
    ("ro.secure", "Security mode"),
    ("ro.adb.secure", "ADB secure"),
    ("ro.debuggable", "Debuggable"),
    ("ro.allow.mock.location", "Allow mock location"),
    ("security.perf_harden", "Security hardening"),
];

/// Extract build.prop properties from the data
pub fn extract_buildprop(data: &[u8]) -> HashMap<String, String> {
    let mut props = HashMap::new();

    for &(key, _label) in BUILDPROP_KEYS {
        let search_pattern = format!("{}=", key);
        let pattern_bytes = search_pattern.as_bytes();

        let mut search_start = 0;
        let mut last_value: Option<String> = None;

        while search_start < data.len() {
            if let Some(pos) = crate::util::memmem_find(&data[search_start..], pattern_bytes) {
                let abs_pos = search_start + pos + pattern_bytes.len();
                let value_start = abs_pos;
                let value_end = data[value_start..]
                    .iter()
                    .position(|&c| c == b'\n' || c == b'\r' || c == 0)
                    .map(|p| value_start + p)
                    .unwrap_or(data.len().min(value_start + 256));

                if value_end > value_start {
                    let value = String::from_utf8_lossy(&data[value_start..value_end])
                        .trim()
                        .to_string();
                    if !value.is_empty() {
                        last_value = Some(value);
                    }
                }
                search_start = abs_pos;
            } else {
                break;
            }
        }

        if let Some(value) = last_value {
            props.insert(key.to_string(), value);
        }
    }

    props
}

/// Save build.prop to the current directory
fn save_buildprop_file(data: &[u8]) {
    let output_path = "build.prop";
    match std::fs::write(output_path, data) {
        Ok(_) => info!(
            "build.prop saved to the current directory ({} bytes)",
            data.len()
        ),
        Err(e) => warn!("Failed to save build.prop: {}", e),
    }
}

/// Print build.prop properties
pub fn print_buildprop(props: &HashMap<String, String>, source: &str) {
    let mut found = 0;

    // Compute the maximum label column width
    let max_label_width = BUILDPROP_KEYS
        .iter()
        .filter(|(key, _)| props.contains_key(*key))
        .map(|(_, label)| crate::util::display_width(label))
        .max()
        .unwrap_or(10);

    println!();
    println!("  {}", "Android Build Properties".cyan().bold());
    println!("  {}", "─".repeat(max_label_width + 40).dimmed());

    for &(key, label) in BUILDPROP_KEYS {
        if let Some(value) = props.get(key) {
            found += 1;
            let label_width = crate::util::display_width(label);
            let padding = max_label_width.saturating_sub(label_width);
            let display_value = if value.len() > 50 {
                format!("{}...", &value[..47])
            } else {
                value.clone()
            };
            println!(
                "  {} {}{}  {}",
                "│".dimmed(),
                label,
                " ".repeat(padding),
                display_value
            );
        }
    }

    if found == 0 {
        println!(
            "  {}  {}",
            "│".dimmed(),
            "(no property data found)".dimmed()
        );
    }

    println!("  {}", "─".repeat(max_label_width + 40).dimmed());
    println!();

    if found > 0 {
        info!("Extracted {} properties (source: {})", found, source);
    } else {
        warn!("No build.prop properties found (source: {})", source);
        warn!(
            "Possible causes: partition is not ext4, data is incomplete, or the property lies outside the search range"
        );
    }
}

/// buildprop command entry point
///
/// Usage:
///   mtkclient zyb get_build_prop              → read from the system dynamic partition
///   mtkclient zyb get_build_prop system_b     → specify a logical partition name
///   mtkclient zyb get_build_prop `<file>`       → read from a local image file
///
/// Strategy (matching fs_shell explorer):
///   1. Read LP metadata from the super partition and build the extent map
///   2. Read the target logical partition's ext4 filesystem via the LP translator
///   3. Resolve the build.prop path and read its content
pub fn cmd_buildprop(da: &mut DAXFlash, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let target_part = args.first().map(|s| s.as_str()).unwrap_or("system");

    // Local file mode
    if std::path::Path::new(target_part).exists() && !target_part.starts_with('-') {
        info!("Read from file: {}", target_part);
        let file_data =
            std::fs::read(target_part).map_err(|e| format!("Failed to read file: {}", e))?;

        let props = extract_buildprop(&file_data);
        print_buildprop(&props, &format!("File {}", target_part));
        // Do not save again in local file mode
        return Ok(());
    }

    // === Determine the target logical partition name ===
    let logical_name = resolve_logical_name(da, target_part)?;
    info!("Target logical partition: {}", logical_name);

    // === Strategy 1: read from super via the LP translator (matching fs_shell) ===
    info!("Reading from super partition via LP translator...");
    if let Ok((super_addr, _super_size)) = da.find_partition_addr("super") {
        let mut super_read_fn = |offset: u64, len: u64| -> Result<Vec<u8>, String> {
            da.readflash_data(super_addr + offset, len)
                .map_err(|e| format!("DA read of super failed: {}", e))
        };

        // Try several common paths (ext4-internal paths, without leading /)
        let prop_paths = [
            "system/build.prop",
            "system/system/build.prop",
            "build.prop",
        ];
        for prop_path in &prop_paths {
            match explorer::read_file_via_lp(&mut super_read_fn, &logical_name, prop_path) {
                Ok(bp_data) => {
                    info!(
                        "LP ext4 read succeeded: {}/{} ({} bytes)",
                        logical_name,
                        prop_path,
                        bp_data.len()
                    );
                    let props = extract_buildprop(&bp_data);
                    if !props.is_empty() {
                        // Save the raw build.prop to the current directory
                        save_buildprop_file(&bp_data);
                        print_buildprop(
                            &props,
                            &format!("{} (LP ext4: {})", logical_name, prop_path),
                        );
                        return Ok(());
                    }
                    info!(
                        "LP ext4 {} contains no valid properties; trying the next path",
                        prop_path
                    );
                }
                Err(e) => {
                    info!("LP ext4 read {}/{} failed: {}", logical_name, prop_path, e);
                }
            }
        }
    } else {
        warn!("super partition not found; skipping the LP translator method");
    }

    // === Strategy 2: fall back to the legacy path (identity translator + direct read) ===
    info!("LP translator method failed; falling back to direct read...");
    let (addr, size, actual_name) = find_partition_with_smart(da, target_part)?;
    info!(
        "Partition {} (actual: {}): 0x{:08X}, {} bytes",
        target_part, actual_name, addr, size
    );

    let mut read_fn = |offset: u64, len: u64| -> Result<Vec<u8>, String> {
        if offset + len > size {
            return Err(format!(
                "Read beyond partition range: offset=0x{:X}, len={}, size={}",
                offset, len, size
            ));
        }
        da.readflash_data(addr + offset, len)
            .map_err(|e| format!("DA read failed: {}", e))
    };

    let prop_paths_full = [
        "/system/system/build.prop",
        "/system/build.prop",
        "/build.prop",
    ];
    for prop_path in &prop_paths_full {
        if let Ok(bp_data) = explorer::read_file_by_path(&mut read_fn, size, prop_path) {
            info!(
                "ext4 read succeeded: {} ({} bytes)",
                prop_path,
                bp_data.len()
            );
            let props = extract_buildprop(&bp_data);
            if !props.is_empty() {
                save_buildprop_file(&bp_data);
                print_buildprop(&props, &format!("{} (ext4: {})", actual_name, prop_path));
                return Ok(());
            }
        }
    }

    // === Strategy 3: raw data search ===
    info!("ext4 parse failed; falling back to a raw scan...");
    let read_size = std::cmp::min(size, 64 * 1024 * 1024);
    let base_data = da
        .readflash_data(addr, read_size)
        .map_err(|e| format!("Read failed: {}", e))?;

    let props = extract_buildprop(&base_data);
    if !props.is_empty() {
        // Extract the plain-text build.prop content from the raw data
        save_buildprop_file(&base_data);
    }
    print_buildprop(&props, &actual_name);
    Ok(())
}

/// Resolve the logical partition name: system → system_b (based on the current slot)
fn resolve_logical_name(
    da: &mut DAXFlash,
    target: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    // If it is already a full partition name (e.g. system_b), use it as is
    if target.contains('_') {
        return Ok(target.to_string());
    }

    // Read the current active slot from the misc partition
    let slot = read_current_slot(da);
    let slot_suffix = if slot == 0 { "_a" } else { "_b" };
    Ok(format!("{}{}", target, slot_suffix))
}

/// Read the active slot from the bootctrl struct in the misc partition
fn read_current_slot(da: &mut DAXFlash) -> u32 {
    let (misc_addr, misc_size) = match da.find_partition_addr("misc") {
        Ok(r) => r,
        Err(_) => return 0,
    };
    let misc_data = match da.readflash_data(misc_addr, std::cmp::min(misc_size, 0x3000)) {
        Ok(d) => d,
        Err(_) => return 0,
    };
    if misc_data.len() < 0x200C {
        return 0;
    }
    let magic = u32::from_le_bytes(misc_data[0x2000..0x2004].try_into().unwrap_or([0; 4]));
    if magic == 0x424F4F54 {
        u32::from_le_bytes(misc_data[0x2008..0x200C].try_into().unwrap_or([0; 4]))
    } else {
        0
    }
}

/// Find a partition address
fn find_partition_with_smart(
    da: &mut DAXFlash,
    name: &str,
) -> Result<(u64, u64, String), Box<dyn std::error::Error>> {
    if let Ok((addr, size)) = da.find_partition_addr(name) {
        return Ok((addr, size, name.to_string()));
    }

    for suffix in &["_a", "_b"] {
        let slot_name = format!("{}{}", name, suffix);
        if let Ok((addr, size)) = da.find_partition_addr(&slot_name) {
            return Ok((addr, size, slot_name));
        }
    }

    da.ensure_super_metadata()
        .map_err(|e| format!("Failed to load super metadata: {}", e))?;

    if let Some(ref meta) = da.super_metadata
        && let Some((slot_name, offset, size)) = meta.find_partition_smart(name)
        && let Ok((super_addr, _)) = da.find_partition_addr("super")
    {
        return Ok((super_addr + offset, size, slot_name));
    }

    Err(format!(
        "Partition {} not found (tried exact match, A/B slots and dynamic partitions)",
        name
    )
    .into())
}
