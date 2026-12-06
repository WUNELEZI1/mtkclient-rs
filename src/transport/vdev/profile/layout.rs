//! Partition layout helpers shared by the default profile and the presets.

/// Lay out partitions from LBA 34 in the given order (1 MiB aligned), returning (name, start LBA, byte count).
fn layout(items: &[(&str, u64)]) -> Vec<(String, u64, u64)> {
    const ALIGN_LBA: u64 = 2048; // 1 MiB
    let mut lba = 34u64;
    let mut out = Vec::with_capacity(items.len());
    for (name, size) in items {
        let start = lba.div_ceil(ALIGN_LBA) * ALIGN_LBA;
        out.push(((*name).to_string(), start, *size));
        lba = start + size.div_ceil(512);
    }
    out
}

pub(super) fn default_partitions() -> Vec<(String, u64, u64)> {
    layout(&[
        ("seccfg", 0x20_000),
        ("misc", 0x10_0000),
        ("para", 0x80_000),
        ("boot_a", 0x20_00000),
        ("boot_b", 0x20_00000),
        ("recovery", 0x30_00000),
        ("vbmeta_a", 0x8000),
        ("vbmeta_b", 0x8000),
        ("super", 0x800_00000),
        ("userdata", 0x4000_00000),
        ("metadata", 0x200_0000),
    ])
}

pub(super) fn v6_partitions() -> Vec<(String, u64, u64)> {
    layout(&[
        ("seccfg", 0x20_000),
        ("misc", 0x10_0000),
        ("boot_a", 0x60_00000),
        ("init_boot_a", 0x80_0000),
        ("vendor_boot_a", 0x60_00000),
        ("vbmeta_system_a", 0x8000),
        ("super", 0x1000_00000),
        ("userdata", 0x8000_00000),
    ])
}

pub(super) fn ab_partitions() -> Vec<(String, u64, u64)> {
    layout(&[
        ("seccfg", 0x20_000),
        ("misc", 0x10_0000),
        ("boot_a", 0x40_00000),
        ("boot_b", 0x40_00000),
        ("vendor_boot_a", 0x40_00000),
        ("vbmeta_a", 0x10000),
        ("vbmeta_b", 0x10000),
        ("vbmeta_system_a", 0x10000),
        ("vbmeta_system_b", 0x10000),
        ("super", 0x2000_00000),
        ("userdata", 0x10000_00000),
    ])
}
