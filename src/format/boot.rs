//! boot / recovery image parsing and ramdisk unpacking.
//!
//! Parsing is delegated to `fs_toolkit::image::bootimg` (v0~v4 headers, partition
//! slicing), `fs_toolkit::archive::cpio` (newc / 070702 CPIO) and
//! `fs_toolkit::compress` (gzip / lz4 / xz / zstd / raw auto-decompression).
//! This module only keeps the legacy field names used by the command layer.

use fs_toolkit::archive::cpio;
use fs_toolkit::image::bootimg;

pub use fs_toolkit::archive::cpio::CpioEntry;
pub use fs_toolkit::image::bootimg::Version;

#[derive(Debug)]
pub struct BootImage {
    pub version: Version,
    pub page_size: u32,
    pub kernel_size: u32,
    pub kernel_load: u32,
    pub ramdisk_size: u32,
    pub ramdisk_load: u32,
    pub second_size: u32,
    pub tags_load: u32,
    pub name: String,
    pub cmdline: String,
    pub recovery_dtbo_size: u32,
    pub recovery_dtbo_offset: u64,
    pub dtb_size: u32,
    pub dtb_offset: u64,
    pub kernel_off: u64,
    pub ramdisk_off: u64,
    pub second_off: u64,
}

/// Bounds-checked view into an image buffer.
pub fn slice(buf: &[u8], off: u64, size: u32) -> Result<&[u8], String> {
    let end = off
        .checked_add(u64::from(size))
        .ok_or_else(|| format!("Out of bounds: off={off} size={size}"))?;
    if end > buf.len() as u64 {
        return Err(format!(
            "Out of bounds: off={} size={} > buflen={}",
            off,
            size,
            buf.len()
        ));
    }
    Ok(&buf[off as usize..end as usize])
}

pub fn parse(buf: &[u8]) -> Result<BootImage, String> {
    let h = bootimg::parse_header(buf).map_err(|e| e.to_string())?;
    Ok(BootImage {
        version: h.version,
        page_size: h.page_size,
        kernel_size: u32::try_from(h.kernel.size).unwrap_or(u32::MAX),
        kernel_load: h.kernel_addr,
        ramdisk_size: u32::try_from(h.ramdisk.size).unwrap_or(u32::MAX),
        ramdisk_load: h.ramdisk_addr,
        second_size: u32::try_from(h.second.size).unwrap_or(u32::MAX),
        tags_load: h.tags_addr,
        name: h.name,
        cmdline: h.cmdline,
        recovery_dtbo_size: u32::try_from(h.dtbo.size).unwrap_or(u32::MAX),
        recovery_dtbo_offset: h.dtbo.offset,
        dtb_size: u32::try_from(h.dtb.size).unwrap_or(u32::MAX),
        dtb_offset: h.dtb.offset,
        kernel_off: h.kernel.offset,
        ramdisk_off: h.ramdisk.offset,
        second_off: h.second.offset,
    })
}

/// Auto-detect compression by magic and decompress (uncompressed input returned as-is).
pub fn decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    fs_toolkit::compress::decompress_auto(data).map_err(|e| e.to_string())
}

/// Parse newc / 070702 CPIO entries.
pub fn parse_cpio(buf: &[u8]) -> Result<Vec<CpioEntry>, String> {
    cpio::parse(buf).map_err(|e| e.to_string())
}

pub fn classify(entries: &[CpioEntry]) -> &'static str {
    for e in entries {
        let n = e.name.as_str();
        if n == "recovery.fstab"
            || n.ends_with("/recovery.fstab")
            || n == "etc/recovery.fstab"
            || n == "sbin/recovery"
            || n == "init.recovery.rc"
        {
            return "recovery";
        }
    }
    "boot"
}
