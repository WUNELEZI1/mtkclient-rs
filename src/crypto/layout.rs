//! Identify the filesystem and fscrypt feature flags on a raw `userdata` image.
//!
//! A BROM/DA read of `userdata` yields the **encrypted physical block device**.
//! Before any key work, we can still read the on-disk superblock: metadata
//! encryption (dm-default-key) may or may not be active, and the filesystem's
//! own encryption feature flag tells us whether fscrypt is actually in use.
//!
//! Recognised layouts:
//! - ext4: magic 0xEF53 at byte 0x438; `feature_incompat` at 0x460,
//!   `INCOMPAT_ENCRYPT` = bit 6 (0x40).
//! - f2fs: magic 0xF2F52010 at byte 1024 + 0x000; `feature` at 1024 + 0x884,
//!   `F2FS_FEATURE_ENCRYPT` = bit 3 (0x8).
//!
//! This module reads a caller-provided byte slice (the first few KB of the
//! partition). It never reads the whole userdata image into memory.

#![allow(dead_code)]
use crate::error::FsError;
use crate::fskit::guard::check_size;

const EXT4_MAGIC: u16 = 0xEF53;
const EXT4_SB_OFFSET: usize = 1024;
const EXT4_MAGIC_OFF: usize = 0x38; // 1024 + 0x38 = 0x438
const EXT4_FEATURE_INCOMPAT_OFF: usize = 0x60; // relative to 1024 -> 0x460
const EXT4_INCOMPAT_ENCRYPT: u32 = 0x40;

const F2FS_MAGIC: u32 = 0xF2F52010;
const F2FS_SB_OFFSET: usize = 1024;
const F2FS_MAGIC_OFF: usize = 0x000;
const F2FS_FEATURE_OFF: usize = 0x884; // relative to 1024 -> 0xB04
const F2FS_FEATURE_ENCRYPT: u32 = 0x8;

/// Minimum bytes needed to reach either magic: f2fs at 1024..1028,
/// ext4 at 0x438..0x43A (1080..1082), so 1082 covers both.
/// Feature fields are checked separately.
const MIN_MAGIC_BYTES: usize = 1082;
const MAX_SB_SAMPLE: u64 = 1024 * 1024;

/// Filesystem family recognised on a userdata image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    Ext4,
    F2fs,
    /// Not a recognised filesystem superblock (possibly still encrypted at
    /// the block layer, or a vendor-specific layout).
    Unknown,
}

/// Result of inspecting a raw userdata superblock sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutInfo {
    pub kind: FsKind,
    /// Filesystem-level encryption feature flag set in the superblock.
    pub fscrypt_feature: bool,
    /// Little-endian magic value read at the expected offset (for diagnostics).
    pub magic: u32,
    /// Human-readable note.
    pub note: String,
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let s = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let s = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Inspect the first bytes of a userdata image.
///
/// `data` only needs to cover the superblock region (a few KB). Passing a
/// larger buffer is fine as long as it is under [`MAX_SB_SAMPLE`].
pub fn inspect_userdata(data: &[u8]) -> Result<LayoutInfo, FsError> {
    check_size("userdata sb sample", data.len() as u64, MAX_SB_SAMPLE)?;
    if data.len() < MIN_MAGIC_BYTES {
        return Err(FsError::InvalidInput(format!(
            "insufficient userdata sample: need >= {} bytes, got {}",
            MIN_MAGIC_BYTES,
            data.len()
        )));
    }
    let info = fs_toolkit::crypto::layout::inspect_userdata(data)
        .map_err(|e| FsError::InvalidInput(e.to_string()))?;
    Ok(LayoutInfo {
        kind: match info.kind {
            fs_toolkit::crypto::layout::FsKind::Ext4 => FsKind::Ext4,
            fs_toolkit::crypto::layout::FsKind::F2fs => FsKind::F2fs,
            fs_toolkit::crypto::layout::FsKind::Unknown => FsKind::Unknown,
        },
        fscrypt_feature: info.fscrypt_feature,
        magic: info.magic,
        note: info.note,
    })
}
