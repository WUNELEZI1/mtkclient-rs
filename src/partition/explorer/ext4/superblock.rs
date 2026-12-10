//! ext4 superblock parsing: block size, inode geometry and filesystem UUID.

use super::super::lp::LpTranslator;
use super::EXT4_MAGIC;

#[derive(Debug, Clone)]
pub(crate) struct Ext4Superblock {
    pub(crate) block_size: u32,
    pub(crate) inodes_per_group: u32,
    pub(crate) inode_size: u16,
    pub(crate) bgd_entry_size: u16, // 32 or 64, depending on INCOMPAT_64BIT
    /// ext4 `s_uuid` (superblock byte offset 0x68, 16 bytes). Required by
    /// fscrypt IV_INO_LBLK_64/32 per-mode key derivation (info=mode||uuid).
    pub(crate) uuid: [u8; 16],
}

pub(crate) fn read_ext4_superblock<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
) -> Result<Ext4Superblock, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    let abs_off = lp.logical_to_abs(1024)?;
    let data = read_fn(abs_off, 1024)?;
    if data.len() < 1024 {
        return Err("superblock data shorter than 1024 bytes".into());
    }
    let magic = u16::from_le_bytes(data[56..58].try_into().unwrap());
    if magic != EXT4_MAGIC {
        return Err(format!(
            "ext4 magic mismatch: 0x{:04X} (expected 0x{:04X})",
            magic, EXT4_MAGIC
        ));
    }
    let block_size = 1024u32 << u32::from_le_bytes(data[24..28].try_into().unwrap());
    let inodes_per_group = u32::from_le_bytes(data[40..44].try_into().unwrap());
    let inode_size = u16::from_le_bytes(data[88..90].try_into().unwrap());
    let feature_incompat = u32::from_le_bytes(data[96..100].try_into().unwrap());
    // INCOMPAT_64BIT (bit 5 = 0x20) means 64-byte BGD entries
    let bgd_entry_size: u16 = if (feature_incompat & 0x20) != 0 {
        64
    } else {
        32
    };
    // ext4 s_uuid lives at byte offset 0x68 of the superblock (which starts
    // at byte 1024 of the partition). `data` is the 1024-byte superblock.
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&data[0x68..0x78]);
    Ok(Ext4Superblock {
        block_size,
        inodes_per_group,
        inode_size: if inode_size == 0 { 128 } else { inode_size },
        bgd_entry_size,
        uuid,
    })
}
