//! inode lookup and the plain inode field accessors.

use super::super::lp::LpTranslator;
use super::superblock::Ext4Superblock;

/// Read the raw data of the given inode
pub(crate) fn read_inode<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
    sb: &Ext4Superblock,
    inode_num: u32,
) -> Result<Vec<u8>, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    let group = (inode_num - 1) / sb.inodes_per_group;

    // The BGD table is at block 1 (when block_size > 1024) or block 2
    let bgd_base = if sb.block_size > 1024 {
        sb.block_size as u64
    } else {
        2048
    };
    let bgd_entry_offset = bgd_base + (group as u64) * sb.bgd_entry_size as u64;
    let bgd_abs = lp.logical_to_abs(bgd_entry_offset)?;
    let bgd_data = read_fn(bgd_abs, sb.bgd_entry_size as u64)?;
    if bgd_data.len() < 12 {
        return Err(format!(
            "Short read: expected 12 bytes (BGD), got {}",
            bgd_data.len()
        ));
    }
    let inode_table_block = u32::from_le_bytes(bgd_data[8..12].try_into().unwrap());

    // Compute the inode's logical offset within the partition
    let inode_logical_offset = inode_table_block as u64 * sb.block_size as u64
        + (inode_num - 1) as u64 * sb.inode_size as u64;

    // Translate via LP
    let abs_offset = lp.logical_to_abs(inode_logical_offset)?;
    let inode_data = read_fn(abs_offset, sb.inode_size as u64)?;
    Ok(inode_data)
}

/// Get the inode file size (i_size_lo | i_size_hi << 32)
pub(crate) fn get_inode_size(inode_data: &[u8]) -> u64 {
    if inode_data.len() < 8 {
        return 0;
    }
    let size_lo = u32::from_le_bytes(inode_data[4..8].try_into().unwrap());
    let size_hi = if inode_data.len() >= 112 {
        u32::from_le_bytes(inode_data[108..112].try_into().unwrap())
    } else {
        0
    };
    (size_lo as u64) | ((size_hi as u64) << 32)
}

/// Get the inode mode (u16 @ offset 0)
pub(crate) fn get_inode_mode(inode_data: &[u8]) -> u16 {
    if inode_data.len() < 2 {
        return 0;
    }
    u16::from_le_bytes(inode_data[0..2].try_into().unwrap())
}

/// Get the inode flags (u32 @ offset 32)
pub(crate) fn get_inode_flags(inode_data: &[u8]) -> u32 {
    if inode_data.len() < 36 {
        return 0;
    }
    u32::from_le_bytes(inode_data[32..36].try_into().unwrap())
}

/// Whether the inode is a symlink (mode & 0xF000 == 0xA000)
pub(super) fn is_symlink_mode(mode: u16) -> bool {
    (mode & 0xF000) == 0xA000
}
