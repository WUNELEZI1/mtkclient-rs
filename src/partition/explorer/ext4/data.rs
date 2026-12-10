//! inode data reads: flat bytes and fscrypt data units.

use super::super::lp::LpTranslator;
use super::EXT4_INODE_FLAG_EXTENTS;
use super::EXTENT_HEADER_MAGIC;
use super::extent::read_inode_extent_blocks;
use super::inode::{get_inode_flags, get_inode_mode, get_inode_size, is_symlink_mode};
use super::superblock::Ext4Superblock;

/// Read all data blocks of an inode (via extent + LP translation)
/// Handles three cases:
///   1. EXT4_INODE_FLAG_EXTENTS → standard extent-tree read (supports depth=0/1)
///   2. symlink (no EXTENTS) → inline data (i_block area, up to 60 bytes)
///   3. empty directory/file (no EXTENTS, size=0) → returns empty
pub(crate) fn read_inode_data<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
    sb: &Ext4Superblock,
    inode_data: &[u8],
) -> Result<Vec<u8>, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    let flags = get_inode_flags(inode_data);
    let mode = get_inode_mode(inode_data);
    let file_size = get_inode_size(inode_data);

    // Empty file/empty directory
    if file_size == 0 {
        return Ok(Vec::new());
    }

    // The i_block area needs at least 2 bytes to read the extent header magic (offset 40..42)
    if inode_data.len() < 42 {
        return Err(format!(
            "Short read: inode data shorter than 42 bytes, got {}",
            inode_data.len()
        ));
    }

    // symlink inline data: the target path is stored directly in the i_block area (up to 60 bytes)
    if is_symlink_mode(mode) && (flags & EXT4_INODE_FLAG_EXTENTS) == 0 {
        let i_block = &inode_data[40..100.min(inode_data.len())];
        let symlink_len = (file_size as usize).min(60).min(i_block.len());
        return Ok(i_block[..symlink_len].to_vec());
    }

    // Non-symlink without extents: legacy block map (indirect blocks), not supported yet
    if (flags & EXT4_INODE_FLAG_EXTENTS) == 0 {
        return Err("inode does not use extents (legacy ext format unsupported)".into());
    }

    // i_block @ offset 40, 60 bytes
    let i_block = &inode_data[40..100.min(inode_data.len())];
    let magic = u16::from_le_bytes(i_block[0..2].try_into().unwrap());
    if magic != EXTENT_HEADER_MAGIC {
        // Inodes of vendor/overlay COW (copy-on-write) partitions may hold a non-standard magic;
        // return empty data instead of an error so ls/cat can handle it gracefully
        return Ok(Vec::new());
    }

    // Assemble in LOGICAL block order; holes / unwritten extents are zeros.
    // The old physical-order concatenation broke fragmented files.
    let blocks = read_inode_extent_blocks(read_fn, lp, sb, inode_data)?;
    let mut data = Vec::with_capacity(file_size as usize);
    for b in blocks {
        data.extend_from_slice(&b.data);
    }
    data.truncate(file_size as usize);
    Ok(data)
}

/// Read an inode's content as fscrypt **data units** with exact lblk, for
/// gate-2 content decryption (B1).
///
/// Each returned `(lblk, bytes, is_zero)` uses the real logical block number
/// from the extent tree, so a fragmented file decrypts correctly: the fscrypt
/// IV is built per data unit from `lblk`, never from file position. `is_zero`
/// marks a hole/unwritten block that is already plaintext zeros and MUST NOT
/// be XTS-decrypted. `unit` is the filesystem block size (Android default
/// 4096, matching the fscrypt data unit). Output is truncated to `i_size`.
pub(crate) fn read_inode_data_units<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
    sb: &Ext4Superblock,
    inode_data: &[u8],
) -> Result<Vec<(u64, Vec<u8>, bool)>, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    let flags = get_inode_flags(inode_data);
    if flags & EXT4_INODE_FLAG_EXTENTS == 0 {
        return Err("inode does not use extents (legacy ext format unsupported)".into());
    }
    if inode_data.len() < 42 {
        return Err("inode data shorter than 42 bytes".into());
    }
    let i_block = &inode_data[40..100.min(inode_data.len())];
    if u16::from_le_bytes(i_block[0..2].try_into().unwrap()) != EXTENT_HEADER_MAGIC {
        return Ok(Vec::new());
    }
    let file_size = get_inode_size(inode_data);
    let mut out = Vec::new();
    for b in read_inode_extent_blocks(read_fn, lp, sb, inode_data)? {
        out.push((b.lblk, b.data, b.is_zero));
    }
    // Trim the tail unit to the exact inode size.
    let mut remaining = file_size as usize;
    for (_, bytes, _) in out.iter_mut() {
        if remaining >= bytes.len() {
            remaining -= bytes.len();
        } else {
            bytes.truncate(remaining);
            remaining = 0;
        }
    }
    Ok(out)
}
