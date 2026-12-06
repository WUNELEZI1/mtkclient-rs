//! ext4 inline / external xattr scanning for the fscrypt `"c"` policy value.

use crate::fskit::error::FsError;

use super::consts::{FSCRYPT_XATTR_INDEX, FSCRYPT_XATTR_NAME, XATTR_IBODY_MAGIC};
use super::parse::{FscryptPolicy, parse_policy};

/// Offset of `i_extra_isize` in an ext4 inode.
pub(crate) const INODE_EXTRA_ISIZE_OFF: usize = 0x80;
/// Offset of `i_file_acl_lo` (external xattr block) in an ext4 inode.
pub(crate) const INODE_FILE_ACL_LO_OFF: usize = 0x68;
/// Size of one `ext4_xattr_entry` fixed header.
pub(crate) const XATTR_ENTRY_HDR: usize = 16;
/// Max xattr region scanned inside an inode (defensive bound).
pub(crate) const MAX_XATTR_REGION: usize = 4096;

/// Extract the `"c"` (index 9) fscrypt policy value from an inline xattr region.
///
/// `region` starts at the 4-byte `0xEA020000` magic inside the inode body
/// (i.e. `inode[128 + i_extra_isize ..]`). `e_value_offs` is relative to
/// IFIRST (`region[4..]`), per Linux `ext4_xattr_ibody_find`.
pub(crate) fn find_fscrypt_xattr(region: &[u8]) -> Result<Option<Vec<u8>>, FsError> {
    if region.len() < 4 {
        return Err(FsError::InvalidInput(
            "xattr region shorter than magic".into(),
        ));
    }
    check_region_len(region.len())?;
    let magic = u32::from_le_bytes(region[..4].try_into().unwrap());
    if magic == 0 {
        return Ok(None); // zero-filled region = no inline xattrs at all
    }
    if magic != XATTR_IBODY_MAGIC {
        return Err(FsError::InvalidInput(format!(
            "xattr ibody magic mismatch: 0x{:08X}",
            magic
        )));
    }
    // IFIRST is region[4..]; e_value_offs is relative to it.
    let ifirst = &region[4..];
    let mut pos = 0usize;
    while pos + XATTR_ENTRY_HDR <= ifirst.len() {
        let name_len = ifirst[pos] as usize;
        let name_index = ifirst[pos + 1];
        let value_offs = u16::from_le_bytes(ifirst[pos + 2..pos + 4].try_into().unwrap()) as usize;
        let value_inum = u32::from_le_bytes(ifirst[pos + 4..pos + 8].try_into().unwrap());
        let value_size = u32::from_le_bytes(ifirst[pos + 8..pos + 12].try_into().unwrap()) as usize;
        if name_len == 0 && value_offs == 0 && value_size == 0 {
            break; // end marker
        }
        let name_start = pos + XATTR_ENTRY_HDR;
        let name_end = name_start + name_len;
        if name_end > ifirst.len() {
            return Err(FsError::InvalidInput("xattr name overruns region".into()));
        }
        if name_index == FSCRYPT_XATTR_INDEX
            && &ifirst[name_start..name_end] == FSCRYPT_XATTR_NAME.as_bytes()
        {
            // fscrypt "c" xattr must be a normal value in this block, never a
            // value stored in a separate inode (e_value_inum != 0).
            if value_inum != 0 {
                return Err(FsError::InvalidInput(format!(
                    "fscrypt xattr has e_value_inum={} (unsupported)",
                    value_inum
                )));
            }
            // value = IFIRST + e_value_offs (Linux ext4 convention).
            let vstart = value_offs;
            let vend = vstart
                .checked_add(value_size)
                .ok_or_else(|| FsError::InvalidInput("xattr value offset overflow".into()))?;
            if vend > ifirst.len() {
                return Err(FsError::InvalidInput("xattr value overruns region".into()));
            }
            return Ok(Some(ifirst[vstart..vend].to_vec()));
        }
        // Next entry: 16 + name_len, aligned to 4.
        pos = (name_end + 3) & !3;
    }
    Ok(None)
}

fn check_region_len(len: usize) -> Result<(), FsError> {
    if len > MAX_XATTR_REGION {
        Err(FsError::TooLarge {
            what: "xattr region",
            got: len as u64,
            max: MAX_XATTR_REGION as u64,
        })
    } else {
        Ok(())
    }
}

/// Read the fscrypt policy from an ext4 inode's inline xattr area.
///
/// `inode_raw` is the full inode bytes (length = `sb.inode_size`, typically 256).
/// Returns `Ok(None)` when the inode has no inline fscrypt policy (caller may
/// then try the external xattr block).
pub fn policy_from_inode_inline(inode_raw: &[u8]) -> Result<Option<FscryptPolicy>, FsError> {
    if inode_raw.len() < INODE_EXTRA_ISIZE_OFF + 2 {
        // A 128-byte inode (i_extra_isize lives at 0x80) has NO inline xattr
        // area at all. This is normal, not corruption: return None so the
        // caller falls back to the external xattr block (i_file_acl_lo).
        return Ok(None);
    }
    let extra = u16::from_le_bytes(
        inode_raw[INODE_EXTRA_ISIZE_OFF..INODE_EXTRA_ISIZE_OFF + 2]
            .try_into()
            .unwrap(),
    ) as usize;
    let start = 128usize
        .checked_add(extra)
        .ok_or_else(|| FsError::InvalidInput("xattr start overflow".into()))?;
    if start >= inode_raw.len() {
        return Ok(None); // no room for inline xattrs
    }
    match find_fscrypt_xattr(&inode_raw[start..])? {
        Some(value) => Ok(Some(parse_policy(&value)?)),
        None => Ok(None),
    }
}

/// Read the fscrypt policy from an external xattr block.
///
/// `block` is a full xattr block (starts with `ext4_xattr_header`, magic at +2),
/// entries start at offset 16. `e_value_offs` is relative to the block start.
pub fn policy_from_xattr_block(block: &[u8]) -> Result<Option<FscryptPolicy>, FsError> {
    if block.len() < 8 {
        return Err(FsError::InvalidInput("xattr block too short".into()));
    }
    let magic = u32::from_le_bytes(block[..4].try_into().unwrap());
    if magic != XATTR_IBODY_MAGIC {
        return Err(FsError::InvalidInput(format!(
            "xattr block magic mismatch: 0x{:08X}",
            magic
        )));
    }
    check_region_len(block.len())?;
    // External block: entries begin at 16; e_value_offs relative to block start.
    let mut pos = 16usize;
    while pos + XATTR_ENTRY_HDR <= block.len() {
        let name_len = block[pos] as usize;
        let name_index = block[pos + 1];
        let value_offs = u16::from_le_bytes(block[pos + 2..pos + 4].try_into().unwrap()) as usize;
        let value_inum = u32::from_le_bytes(block[pos + 4..pos + 8].try_into().unwrap());
        let value_size = u32::from_le_bytes(block[pos + 8..pos + 12].try_into().unwrap()) as usize;
        if name_len == 0 && value_offs == 0 && value_size == 0 {
            break;
        }
        let name_start = pos + XATTR_ENTRY_HDR;
        let name_end = name_start + name_len;
        if name_end > block.len() {
            return Err(FsError::InvalidInput("xattr name overruns block".into()));
        }
        if name_index == FSCRYPT_XATTR_INDEX
            && &block[name_start..name_end] == FSCRYPT_XATTR_NAME.as_bytes()
        {
            if value_inum != 0 {
                return Err(FsError::InvalidInput(format!(
                    "fscrypt xattr has e_value_inum={} (unsupported)",
                    value_inum
                )));
            }
            let vend = value_offs
                .checked_add(value_size)
                .ok_or_else(|| FsError::InvalidInput("xattr value offset overflow".into()))?;
            if vend > block.len() {
                return Err(FsError::InvalidInput("xattr value overruns block".into()));
            }
            return Ok(Some(parse_policy(&block[value_offs..vend])?));
        }
        pos = (name_end + 3) & !3;
    }
    Ok(None)
}

/// The external xattr block number from `i_file_acl_lo` (offset 0x68).
pub fn inode_external_xattr_block(inode_raw: &[u8]) -> Result<Option<u32>, FsError> {
    if inode_raw.len() < INODE_FILE_ACL_LO_OFF + 4 {
        return Err(FsError::InvalidInput(
            "inode too short for i_file_acl_lo".into(),
        ));
    }
    let b = u32::from_le_bytes(
        inode_raw[INODE_FILE_ACL_LO_OFF..INODE_FILE_ACL_LO_OFF + 4]
            .try_into()
            .unwrap(),
    );
    Ok(if b == 0 { None } else { Some(b) })
}
