//! Per-policy IV construction (kernel `fscrypt_generate_iv`) and the
//! IV_INO_LBLK_32 inode hash helper.

use crate::crypto::fscrypt::{MASTER_KEY_LEN, derive_inode_hash_key, hash_inode_number};
use crate::crypto::fscrypt_policy::{
    FLAG_IV_INO_LBLK_32, FLAG_IV_INO_LBLK_64, FscryptPolicy, ensure_supported,
};
use crate::fskit::error::FsError;

/// Build the 16-byte contents IV for logical data unit `lblk`
/// (kernel `fscrypt_generate_iv`, lblk-based branch).
///
/// - normal / PAD: `LE64(lblk)`, high 8 bytes zero.
/// - `IV_INO_LBLK_64`: `LE64(lblk | (ino << 32))`.
/// - `IV_INO_LBLK_32`: `LE64((u32)(hashed_ino + lblk))` (32-bit wrap).
///
/// `hashed_ino` is `(u32)SipHash-2-4(ino, inode_hash_key)`; only used by
/// `IV_INO_LBLK_32`, ignored otherwise. Compute it via [`inode_hash_for`].
pub fn content_iv(
    policy: &FscryptPolicy,
    ino: u64,
    lblk: u64,
    hashed_ino: u32,
) -> Result<[u8; 16], FsError> {
    ensure_supported(policy)?;
    let value = if policy.flags & FLAG_IV_INO_LBLK_64 != 0 {
        if lblk > u32::MAX as u64 || ino > u32::MAX as u64 {
            return Err(FsError::InvalidInput(
                "IV_INO_LBLK_64 requires lblk and ino <= 2^32-1".into(),
            ));
        }
        lblk | (ino << 32)
    } else if policy.flags & FLAG_IV_INO_LBLK_32 != 0 {
        if lblk > u32::MAX as u64 {
            return Err(FsError::InvalidInput(
                "IV_INO_LBLK_32 requires lblk <= 2^32-1".into(),
            ));
        }
        (hashed_ino as u64).wrapping_add(lblk) as u32 as u64
    } else {
        lblk
    };
    let mut iv = [0u8; 16];
    iv[..8].copy_from_slice(&value.to_le_bytes());
    Ok(iv)
}

/// Build the 16-byte filename IV (lblk_num == 0 in the kernel).
///
/// - normal / PAD: all zeros.
/// - `IV_INO_LBLK_64`: `LE64(dir_ino << 32)`.
/// - `IV_INO_LBLK_32`: `LE64(hashed_ino)` where `hashed_ino` is derived from
///   the directory inode.
pub fn filename_iv(
    policy: &FscryptPolicy,
    dir_ino: u64,
    hashed_ino: u32,
) -> Result<[u8; 16], FsError> {
    ensure_supported(policy)?;
    let mut iv = [0u8; 16];
    if policy.flags & FLAG_IV_INO_LBLK_64 != 0 {
        if dir_ino > u32::MAX as u64 {
            return Err(FsError::InvalidInput(
                "IV_INO_LBLK_64 filename dir inode overflow".into(),
            ));
        }
        iv[..8].copy_from_slice(&(dir_ino << 32).to_le_bytes());
    } else if policy.flags & FLAG_IV_INO_LBLK_32 != 0 {
        iv[..8].copy_from_slice(&(hashed_ino as u64).to_le_bytes());
    }
    Ok(iv)
}

/// Compute `(u32)SipHash-2-4(ino, inode_hash_key)` for an IV_INO_LBLK_32
/// policy. The key is derived from the master key (context 7, empty info).
pub fn inode_hash_for(
    policy: &FscryptPolicy,
    master: &[u8; MASTER_KEY_LEN],
    ino: u64,
) -> Result<u32, FsError> {
    ensure_supported(policy)?;
    if !policy.iv_ino_lblk_32() {
        return Ok(0);
    }
    let key = derive_inode_hash_key(master)?;
    Ok(hash_inode_number(&key, ino))
}
