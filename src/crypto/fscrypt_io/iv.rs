//! Per-policy IV construction (kernel `fscrypt_generate_iv`) and the
//! IV_INO_LBLK_32 inode hash helper.

#![allow(dead_code)]
use crate::crypto::fscrypt::MASTER_KEY_LEN;
use crate::crypto::fscrypt_policy::FscryptPolicy;
use crate::error::FsError;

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
    let tk = crate::crypto::fscrypt_policy::to_toolkit(policy);
    fs_toolkit::crypto::fscrypt_io::content_iv(&tk, ino, lblk, hashed_ino)
        .map_err(|e| FsError::InvalidInput(e.to_string()))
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
    let tk = crate::crypto::fscrypt_policy::to_toolkit(policy);
    fs_toolkit::crypto::fscrypt_io::filename_iv(&tk, dir_ino, hashed_ino)
        .map_err(|e| FsError::InvalidInput(e.to_string()))
}

/// Compute `(u32)SipHash-2-4(ino, inode_hash_key)` for an IV_INO_LBLK_32
/// policy. The key is derived from the master key (context 7, empty info).
pub fn inode_hash_for(
    policy: &FscryptPolicy,
    master: &[u8; MASTER_KEY_LEN],
    ino: u64,
) -> Result<u32, FsError> {
    let tk = crate::crypto::fscrypt_policy::to_toolkit(policy);
    fs_toolkit::crypto::fscrypt_io::inode_hash_for(&tk, master, ino)
        .map_err(|e| FsError::InvalidInput(e.to_string()))
}
