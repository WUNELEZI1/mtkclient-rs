//! Filename (CTS) and content (XTS) decryption of the gate-2 call chain.

use crate::crypto::cts::{MAX_FILENAME_BYTES, decrypt_cts};
use crate::crypto::fscrypt::{CONTENTS_KEY_LEN, MASTER_KEY_LEN};
use crate::crypto::fscrypt_policy::{FscryptPolicy, ensure_supported};
use crate::crypto::xts::{MAX_SECTOR_BYTES, decrypt_xts};
use crate::fskit::error::FsError;

use super::iv::{content_iv, filename_iv, inode_hash_for};
use super::key_select::{contents_key_for, filename_key_for};

/// Largest single file-content data unit accepted (matches XTS primitive cap).
pub const MAX_CONTENT_BLOCK: usize = MAX_SECTOR_BYTES as usize;

/// Decrypt one fscrypt filename (raw `d_name` ciphertext) to plaintext bytes.
///
/// `master_key` is the 64-byte CE/DE key selected via `select_master_key`.
/// The per-file filename key is derived from `policy.nonce`, then CTS-decrypted
/// with the policy filename IV; trailing padding zeros are stripped.
pub fn decrypt_filename(
    policy: &FscryptPolicy,
    master_key: &[u8; MASTER_KEY_LEN],
    fs_uuid: &[u8; 16],
    dir_ino: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>, FsError> {
    ensure_supported(policy)?;
    if ciphertext.is_empty() || ciphertext.len() as u64 > MAX_FILENAME_BYTES {
        return Err(FsError::InvalidInput(format!(
            "fscrypt filename ciphertext length {} out of range",
            ciphertext.len()
        )));
    }
    // fscrypt ciphertext length must be a multiple of the policy filename pad
    // (4 << (flags & 3)); this catches a wrong policy/nonce before any decrypt.
    let pad = policy.filename_pad() as usize;
    if !ciphertext.len().is_multiple_of(pad) {
        return Err(FsError::InvalidInput(format!(
            "fscrypt filename length {} is not a multiple of pad {}",
            ciphertext.len(),
            pad
        )));
    }
    let fname_key = filename_key_for(policy, master_key, fs_uuid)?;
    let hashed_ino = inode_hash_for(policy, master_key, dir_ino)?;
    let iv = filename_iv(policy, dir_ino, hashed_ino)?;
    let mut plain = decrypt_cts(&fname_key, &iv, ciphertext)?;

    // Strip fscrypt padding: olen = round_up(max(len,16), pad); the plaintext
    // is NUL-padded within olen. Remove trailing zeros only (never leading).
    while plain.last() == Some(&0) {
        plain.pop();
    }
    if plain.is_empty() {
        return Err(FsError::InvalidInput(
            "fscrypt filename decrypted to empty (wrong key or nonce)".into(),
        ));
    }
    Ok(plain)
}

/// Decrypt one block of file contents in place.
///
/// `master_key` is the selected 64-byte key; `lblk` is the logical data-unit
/// number; `block.len()` must equal the policy data unit size (normally 4096).
pub fn decrypt_content_block(
    policy: &FscryptPolicy,
    master_key: &[u8; MASTER_KEY_LEN],
    fs_uuid: &[u8; 16],
    ino: u64,
    lblk: u64,
    block: &mut [u8],
) -> Result<(), FsError> {
    ensure_supported(policy)?;
    if block.is_empty() || block.len() > MAX_CONTENT_BLOCK {
        return Err(FsError::TooLarge {
            what: "fscrypt content block",
            got: block.len() as u64,
            max: MAX_CONTENT_BLOCK as u64,
        });
    }
    let unit = policy.data_unit_size()? as usize;
    if block.len() != unit {
        return Err(FsError::LengthMismatch {
            what: "fscrypt content block",
            expected: unit as u64,
            got: block.len() as u64,
        });
    }
    let contents_key = contents_key_for(policy, master_key, fs_uuid)?;
    let contents_key_arr: [u8; CONTENTS_KEY_LEN] = contents_key
        .try_into()
        .map_err(|_| FsError::InvalidInput("contents key length".into()))?;
    let hashed_ino = inode_hash_for(policy, master_key, ino)?;
    let iv = content_iv(policy, ino, lblk, hashed_ino)?;
    decrypt_xts(&contents_key_arr, &iv, block)
}
