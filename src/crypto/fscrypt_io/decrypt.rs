//! Filename (CTS) and content (XTS) decryption of the gate-2 call chain.

#![allow(dead_code)]
use crate::crypto::cts::MAX_FILENAME_BYTES;
use crate::crypto::fscrypt::MASTER_KEY_LEN;
use crate::crypto::fscrypt_policy::{FscryptPolicy, ensure_supported};
use crate::crypto::xts::MAX_SECTOR_BYTES;
use crate::error::FsError;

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
    let tk = crate::crypto::fscrypt_policy::to_toolkit(policy);
    let plain = fs_toolkit::crypto::fscrypt_io::decrypt_filename(
        &tk, master_key, fs_uuid, dir_ino, ciphertext,
    )
    .map_err(|e| FsError::InvalidInput(e.to_string()))?;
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
    let tk = crate::crypto::fscrypt_policy::to_toolkit(policy);
    fs_toolkit::crypto::fscrypt_io::decrypt_content_block(
        &tk, master_key, fs_uuid, ino, lblk, block,
    )
    .map_err(|e| FsError::InvalidInput(e.to_string()))
}
