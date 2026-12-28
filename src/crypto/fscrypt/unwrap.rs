//! AES-256-GCM key blob unwrap — delegated to `fs_toolkit::crypto::fscrypt`.

use crate::error::FsError;
use crate::fskit::guard::check_size;

use super::consts::{
    GCM_NONCE_LEN, MASTER_KEY_LEN, MAX_BLOB_BYTES, MIN_ENCRYPTED_KEY_LEN, WRAPPING_KEY_LEN,
    WRAPPING_KEY_OFFSET,
};

pub fn unwrap_key_blob(
    wrapping_key: &[u8; 32],
    blob: &[u8],
) -> Result<[u8; MASTER_KEY_LEN], FsError> {
    check_size("encrypted_key blob", blob.len() as u64, MAX_BLOB_BYTES)?;
    if blob.len() < MIN_ENCRYPTED_KEY_LEN {
        return Err(FsError::LengthMismatch {
            what: "encrypted_key blob",
            expected: MIN_ENCRYPTED_KEY_LEN as u64,
            got: blob.len() as u64,
        });
    }
    let _ = GCM_NONCE_LEN;
    fs_toolkit::crypto::fscrypt::unwrap_key_blob(wrapping_key, blob).map_err(|e| {
        let msg = e.to_string();
        if msg.to_ascii_lowercase().contains("auth") || msg.to_ascii_lowercase().contains("tag") {
            FsError::AuthFailure {
                what: "encrypted_key",
            }
        } else {
            FsError::InvalidInput(msg)
        }
    })
}

pub fn wrapping_key_from_blob(blob: &[u8]) -> Result<[u8; WRAPPING_KEY_LEN], FsError> {
    check_size("keymaster key blob", blob.len() as u64, MAX_BLOB_BYTES)?;
    let end = WRAPPING_KEY_OFFSET
        .checked_add(WRAPPING_KEY_LEN)
        .ok_or_else(|| FsError::InvalidInput("wrapping key offset overflow".into()))?;
    if blob.len() < end {
        return Err(FsError::LengthMismatch {
            what: "keymaster key blob",
            expected: end as u64,
            got: blob.len() as u64,
        });
    }
    fs_toolkit::crypto::fscrypt::wrapping_key_from_blob(blob)
        .map_err(|e| FsError::InvalidInput(e.to_string()))
}
