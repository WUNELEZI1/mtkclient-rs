//! AES-256-GCM unwrap of an `encrypted_key` blob plus the pKMblob wrapping-key
//! extraction. Every size is checked before any slicing; a failed GCM tag is a
//! hard error, never a guessed plaintext.

use aes_gcm::aead::{Aead, KeyInit as GcmKeyInit};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::fskit::error::FsError;
use crate::fskit::guard::check_size;

use super::consts::{
    GCM_NONCE_LEN, MASTER_KEY_LEN, MAX_BLOB_BYTES, MIN_ENCRYPTED_KEY_LEN, WRAPPING_KEY_LEN,
    WRAPPING_KEY_OFFSET,
};

/// Authenticated unwrap of a `encrypted_key` blob.
///
/// Layout: `nonce[12] || ciphertext[N] || tag[16]`, AES-256-GCM with empty AAD.
/// `wrapping_key` is the 32-byte key at offset 0x0d of the matching `pKMblob`.
/// Returns the 64-byte plaintext master key only if the GCM tag verifies.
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
    let (nonce, rest) = blob.split_at(GCM_NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(wrapping_key)
        .map_err(|_| FsError::InvalidInput("wrapping key length".into()))?;
    let nonce_arr: [u8; GCM_NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| FsError::InvalidInput("GCM nonce length".into()))?;
    let nonce = Nonce::from(nonce_arr);
    let plain = cipher
        .decrypt(&nonce, rest)
        .map_err(|_| FsError::AuthFailure {
            what: "encrypted_key",
        })?;
    if plain.len() != MASTER_KEY_LEN {
        return Err(FsError::LengthMismatch {
            what: "unwrapped master key",
            expected: MASTER_KEY_LEN as u64,
            got: plain.len() as u64,
        });
    }
    let mut key = [0u8; MASTER_KEY_LEN];
    key.copy_from_slice(&plain);
    Ok(key)
}

/// Extract the 32-byte AES-256 wrapping key from a `pKMblob` Keymaster blob.
/// The magic and a 32-byte payload at offset 0x0d are required; nothing else is
/// interpreted (the surrounding TLV is Keymaster-version specific and unused).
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
    let mut key = [0u8; WRAPPING_KEY_LEN];
    key.copy_from_slice(&blob[WRAPPING_KEY_OFFSET..end]);
    Ok(key)
}
