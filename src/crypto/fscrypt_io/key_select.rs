//! Master-key selection by policy identifier and the per-policy contents /
//! filename key choice (per-file vs per-mode, kernel `fscrypt_setup_v2_file_key`).

use crate::crypto::fscrypt::{
    CONTENTS_KEY_LEN, MASTER_KEY_LEN, PER_FILE_KEY_LEN, derive_contents_key, derive_filename_key,
    derive_mode_key, key_identifier,
};
use crate::crypto::fscrypt_policy::{
    FscryptPolicy, MODE_AES_256_CTS, MODE_AES_256_XTS, ensure_supported,
};
use crate::fskit::error::FsError;

/// A labeled master key candidate for identifier matching.
#[derive(Debug, Clone)]
pub struct MasterKeyCandidate<'a> {
    /// Diagnostic label (e.g. "de:0", "ce:0:current", "default-DE").
    pub label: &'a str,
    /// The 64-byte master key material.
    pub key: &'a [u8; MASTER_KEY_LEN],
}

/// Select the master key whose key identifier matches the policy.
///
/// Returns the matched candidate's label and key. A mismatch across all
/// candidates is a hard error — this is the primary "wrong key" detector.
pub fn select_master_key<'a>(
    policy: &FscryptPolicy,
    candidates: &[MasterKeyCandidate<'a>],
) -> Result<MasterKeyCandidate<'a>, FsError> {
    ensure_supported(policy)?;
    if candidates.is_empty() {
        return Err(FsError::InvalidInput(
            "no master key candidates supplied".into(),
        ));
    }
    for c in candidates {
        if c.key.len() != MASTER_KEY_LEN {
            return Err(FsError::LengthMismatch {
                what: "master key",
                expected: MASTER_KEY_LEN as u64,
                got: c.key.len() as u64,
            });
        }
        let id = key_identifier(c.key)?;
        if id == policy.identifier {
            return Ok(c.clone());
        }
    }
    Err(FsError::AuthFailure {
        what: "fscrypt key identifier (no candidate matches policy)",
    })
}
/// Derive the contents key for a policy, choosing per-file vs per-mode per
/// the kernel's `fscrypt_setup_v2_file_key()`.
pub(super) fn contents_key_for(
    policy: &FscryptPolicy,
    master: &[u8; MASTER_KEY_LEN],
    fs_uuid: &[u8; 16],
) -> Result<Vec<u8>, FsError> {
    if policy.iv_ino_lblk_64() {
        derive_mode_key(
            master,
            crate::crypto::fscrypt::context::IV_INO_LBLK_64_KEY,
            MODE_AES_256_XTS,
            fs_uuid,
            true,
            CONTENTS_KEY_LEN,
        )
    } else if policy.iv_ino_lblk_32() {
        derive_mode_key(
            master,
            crate::crypto::fscrypt::context::IV_INO_LBLK_32_KEY,
            MODE_AES_256_XTS,
            fs_uuid,
            true,
            CONTENTS_KEY_LEN,
        )
    } else {
        Ok(derive_contents_key(master, &policy.nonce)?.to_vec())
    }
}

/// Derive the filename key for a policy (per-file vs per-mode).
pub(super) fn filename_key_for(
    policy: &FscryptPolicy,
    master: &[u8; MASTER_KEY_LEN],
    fs_uuid: &[u8; 16],
) -> Result<Vec<u8>, FsError> {
    if policy.iv_ino_lblk_64() {
        derive_mode_key(
            master,
            crate::crypto::fscrypt::context::IV_INO_LBLK_64_KEY,
            MODE_AES_256_CTS,
            fs_uuid,
            true,
            PER_FILE_KEY_LEN,
        )
    } else if policy.iv_ino_lblk_32() {
        derive_mode_key(
            master,
            crate::crypto::fscrypt::context::IV_INO_LBLK_32_KEY,
            MODE_AES_256_CTS,
            fs_uuid,
            true,
            PER_FILE_KEY_LEN,
        )
    } else {
        Ok(derive_filename_key(master, &policy.nonce)?.to_vec())
    }
}
