//! Compatibility gate: reject encryption modes / flag combinations we cannot
//! decrypt instead of ever producing plausible-looking garbage.

use crate::error::FsError;

use super::consts::{MODE_AES_256_CTS, MODE_AES_256_XTS};
use super::parse::FscryptPolicy;

/// Validate that a policy is one this crate can actually decrypt.
///
/// Returns a descriptive error for unsupported modes/flags rather than ever
/// silently producing garbage — the absolute-defense rule.
pub fn ensure_supported(policy: &FscryptPolicy) -> Result<(), FsError> {
    // Only v2 policies are decryptable here: v2 carries a 16-byte key identifier
    // derived by HKDF from the master key, which `select_master_key` matches.
    // v1 carries an 8-byte userspace-assigned `master_key_descriptor` that is
    // NOT derivable from key material (and our `MasterKeyCandidate` has no
    // descriptor field), so accepting v1 would silently fail key selection.
    // Reject it explicitly rather than produce plausible-looking garbage.
    if policy.version != 2 {
        return Err(FsError::InvalidInput(format!(
            "unsupported fscrypt policy version {} (only v2 is decryptable; v1 uses an 8-byte descriptor not derivable from the supplied key)",
            policy.version
        )));
    }
    if policy.contents_mode != MODE_AES_256_XTS {
        return Err(FsError::InvalidInput(format!(
            "unsupported contents encryption mode {} (expected AES-256-XTS={})",
            policy.contents_mode, MODE_AES_256_XTS
        )));
    }
    if policy.filenames_mode != MODE_AES_256_CTS {
        return Err(FsError::InvalidInput(format!(
            "unsupported filenames encryption mode {} (expected AES-256-CTS={})",
            policy.filenames_mode, MODE_AES_256_CTS
        )));
    }
    if policy.direct_key() {
        return Err(FsError::InvalidInput(format!(
            "unsupported fscrypt flags 0x{:02x} (DIRECT_KEY not supported)",
            policy.flags
        )));
    }
    // IV_INO_LBLK_64 (0x08) and IV_INO_LBLK_32 (0x10) ARE supported: they use
    // a per-mode key derived from (master, mode_num, fs_uuid) plus an
    // inode-dependent IV. They are mutually exclusive per the kernel ABI.
    if policy.iv_ino_lblk_64() && policy.iv_ino_lblk_32() {
        return Err(FsError::InvalidInput(format!(
            "invalid fscrypt flags 0x{:02x}: IV_INO_LBLK_64 and IV_INO_LBLK_32 are mutually exclusive",
            policy.flags
        )));
    }
    Ok(())
}
