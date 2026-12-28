//! `fscrypt_context` structure and raw value parsing.

use crate::error::FsError;

use super::consts::POLICY_V2_LEN;

/// Parsed fscrypt policy from an inode's `"c"` xattr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FscryptPolicy {
    /// Policy version as stored on disk: 1 (v1) or 2 (v2), matching the kernel
    /// `FSCRYPT_CONTEXT_V1`/`FSCRYPT_CONTEXT_V2` constants.
    pub version: u8,
    /// Contents encryption mode number (`MODE_AES_256_XTS` = 1).
    pub contents_mode: u8,
    /// Filenames encryption mode number (`MODE_AES_256_CTS` = 4).
    pub filenames_mode: u8,
    /// Policy flags (padding mask + DIRECT_KEY / IV_INO_LBLK_*).
    pub flags: u8,
    /// v2 only: `log2` of the data unit size; 0 for v1.
    pub log2_data_unit_size: u8,
    /// v1: 8-byte master key descriptor; v2: 16-byte key identifier.
    /// Stored as a 16-byte array, left-aligned, zero-filled for v1.
    pub identifier: [u8; 16],
    /// The 16-byte per-file nonce (HKDF info / filename IV seed).
    pub nonce: [u8; 16],
}
/// Parse a raw `fscrypt_context` xattr value.
///
/// `value` is the raw xattr *value* bytes (not the whole xattr entry), already
/// read from either the inode's inline xattr area or the external xattr block.
pub fn parse_policy(value: &[u8]) -> Result<FscryptPolicy, FsError> {
    match fs_toolkit::crypto::fscrypt_policy::parse_policy(value) {
        Ok(p) => Ok(super::from_toolkit(p)),
        Err(e) => {
            if e.to_string().contains("length") || e.to_string().contains("too short") {
                Err(FsError::LengthMismatch {
                    what: "fscrypt policy",
                    expected: POLICY_V2_LEN as u64,
                    got: value.len() as u64,
                })
            } else {
                Err(FsError::InvalidInput(e.to_string()))
            }
        }
    }
}
