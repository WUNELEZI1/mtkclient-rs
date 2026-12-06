//! `fscrypt_context` structure and raw value parsing.

use crate::fskit::error::FsError;

use super::consts::{POLICY_V1_LEN, POLICY_V2_LEN};

/// Parsed fscrypt policy from an inode's `"c"` xattr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FscryptPolicy {
    /// Policy version: 0 (v1) or 2 (v2).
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
    match value.len() {
        POLICY_V1_LEN => {
            if value[0] != 0 {
                return Err(FsError::InvalidInput(format!(
                    "v1 policy length but version byte = {}",
                    value[0]
                )));
            }
            let mut identifier = [0u8; 16];
            identifier[..8].copy_from_slice(&value[4..12]);
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(&value[12..28]);
            Ok(FscryptPolicy {
                version: 0,
                contents_mode: value[1],
                filenames_mode: value[2],
                flags: value[3],
                log2_data_unit_size: 0,
                identifier,
                nonce,
            })
        }
        POLICY_V2_LEN => {
            if value[0] != 2 {
                return Err(FsError::InvalidInput(format!(
                    "v2 policy length but version byte = {}",
                    value[0]
                )));
            }
            let mut identifier = [0u8; 16];
            identifier.copy_from_slice(&value[8..24]);
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(&value[24..40]);
            Ok(FscryptPolicy {
                version: 2,
                contents_mode: value[1],
                filenames_mode: value[2],
                flags: value[3],
                log2_data_unit_size: value[4],
                identifier,
                nonce,
            })
        }
        n => Err(FsError::LengthMismatch {
            what: "fscrypt_context",
            expected: POLICY_V2_LEN as u64,
            got: n as u64,
        }),
    }
}
