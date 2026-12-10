//! `fscrypt_context` structure and raw value parsing.

use crate::error::FsError;

use super::consts::{POLICY_V1_LEN, POLICY_V2_LEN};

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
    match value.len() {
        POLICY_V1_LEN => {
            // On-disk `fscrypt_context_v1.version` is FSCRYPT_CONTEXT_V1 = 1
            // (kernel fs/crypto/fscrypt_private.h).  Do not confuse this with
            // the userspace ioctl `fscrypt_policy_v1` whose version is 0.
            if value[0] != 1 {
                return Err(FsError::InvalidInput(format!(
                    "v1 policy length but version byte = {} (expected FSCRYPT_CONTEXT_V1=1)",
                    value[0]
                )));
            }
            // v1 layout: 4-byte header + 8-byte master_key_descriptor +
            // 16-byte nonce = 28 bytes.  The 8-byte descriptor is stored
            // left-aligned in the 16-byte identifier field.
            let mut identifier = [0u8; 16];
            identifier[..8].copy_from_slice(&value[4..12]);
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(&value[12..28]);
            Ok(FscryptPolicy {
                version: 1,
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
