//! Parser for the Android metadata-encryption key directory.
//!
//! Layout (`/metadata/vold/metadata_encryption/key/`, AOSP vold / dm-default-key):
//! - `encrypted_key`   : 12-byte GCM nonce + AES-256-GCM ciphertext + 16-byte tag.
//!   The plaintext is the 64-byte dm-crypt AES-256-XTS key.
//! - `keymaster_key_blob`: AOSP Keymaster `KM blob` (magic `pKMblob\0`), the
//!   KeyMint/Keymaster-wrapped KEK used to unwrap `encrypted_key`.
//! - `secdiscardable`  : random seed used to derive the AppID for unwrap.
//! - `stretching`      : either `nopassword` or a stretched-password blob.
//! - `version`         : key format version (single byte).
//!
//! This module is **pure parsing**: it validates structure and reports what an
//! unwrap would need, but it never unwraps, derives, or fabricates a key. The KEK
//! lives inside the TEE; only a [`KeyProvider`](crate::fskit::key_provider) backend
//! with a real key source can complete the chain.
//!
//! Absolute Defense: every field is length-checked before any slice/index; an
//! oversized or truncated blob is rejected, never read past its end.

use crate::fskit::error::FsError;

/// AOSP Keymaster KeyBlob magic: ASCII "pKMblob\0".
pub const KM_BLOB_MAGIC: &[u8; 8] = b"pKMblob\0";
/// GCM nonce length prepended to `encrypted_key`.
pub const GCM_NONCE_LEN: usize = 12;
/// GCM authentication tag length appended to `encrypted_key`.
pub const GCM_TAG_LEN: usize = 16;
/// Plaintext dm-crypt XTS key = two AES-256 keys = 64 bytes.
pub const XTS_PLAINTEXT_LEN: usize = 64;
/// Largest accepted `encrypted_key` (nonce + generous ciphertext + tag).
const MAX_ENCRYPTED_KEY: u64 = 4096;
/// Largest accepted Keymaster blob.
const MAX_KM_BLOB: u64 = 64 * 1024;
/// Largest accepted secdiscardable seed.
const MAX_SECDISCARDABLE: u64 = 1024 * 1024;

/// Result of parsing `encrypted_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedKeyInfo {
    pub nonce: [u8; GCM_NONCE_LEN],
    pub ciphertext_len: usize,
    /// Whether the ciphertext length matches the expected 64-byte XTS key + tag.
    pub looks_like_xts_key: bool,
}

/// Result of parsing `keymaster_key_blob`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmBlobInfo {
    pub version: u16,
    pub blob_len: usize,
    /// True when the standard AOSP magic is present.
    pub standard_magic: bool,
}

/// Password-stretching mode inferred from the `stretching` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StretchMode {
    NoPassword,
    Stretched,
    Unknown,
}

/// Complete triage of one metadata key directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataKeyInfo {
    pub encrypted_key: EncryptedKeyInfo,
    pub km_blob: KmBlobInfo,
    pub secdiscardable_len: usize,
    pub stretch_mode: StretchMode,
    pub format_version: Option<u8>,
    /// All structural checks passed and the layout looks like stock AOSP.
    pub structurally_valid: bool,
}

/// Parse the `encrypted_key` file: 12-byte nonce + ciphertext + 16-byte tag.
pub fn parse_encrypted_key(data: &[u8]) -> Result<EncryptedKeyInfo, FsError> {
    if data.len() as u64 > MAX_ENCRYPTED_KEY {
        return Err(FsError::TooLarge {
            what: "encrypted_key",
            got: data.len() as u64,
            max: MAX_ENCRYPTED_KEY,
        });
    }
    // nonce + at least one ciphertext block + tag
    let min = GCM_NONCE_LEN + 16 + GCM_TAG_LEN;
    if data.len() < min {
        return Err(FsError::LengthMismatch {
            what: "encrypted_key",
            expected: min as u64,
            got: data.len() as u64,
        });
    }
    let mut nonce = [0u8; GCM_NONCE_LEN];
    nonce.copy_from_slice(&data[..GCM_NONCE_LEN]);
    let ciphertext_len = data.len() - GCM_NONCE_LEN - GCM_TAG_LEN;
    let looks_like_xts_key = ciphertext_len == XTS_PLAINTEXT_LEN;
    Ok(EncryptedKeyInfo {
        nonce,
        ciphertext_len,
        looks_like_xts_key,
    })
}

/// Parse the AOSP Keymaster KeyBlob header.
pub fn parse_keymaster_blob(data: &[u8]) -> Result<KmBlobInfo, FsError> {
    if data.len() as u64 > MAX_KM_BLOB {
        return Err(FsError::TooLarge {
            what: "keymaster_key_blob",
            got: data.len() as u64,
            max: MAX_KM_BLOB,
        });
    }
    if data.len() < KM_BLOB_MAGIC.len() + 4 {
        return Err(FsError::LengthMismatch {
            what: "keymaster_key_blob",
            expected: (KM_BLOB_MAGIC.len() + 4) as u64,
            got: data.len() as u64,
        });
    }
    let standard_magic = &data[..8] == KM_BLOB_MAGIC;
    // AOSP blob header: magic(8) | version(u16 LE) | ... ; read version when
    // magic is present, otherwise report 0 and flag non-standard.
    let version = if standard_magic {
        u16::from_le_bytes([data[8], data[9]])
    } else {
        0
    };
    Ok(KmBlobInfo {
        version,
        blob_len: data.len(),
        standard_magic,
    })
}

/// Classify the `stretching` file content.
pub fn parse_stretching(data: &[u8]) -> StretchMode {
    if data == b"nopassword" {
        StretchMode::NoPassword
    } else if data.is_empty() {
        StretchMode::Unknown
    } else {
        StretchMode::Stretched
    }
}

/// Triage a whole metadata key directory from its individual file contents.
///
/// Pass `None` for optional files; missing `version` is tolerated (some builds
/// omit it), missing required blobs yields `InvalidInput`.
pub fn analyze_metadata_keys(
    encrypted_key: &[u8],
    km_blob: &[u8],
    secdiscardable: &[u8],
    stretching: &[u8],
    version: Option<u8>,
) -> Result<MetadataKeyInfo, FsError> {
    if secdiscardable.len() as u64 > MAX_SECDISCARDABLE {
        return Err(FsError::TooLarge {
            what: "secdiscardable",
            got: secdiscardable.len() as u64,
            max: MAX_SECDISCARDABLE,
        });
    }
    let ek = parse_encrypted_key(encrypted_key)?;
    let km = parse_keymaster_blob(km_blob)?;
    let stretch = parse_stretching(stretching);
    let structurally_valid = km.standard_magic && ek.looks_like_xts_key;
    Ok(MetadataKeyInfo {
        encrypted_key: ek,
        km_blob: km,
        secdiscardable_len: secdiscardable.len(),
        stretch_mode: stretch,
        format_version: version,
        structurally_valid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real blobs dumped from the user's ZYB ZPD1203 (MT6768, Android 12),
    // captured via `od -An -tx1` on-device 2026-11-28. Used as a regression
    // vector so structure parsing is pinned to a real device, not a guess.
    fn real_encrypted_key() -> Vec<u8> {
        vec![
            0xc3, 0x9f, 0x64, 0x63, 0xee, 0x6c, 0x5f, 0x07, 0xa9, 0x79, 0xca, 0xe4, 0x88, 0xfc,
            0xc9, 0xdd, 0x13, 0xf7, 0x31, 0x0f, 0x0d, 0xcc, 0x63, 0x9b, 0xb1, 0x11, 0xc6, 0xff,
            0x7a, 0x8b, 0xc6, 0x45, 0xb7, 0x5e, 0xf6, 0xa2, 0xa4, 0x81, 0xf7, 0x19, 0x45, 0xbd,
            0x77, 0xd3, 0x3e, 0xbe, 0x21, 0xd5, 0x8a, 0x36, 0x81, 0x48, 0x62, 0x38, 0xb5, 0x55,
            0x23, 0xfd, 0xc9, 0xd9, 0xac, 0x7c, 0x34, 0x40, 0xf2, 0x5c, 0xfc, 0x17, 0x53, 0xd5,
            0x33, 0x15, 0xe5, 0xca, 0x2b, 0xa7, 0xec, 0x3c, 0x04, 0x26, 0x05, 0x81, 0x90, 0x62,
            0xaf, 0xdd, 0xff, 0x27, 0xde, 0x8f, 0x3c, 0x7c,
        ]
    }

    fn real_km_blob() -> Vec<u8> {
        // Full blob as captured on-device via `od -An -tx1` (magic included).
        let mut v: Vec<u8> = Vec::new();
        v.extend_from_slice(&[
            0x70, 0x4b, 0x4d, 0x62, 0x6c, 0x6f, 0x62, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0xf7,
            0xe3, 0xbd, 0x9e, 0x57, 0xb8, 0x01, 0xb1, 0xd4, 0x6d, 0xfa, 0xb3, 0x8d, 0xef, 0x12,
            0xbe, 0x63, 0x29, 0x7e, 0x0c, 0x63, 0x77, 0xdc, 0x55, 0x17, 0x1f, 0x03, 0xf8, 0xc2,
            0xb3, 0x79, 0x3e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x0c, 0x00, 0x00, 0x00, 0x61, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x10, 0x20,
            0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x30, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x20, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x04,
            0x00, 0x00, 0x20, 0x20, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x20, 0x01, 0x00, 0x00,
            0x00, 0x08, 0x00, 0x00, 0x30, 0x80, 0x00, 0x00, 0x00, 0xf7, 0x01, 0x00, 0x70, 0x01,
            0xbe, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0xc1, 0x02, 0x00, 0x30, 0xc0, 0xd4,
            0x01, 0x00, 0xc2, 0x02, 0x00, 0x30, 0xa7, 0x16, 0x03, 0x00, 0xbd, 0x02, 0x00, 0x60,
            0xc8, 0x85, 0x49, 0xe7, 0x25, 0x01, 0x00, 0x00, 0x75, 0x7a, 0xad, 0x1f, 0x52, 0x0e,
            0x12, 0x3b,
        ]);
        v
    }

    #[test]
    fn real_encrypted_key_parses_as_xts_key() {
        let ek = parse_encrypted_key(&real_encrypted_key()).unwrap();
        assert_eq!(
            ek.nonce,
            [
                0xc3, 0x9f, 0x64, 0x63, 0xee, 0x6c, 0x5f, 0x07, 0xa9, 0x79, 0xca, 0xe4
            ]
        );
        assert_eq!(ek.ciphertext_len, 64);
        assert!(ek.looks_like_xts_key);
    }

    #[test]
    fn real_km_blob_has_standard_magic() {
        let km = parse_keymaster_blob(&real_km_blob()).unwrap();
        assert!(km.standard_magic);
        // magic(8) + version u16 LE bytes 0x00,0x20 -> 0x2000
        assert_eq!(km.version, 0x2000);
        assert_eq!(km.blob_len, 170);
    }

    #[test]
    fn stretching_nopassword_classified() {
        assert_eq!(parse_stretching(b"nopassword"), StretchMode::NoPassword);
        assert_eq!(parse_stretching(b"stretched-blob"), StretchMode::Stretched);
        assert_eq!(parse_stretching(b""), StretchMode::Unknown);
    }

    #[test]
    fn real_directory_is_structurally_valid() {
        let info = analyze_metadata_keys(
            &real_encrypted_key(),
            &real_km_blob(),
            &[0xAB; 16384],
            b"nopassword",
            Some(1),
        )
        .unwrap();
        assert!(info.structurally_valid);
        assert_eq!(info.secdiscardable_len, 16384);
        assert_eq!(info.stretch_mode, StretchMode::NoPassword);
        assert_eq!(info.format_version, Some(1));
    }

    #[test]
    fn truncated_encrypted_key_rejected() {
        let short = real_encrypted_key();
        assert!(parse_encrypted_key(&short[..20]).is_err());
    }

    #[test]
    fn nonstandard_magic_flagged() {
        let mut blob = real_km_blob();
        blob[0] = 0xFF;
        let km = parse_keymaster_blob(&blob).unwrap();
        assert!(!km.standard_magic);
    }

    #[test]
    fn oversized_blob_rejected_before_parse() {
        let huge = vec![0u8; (MAX_KM_BLOB + 1) as usize];
        assert!(matches!(
            parse_keymaster_blob(&huge),
            Err(FsError::TooLarge { .. })
        ));
    }

    #[test]
    fn encrypted_key_wrong_ciphertext_len_not_xts() {
        // 12 nonce + 32 ct + 16 tag = 60 bytes: valid GCM shape but not a 64-byte XTS key.
        let mut ek = vec![0u8; 60];
        ek[0] = 1;
        let parsed = parse_encrypted_key(&ek).unwrap();
        assert_eq!(parsed.ciphertext_len, 32);
        assert!(!parsed.looks_like_xts_key);
    }
}
