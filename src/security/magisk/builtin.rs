//! Embedded compressed latest-stable Magisk component bundle.
//!
//! `assets/magisk_bundle.xz` contains only the three allowlisted arm64
//! components (`magiskinit`, `magisk`, `init-ld`) packed under `MTKMGPK1`.
//! At runtime the compressed asset is checked against a compiled-in SHA-256,
//! decompressed with the in-house xz decoder, and parsed with strict bounds
//! checks. This is the offline fallback when GitHub has no newer stable
//! release or cannot be reached.

use fs_toolkit::compress::decompress_auto;

use super::payload::{MAX_COMPONENT, MIN_COMPONENT, MagiskPayload};
use crate::crypto::hash::Sha256;

/// Embedded bundle release tag (must match the tag inside the asset).
pub const BUILTIN_TAG: &str = "v31.1";
/// SHA-256 of the compressed asset bytes (compiled-in local integrity check).
pub const BUNDLE_SHA256: &str = "4c03da59343f8095f9566881bcd9175c7e01c9ff4e7eb6928431dd63eb0587f2";
/// Single compressed asset embedded into the executable.
pub const BUNDLE_XZ: &[u8] = include_bytes!("../../../assets/magisk_bundle.xz");

const PACK_MAGIC: &[u8; 8] = b"MTKMGPK1";
const MAX_TAG_BYTES: usize = 64;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn parse_pack(raw: &[u8], expected_tag: &str, source: &str) -> Result<MagiskPayload, String> {
    if raw.len() < PACK_MAGIC.len() + 2 || &raw[..PACK_MAGIC.len()] != PACK_MAGIC {
        return Err("embedded Magisk bundle has a bad header magic".into());
    }
    let mut pos = PACK_MAGIC.len();
    let tag_len = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    if tag_len == 0 || tag_len > MAX_TAG_BYTES || pos + tag_len > raw.len() {
        return Err("embedded Magisk bundle has an invalid version tag length".into());
    }
    let tag = std::str::from_utf8(&raw[pos..pos + tag_len])
        .map_err(|_| "embedded Magisk bundle version tag is not UTF-8".to_string())?;
    if tag != expected_tag {
        return Err(format!(
            "embedded Magisk bundle tag mismatch: asset={tag}, expected={expected_tag}"
        ));
    }
    pos += tag_len;

    let mut parts: Vec<Vec<u8>> = Vec::with_capacity(3);
    for label in ["magiskinit", "magisk", "init-ld"] {
        if pos + 4 > raw.len() {
            return Err(format!(
                "embedded Magisk bundle is truncated before {label}"
            ));
        }
        let len = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
        pos += 4;
        if !(MIN_COMPONENT..=MAX_COMPONENT).contains(&len) {
            return Err(format!(
                "embedded Magisk bundle has invalid {label} size: {len} bytes"
            ));
        }
        if pos + len > raw.len() {
            return Err(format!(
                "embedded Magisk bundle is truncated inside {label}"
            ));
        }
        parts.push(raw[pos..pos + len].to_vec());
        pos += len;
    }
    if pos != raw.len() {
        return Err("embedded Magisk bundle has trailing bytes".into());
    }
    let init_ld = parts.pop().unwrap_or_default();
    let magisk = parts.pop().unwrap_or_default();
    let magiskinit = parts.pop().unwrap_or_default();
    Ok(MagiskPayload {
        magiskinit,
        magisk,
        init_ld,
        source: source.to_string(),
    })
}

fn load_bundle(
    xz: &[u8],
    expected_tag: &str,
    expected_sha256: &str,
) -> Result<MagiskPayload, String> {
    let actual = hex(&Sha256::digest(xz));
    if actual != expected_sha256 {
        return Err(format!(
            "embedded Magisk bundle checksum mismatch (expected {expected_sha256}, got {actual})"
        ));
    }
    let raw =
        decompress_auto(xz).map_err(|e| format!("embedded Magisk bundle xz decode failed: {e}"))?;
    parse_pack(&raw, expected_tag, &format!("builtin:{expected_tag}"))
}

/// Validate and load the compiled-in Magisk bundle.
pub fn load() -> Result<MagiskPayload, String> {
    load_bundle(BUNDLE_XZ, BUILTIN_TAG, BUNDLE_SHA256)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_bundle_decodes_and_matches_known_components() {
        let payload = load().unwrap();
        assert_eq!(payload.source, "builtin:v31.1");
        assert_eq!(payload.magiskinit.len(), 184_376);
        assert_eq!(payload.magisk.len(), 384_440);
        assert_eq!(payload.init_ld.len(), 4_920);
        assert_eq!(
            hex(&Sha256::digest(&payload.magiskinit)),
            "c0c7cc1c8e1afb92bff602164f6aa1bb4103f5028d076216d8bef48496e2f4dc"
        );
        assert_eq!(
            hex(&Sha256::digest(&payload.magisk)),
            "fb0ba1b1f3472d34b8ae21edd3a69c2a44f46a3a7c34e85e37c6b2b57d22b9ec"
        );
        assert_eq!(
            hex(&Sha256::digest(&payload.init_ld)),
            "edc355f90c76bed3ae4b93fd098cd15f5e688840ea5aa104d65ac9dd210ae1d7"
        );
    }

    #[test]
    fn tampered_bundle_fails_local_checksum() {
        let mut bad = BUNDLE_XZ.to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert!(load_bundle(&bad, BUILTIN_TAG, BUNDLE_SHA256).is_err());
    }

    #[test]
    fn parser_rejects_bad_header_tag_and_truncation() {
        let payload = load().unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(PACK_MAGIC);
        raw.extend_from_slice(&(BUILTIN_TAG.len() as u16).to_le_bytes());
        raw.extend_from_slice(BUILTIN_TAG.as_bytes());
        for part in [&payload.magiskinit, &payload.magisk, &payload.init_ld] {
            raw.extend_from_slice(&(part.len() as u32).to_le_bytes());
            raw.extend_from_slice(part);
        }
        assert!(parse_pack(&raw, BUILTIN_TAG, "test").is_ok());
        assert!(parse_pack(&raw[..raw.len() - 1], BUILTIN_TAG, "test").is_err());
        assert!(parse_pack(&raw, "v0.0", "test").is_err());
        let mut bad_magic = raw.clone();
        bad_magic[0] = b'X';
        assert!(parse_pack(&bad_magic, BUILTIN_TAG, "test").is_err());
    }
}
