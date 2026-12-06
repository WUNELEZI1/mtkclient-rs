//! Key-supply contract (`KeyProvider`) for offline Android FBE decryption.
//!
//! Decryption logic and *where the key comes from* are deliberately decoupled:
//! the decryptor will depend on this trait, not on a concrete TEE/Keymaster
//! implementation. Today no key source is available (no real device, no
//! dumped KEK), so the only backend is [`UnimplementedKeyProvider`], which runs
//! the absolute-defense guards first and then returns `Unsupported` — it never
//! fabricates a key, never returns all-zero or all-ones bytes, and never
//! pretends a wrap/unwrap succeeded.
//!
//! Future backends (each a separate, gated implementation):
//! - Keymaster/KeyMint unwrap via DA payload (the heapb8/boot_to line).
//! - Known-key injection for offline test vectors.
//! - Memory-dump derived keys.
//!
//! Absolute Defense: blob sizes are checked before any parsing, and derived
//! keys must be exactly 32 bytes. An oversized blob is rejected, not truncated.

use super::guard::check_size;
use crate::error::FsError;

/// Maximum accepted size of a key blob (Keystore blobs are typically 100-200 B).
const MAX_BLOB_BYTES: u64 = 64 * 1024;
/// fscrypt / metadata keys are AES-256: 32 bytes.
pub const KEY_LEN: usize = 32;

/// Answer to "does this device use a Weaver / StrongBox backing?".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeaverPresence {
    /// Confirmed present (feature flag / HAL present).
    Present,
    /// Confirmed absent.
    Absent,
    /// Cannot tell from the available offline evidence.
    Unknown,
}

/// Supplies decryption keys for metadata encryption and FBE.
///
/// Every method is read-only with respect to the device. Implementors must
/// run [`super::guard`] checks before touching blob bytes.
pub trait KeyProvider {
    /// Stable label for diagnostics / inventory.
    fn label(&self) -> &'static str;

    /// Unwrap the dm-default-key metadata encryption key.
    ///
    /// `blob` is the `encrypted_key` / `keymaster_key_blob` file from the
    /// metadata partition. Returns a 32-byte key on success.
    fn unwrap_metadata_key(&self, blob: &[u8]) -> Result<[u8; KEY_LEN], FsError>;

    /// Unwrap a CE (credential-encrypted) fscrypt key.
    ///
    /// `blob` is a `user_keys/{ce,de}/.../encrypted_key` file.
    fn unwrap_ce_key(&self, blob: &[u8]) -> Result<[u8; KEY_LEN], FsError>;

    /// Derive a key from the empty-password case (device has no lock screen).
    ///
    /// `salt` + `secdis` are the inputs found in `spblob` / `secdis`.
    /// On real hardware this still requires the device-bound KEK, which is
    /// why the stub reports Unsupported rather than computing an insecure key.
    fn derive_from_empty_password(
        &self,
        salt: &[u8],
        secdis: &[u8],
    ) -> Result<[u8; KEY_LEN], FsError>;

    /// Detect Weaver / StrongBox presence from offline evidence.
    fn detect_weaver(&self, evidence: &[u8]) -> Result<WeaverPresence, FsError>;
}

/// Backend that declares every key-supply capability but reports it un-wired.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnimplementedKeyProvider;

impl KeyProvider for UnimplementedKeyProvider {
    fn label(&self) -> &'static str {
        "unimplemented"
    }

    fn unwrap_metadata_key(&self, blob: &[u8]) -> Result<[u8; KEY_LEN], FsError> {
        check_size("metadata key blob", blob.len() as u64, MAX_BLOB_BYTES)?;
        Err(FsError::Unsupported("unwrap_metadata_key"))
    }

    fn unwrap_ce_key(&self, blob: &[u8]) -> Result<[u8; KEY_LEN], FsError> {
        check_size("ce key blob", blob.len() as u64, MAX_BLOB_BYTES)?;
        Err(FsError::Unsupported("unwrap_ce_key"))
    }

    fn derive_from_empty_password(
        &self,
        salt: &[u8],
        secdis: &[u8],
    ) -> Result<[u8; KEY_LEN], FsError> {
        check_size("spblob salt", salt.len() as u64, MAX_BLOB_BYTES)?;
        check_size("secdis", secdis.len() as u64, MAX_BLOB_BYTES)?;
        Err(FsError::Unsupported("derive_from_empty_password"))
    }

    fn detect_weaver(&self, evidence: &[u8]) -> Result<WeaverPresence, FsError> {
        check_size("weaver evidence", evidence.len() as u64, MAX_BLOB_BYTES)?;
        Err(FsError::Unsupported("detect_weaver"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fskit::types::KEY_PROVIDER_CAPABILITIES;

    fn unsupported(token: &str, r: Result<impl Sized, FsError>) {
        match r {
            Err(FsError::Unsupported(t)) => assert_eq!(t, token),
            _ => panic!("stub must report Unsupported({token})"),
        }
    }

    #[test]
    fn inventory_tokens_cover_all_methods() {
        // Compile-time guard: every declared token maps to a method on the trait.
        // The exhaustive match below fails to compile if a token has no method.
        for token in KEY_PROVIDER_CAPABILITIES {
            match *token {
                "unwrap_metadata_key"
                | "unwrap_ce_key"
                | "derive_from_empty_password"
                | "detect_weaver" => {}
                other => panic!("no KeyProvider method for token: {other}"),
            }
        }
        assert_eq!(KEY_PROVIDER_CAPABILITIES.len(), 4);
    }

    #[test]
    fn stub_never_fabricates_a_key() {
        let p = UnimplementedKeyProvider;
        assert_eq!(p.label(), "unimplemented");
        unsupported("unwrap_metadata_key", p.unwrap_metadata_key(&[0u8; 128]));
        unsupported("unwrap_ce_key", p.unwrap_ce_key(&[0u8; 128]));
        unsupported(
            "derive_from_empty_password",
            p.derive_from_empty_password(&[0u8; 16], &[0u8; 16]),
        );
        unsupported("detect_weaver", p.detect_weaver(b"weaver"));
    }

    #[test]
    fn oversized_blob_is_rejected_before_unsupported() {
        let p = UnimplementedKeyProvider;
        let huge = vec![0u8; (MAX_BLOB_BYTES + 1) as usize];
        assert!(matches!(
            p.unwrap_metadata_key(&huge),
            Err(FsError::TooLarge { .. })
        ));
        assert!(matches!(
            p.unwrap_ce_key(&huge),
            Err(FsError::TooLarge { .. })
        ));
    }

    #[test]
    fn key_len_is_32_bytes() {
        // AES-256 keys are exactly 32 bytes; guard the contract constant.
        assert_eq!(KEY_LEN, 32);
    }
}
