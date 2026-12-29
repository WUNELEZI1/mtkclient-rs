//! Static key provider: the user already holds the plaintext keys.
//!
//! This is the offline path used when keys are supplied directly (a hex string
//! typed on the command line, or a recorded test vector). It never derives,
//! guesses or zero-pads: the keys are exactly what the caller configured, and a
//! blob is only accepted as a size-checked argument so the trait shape stays
//! uniform with a future Keymaster backend.
//!
//! What this backend deliberately does **not** do:
//! - derive a key from an empty password (that still needs the device-bound KEK);
//! - claim to detect Weaver / StrongBox (offline evidence is inconclusive, so it
//!   reports [`WeaverPresence::Unknown`] instead of guessing).

use super::guard::check_size;
use super::key_provider::{KEY_LEN, KeyProvider, WeaverPresence};
use crate::error::FsError;
use fs_toolkit::fs_toolkit_base::Zeroize;

/// Maximum accepted size of a key blob (Keystore blobs are typically 100-200 B).
const MAX_BLOB_BYTES: u64 = 64 * 1024;

/// Provider that answers with pre-supplied plaintext keys.
#[derive(Clone)]
pub struct StaticKeyProvider {
    metadata_key: [u8; KEY_LEN],
    ce_key: [u8; KEY_LEN],
}

impl std::fmt::Debug for StaticKeyProvider {
    /// Never print key material, even under `{:?}` in logs or panic messages.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticKeyProvider")
            .field("metadata_key", &"<redacted>")
            .field("ce_key", &"<redacted>")
            .finish()
    }
}

/// Wipe both plaintext keys from memory when the provider is dropped. This
/// closes the "keys never persist" red line for the offline static path:
/// key bytes exist only for the lifetime of this object and are zeroized on
/// scope exit (including on error unwinding), not left in freed heap pages.
impl Drop for StaticKeyProvider {
    fn drop(&mut self) {
        self.metadata_key.zeroize_self();
        self.ce_key.zeroize_self();
    }
}

impl StaticKeyProvider {
    /// Build from raw keys.
    pub const fn new(metadata_key: [u8; KEY_LEN], ce_key: [u8; KEY_LEN]) -> Self {
        Self {
            metadata_key,
            ce_key,
        }
    }

    /// Build from hex strings (with or without a `0x` prefix).
    ///
    /// Both keys must decode to exactly [`KEY_LEN`] bytes; shorter or longer
    /// input is rejected rather than padded.
    pub fn from_hex(metadata_hex: &str, ce_hex: &str) -> Result<Self, FsError> {
        Ok(Self {
            metadata_key: parse_key_hex("metadata key", metadata_hex)?,
            ce_key: parse_key_hex("ce key", ce_hex)?,
        })
    }

    /// The configured metadata key (for diagnostics that must not log secrets,
    /// callers should prefer [`KeyProvider::label`] instead).
    pub const fn metadata_key(&self) -> &[u8; KEY_LEN] {
        &self.metadata_key
    }
}

impl KeyProvider for StaticKeyProvider {
    fn label(&self) -> &'static str {
        "static"
    }

    fn unwrap_metadata_key(&self, blob: &[u8]) -> Result<[u8; KEY_LEN], FsError> {
        check_size("metadata key blob", blob.len() as u64, MAX_BLOB_BYTES)?;
        Ok(self.metadata_key)
    }

    fn unwrap_ce_key(&self, blob: &[u8]) -> Result<[u8; KEY_LEN], FsError> {
        check_size("ce key blob", blob.len() as u64, MAX_BLOB_BYTES)?;
        Ok(self.ce_key)
    }

    fn derive_from_empty_password(
        &self,
        salt: &[u8],
        secdis: &[u8],
    ) -> Result<[u8; KEY_LEN], FsError> {
        check_size("salt", salt.len() as u64, MAX_BLOB_BYTES)?;
        check_size("secdis", secdis.len() as u64, MAX_BLOB_BYTES)?;
        // The empty-password path still needs the device-bound KEK; a static
        // provider has no way to obtain it, and inventing one would be a lie.
        Err(FsError::Unsupported("derive_from_empty_password"))
    }

    fn detect_weaver(&self, evidence: &[u8]) -> Result<WeaverPresence, FsError> {
        check_size("weaver evidence", evidence.len() as u64, MAX_BLOB_BYTES)?;
        Ok(WeaverPresence::Unknown)
    }
}

/// Decode one hex key, requiring exactly [`KEY_LEN`] bytes.
fn parse_key_hex(what: &'static str, hex: &str) -> Result<[u8; KEY_LEN], FsError> {
    // `parse_hex` only understands a lowercase prefix; accept `0X` too.
    let body = crate::util::strip_hex_prefix(hex);
    let bytes =
        crate::util::parse_hex(body).map_err(|e| FsError::InvalidInput(format!("{what}: {e}")))?;
    if bytes.len() != KEY_LEN {
        return Err(FsError::LengthMismatch {
            what,
            expected: KEY_LEN as u64,
            got: bytes.len() as u64,
        });
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&bytes);
    Ok(key)
}

#[cfg(test)]
#[path = "static_key/tests.rs"]
mod tests;
