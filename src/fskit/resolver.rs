//! Gate-2 (fscrypt FBE) resolver backed by the real filesystem backend.
//!
//! This closes the loop the stub only described: the on-disk bytes (raw name,
//! per-file nonce, content units) come from [`super::backend::FsToolkitBackend`],
//! and the cryptography stays in [`crate::crypto`] exactly as the oracle tests
//! validated it. Nothing is fabricated: a missing context, an undersized key or
//! a malformed blob is a hard error.
//!
//! Layout facts this relies on (see `crate::crypto::fscrypt_policy`):
//! - the per-file nonce is the last 16 bytes of the `fscrypt_context` xattr;
//! - filename CTS uses an all-zero IV — the nonce only feeds HKDF;
//! - contents XTS uses the inode-local logical block number as its tweak, which
//!   is what `decrypt_sector` encodes (16-byte little-endian tweak).

use super::backend::FsToolkitBackend;
use super::fs_backend::FsBackend;
use super::fscrypt_resolver::{
    FscryptResolver, MAX_CONTENT_BYTES, MAX_CONTEXT_BYTES, MAX_NAME_BYTES,
};
use super::guard::{check_image_size, check_length, check_size};
use crate::crypto::cts::decrypt_cts;
use crate::crypto::fscrypt::{derive_contents_key, derive_filename_key};
use crate::crypto::fscrypt_policy::parse_policy;
use crate::crypto::xts::decrypt_sector;
use crate::error::FsError;

/// Master keys accepted by the v2 KDF (CE/DE keys are 64 bytes).
const MASTER_KEY_LEN: u64 = 64;
/// CTS block size, also the fixed zero IV length for filename decryption.
const CTS_IV: [u8; 16] = [0u8; 16];

/// Real gate-2 resolver.
#[derive(Debug, Clone, Copy, Default)]
pub struct FsToolkitFscryptResolver;

impl FscryptResolver for FsToolkitFscryptResolver {
    fn label(&self) -> &'static str {
        "fs-toolkit"
    }

    fn raw_filename(&self, image: &[u8], inode: u64) -> Result<Vec<u8>, FsError> {
        let raw = FsToolkitBackend.raw_name_by_inode(image, inode)?;
        check_size("encrypted filename", raw.len() as u64, MAX_NAME_BYTES)?;
        if raw.is_empty() {
            return Err(FsError::InvalidInput(format!(
                                "inode {inode} has no directory entry name"
            )));
        }
        Ok(raw)
    }

    fn file_nonce(&self, image: &[u8], inode: u64) -> Result<[u8; 16], FsError> {
        let context = FsToolkitBackend.fscrypt_context_by_inode(image, inode)?;
        check_size("fscrypt context", context.len() as u64, MAX_CONTEXT_BYTES)?;
        // parse_policy rejects v1 here: its 8-byte descriptor is not derivable.
        let policy = parse_policy(&context)?;
        Ok(policy.nonce)
    }

    fn decrypt_filename(
        &self,
        master_key: &[u8],
        nonce: &[u8; 16],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, FsError> {
        check_length("master key", MASTER_KEY_LEN, master_key.len() as u64)?;
        check_size(
            "encrypted filename",
            ciphertext.len() as u64,
            MAX_NAME_BYTES,
        )?;
        let key = derive_filename_key(master_key, nonce)?;
        decrypt_cts(&key, &CTS_IV, ciphertext)
    }

    fn decrypt_contents(
        &self,
        master_key: &[u8],
        nonce: &[u8; 16],
        lblk: u64,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, FsError> {
        check_length("master key", MASTER_KEY_LEN, master_key.len() as u64)?;
        check_image_size("ciphertext", ciphertext.len() as u64)?;
        check_size("ciphertext", ciphertext.len() as u64, MAX_CONTENT_BYTES)?;
        let key = derive_contents_key(master_key, nonce)?;
        let mut data = ciphertext.to_vec();
        decrypt_sector(&key, lblk, &mut data)?;
        Ok(data)
    }
}

#[cfg(test)]
#[path = "resolver/tests.rs"]
mod tests;
