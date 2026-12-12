//! Consumer contract for the **gate-2 (fscrypt FBE)** capabilities.
//!
//! # Why this is still a stub
//!
//! The offline decryption chain has two gates:
//! 1. Block-layer `dm-default-key` (AES-256-XTS) — now handled by
//!    [`crate::crypto::xts_io::XtsBlockReader`], fully offline and testable.
//! 2. Filesystem-layer **fscrypt FBE** — encrypted filenames (AES-256-CTS) and
//!    file contents (AES-256-XTS), with per-file keys derived from a CE/DE
//!    master key.
//!
//! The cryptographic primitives for gate 2 already exist and are oracle-checked
//! in [`crate::crypto::fscrypt`] / [`crate::crypto::cts`]. This module is the
//! *consumer-side contract* for the filesystem bytes those primitives need.
//!
//! # Upstream capability status (verified 2026-12-07)
//!
//! `fs_toolkit-rs` commit `5fee88fa` ("ext4 fscrypt support - raw names,
//! by-inode APIs") **already exposes** the raw-byte hooks this contract needs:
//! `Entry::raw_name()`, `FsReader::raw_name(ino)`,
//! `FsReader::fscrypt_context_by_inode(ino)` (full v1 28B / v2 40B context),
//! `FsReader::fs_uuid()` (`s_uuid` for `IV_INO_LBLK_64/32` per-mode keys),
//! `FsReader::xattr_by_inode(ino, name)` and
//! `FsReader::read_inode_data_units(ino)` (`(lblk, bytes, is_zero)` by `ee_block`).
//! Commit `fe9d3d09` additionally rejects ext4 xattrs with `e_value_inum != 0`.
//! The earlier claim that upstream loses encrypted names to
//! `String::from_utf8_lossy` is therefore **obsolete**.
//!
//! These methods stay `Unsupported` for one reason only: `mtkclient-rs` does not
//! yet take a build-time dependency on `fs_toolkit-rs`, so there is no backend to
//! delegate to. The key source (CE/DE master key) likewise still needs a real
//! device / [`super::key_provider::KeyProvider`]. Following the project's
//! absolute-defense rule, this crate never fabricates a key or a plaintext name.
//!
//! Wiring a real backend is a one-line change at the call site: implement this
//! trait by forwarding to the verified upstream `FsReader` APIs above; no
//! protocol or crypto code needs to change.

use super::guard::{check_image_size, check_size};
use crate::error::FsError;

/// Maximum accepted size of a raw encrypted filename / decrypted name (bytes).
pub(crate) const MAX_NAME_BYTES: u64 = 512;
/// Maximum accepted size of an fscrypt context / xattr blob (bytes).
pub(crate) const MAX_CONTEXT_BYTES: u64 = 4096;
/// Maximum file-content slice handed to a single decrypt call (256 MiB).
pub(crate) const MAX_CONTENT_BYTES: u64 = 256 * 1024 * 1024;

/// Filesystem-side capabilities gate-2 decryption needs from `fs_toolkit-rs`.
///
/// The crypto primitives themselves live in `crate::crypto`; this trait is only
/// about obtaining the on-disk bytes (raw name, nonce) and orchestrating them.
pub trait FscryptResolver {
    /// Stable backend label for diagnostics / inventory.
    fn label(&self) -> &'static str;

    /// Return the **raw** bytes of an encrypted directory entry name.
    ///
    /// `fs_toolkit-rs` currently loses these bytes to `from_utf8_lossy`; a real
    /// implementation needs a raw-name hook upstream. The returned bytes are
    /// the CTS ciphertext to feed to [`crate::crypto::cts::decrypt_cts`].
    fn raw_filename(&self, image: &[u8], inode: u64) -> Result<Vec<u8>, FsError>;

    /// Read the 16-byte fscrypt per-file nonce from an inode's `security.c`
    /// xattr (fscrypt_context_v2).
    fn file_nonce(&self, image: &[u8], inode: u64) -> Result<[u8; 16], FsError>;

    /// Decrypt one encrypted filename given a master key and the file nonce.
    ///
    /// The real implementation derives the per-file filename key via
    /// [`crate::crypto::fscrypt::derive_filename_key`] then calls
    /// [`crate::crypto::cts::decrypt_cts`].
    fn decrypt_filename(
        &self,
        master_key: &[u8],
        nonce: &[u8; 16],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, FsError>;

    /// Decrypt one block of file contents at logical block `lblk`.
    ///
    /// Real impl: derive 64-byte contents key
    /// ([`crate::crypto::fscrypt::derive_contents_key`]) and XTS-decrypt with
    /// the `lblk` tweak (no DIRECT_KEY / IV_INO on the target policy).
    fn decrypt_contents(
        &self,
        master_key: &[u8],
        nonce: &[u8; 16],
        lblk: u64,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, FsError>;
}

/// Backend that declares every gate-2 capability but reports it un-wired.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnimplementedFscryptResolver;

impl FscryptResolver for UnimplementedFscryptResolver {
    fn label(&self) -> &'static str {
        "unimplemented"
    }

    fn raw_filename(&self, image: &[u8], _inode: u64) -> Result<Vec<u8>, FsError> {
        check_image_size("fscrypt image", image.len() as u64)?;
        Err(FsError::Unsupported("raw_filename"))
    }

    fn file_nonce(&self, image: &[u8], _inode: u64) -> Result<[u8; 16], FsError> {
        check_image_size("fscrypt image", image.len() as u64)?;
        Err(FsError::Unsupported("file_nonce"))
    }

    fn decrypt_filename(
        &self,
        master_key: &[u8],
        _nonce: &[u8; 16],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, FsError> {
        check_size(
            "fscrypt master key",
            master_key.len() as u64,
            MAX_CONTEXT_BYTES,
        )?;
        check_size(
            "encrypted filename",
            ciphertext.len() as u64,
            MAX_NAME_BYTES,
        )?;
        Err(FsError::Unsupported("decrypt_filename"))
    }

    fn decrypt_contents(
        &self,
        master_key: &[u8],
        _nonce: &[u8; 16],
        _lblk: u64,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, FsError> {
        check_size(
            "fscrypt master key",
            master_key.len() as u64,
            MAX_CONTEXT_BYTES,
        )?;
        check_size("file contents", ciphertext.len() as u64, MAX_CONTENT_BYTES)?;
        Err(FsError::Unsupported("decrypt_contents"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fskit::types::FSCRYPT_CAPABILITIES;

    fn token<T>(r: Result<T, FsError>) -> &'static str {
        match r {
            Err(FsError::Unsupported(t)) => t,
            Err(o) => panic!("expected Unsupported, got {o:?}"),
            Ok(_) => panic!("stub must not fabricate success"),
        }
    }

    #[test]
    fn inventory_tokens_cover_all_methods() {
        // Compile-time exhaustive match: adding a token without a method (or
        // vice versa) breaks this test.
        for t in FSCRYPT_CAPABILITIES {
            match *t {
                "raw_filename" | "file_nonce" | "decrypt_filename" | "decrypt_contents" => {}
                other => panic!("no resolver method for token {other}"),
            }
        }
        assert_eq!(FSCRYPT_CAPABILITIES.len(), 4);
    }

    #[test]
    fn every_capability_reports_unsupported() {
        let r = UnimplementedFscryptResolver;
        assert_eq!(r.label(), "unimplemented");
        let nonce = [0u8; 16];
        let got = vec![
            token(r.raw_filename(&[], 2)),
            token(r.file_nonce(&[], 2)),
            token(r.decrypt_filename(&[0u8; 64], &nonce, &[0u8; 16])),
            token(r.decrypt_contents(&[0u8; 64], &nonce, 0, &[0u8; 16])),
        ];
        assert_eq!(got, FSCRYPT_CAPABILITIES);
    }

    #[test]
    fn guards_run_before_unsupported() {
        let r = UnimplementedFscryptResolver;
        let nonce = [0u8; 16];
        // Oversized inputs must be rejected by the guard, not reported as
        // Unsupported: absolute defense takes precedence.
        assert!(matches!(
            r.decrypt_filename(&[0u8; 64], &nonce, &vec![0u8; MAX_NAME_BYTES as usize + 1]),
            Err(FsError::TooLarge { .. })
        ));
        assert!(matches!(
            r.decrypt_contents(
                &[0u8; 64],
                &nonce,
                0,
                &vec![0u8; MAX_CONTENT_BYTES as usize + 1]
            ),
            Err(FsError::TooLarge { .. })
        ));
    }

    #[test]
    fn stub_is_zero_sized() {
        assert_eq!(std::mem::size_of::<UnimplementedFscryptResolver>(), 0);
    }
}
