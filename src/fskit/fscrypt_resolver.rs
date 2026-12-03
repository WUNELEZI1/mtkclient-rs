//! Consumer contract for the **gate-2 (fscrypt FBE)** capabilities that the
//! external `fs_toolkit-rs` does not yet expose.
//!
//! # Why this is a stub
//!
//! The offline decryption chain has two gates:
//! 1. Block-layer `dm-default-key` (AES-256-XTS) — now handled by
//!    [`crate::crypto::xts_io::XtsBlockReader`], fully offline and testable.
//! 2. Filesystem-layer **fscrypt FBE** — encrypted filenames (AES-256-CTS) and
//!    file contents (AES-256-XTS), with per-file keys derived from a CE/DE
//!    master key.
//!
//! The cryptographic primitives for gate 2 already exist and are oracle-checked
//! in [`crate::crypto::fscrypt`] / [`crate::crypto::cts`]. What is **missing** is
//! the filesystem-side plumbing that feeds them:
//!
//! - **Raw encrypted filename bytes.** `fs_toolkit-rs`'s directory parser reads
//!   names with `String::from_utf8_lossy`, which destroys the arbitrary bytes of
//!   an encrypted name. There is no API returning the raw `d_name` bytes, so a
//!   decryptor cannot obtain the ciphertext to feed to CTS. This capability
//!   (`raw_filename`) is declared here and reported `Unsupported` until the
//!   upstream exposes a raw-name hook.
//! - **Per-file nonce (`security.c` xattr).** `fs_toolkit-rs` HEAD *can* read
//!   ext4 xattrs, so this is closer to ready — but it is not yet wired through
//!   this crate's contracts, so it stays `Unsupported` until integrated.
//! - **Filename / contents decryption orchestration.** Glue that combines the
//!   master key + nonce → per-file key → CTS/XTS is declared but not wired: the
//!   key source (CE/DE master key) still needs a real device / KeyProvider, and
//!   this crate refuses to fabricate a key.
//!
//! Following the project's absolute-defense rule, every stub method runs the
//! shared [`crate::fskit::guard`] checks first, then returns
//! [`FsError::Unsupported`]. It never fabricates a plaintext name, never
//! returns an all-zero nonce, and never pretends a key was supplied. Swapping in
//! the real implementation later is a one-line change at the wiring site.

use super::error::FsError;
use super::guard::{check_image_size, check_size};

/// Maximum accepted size of a raw encrypted filename / decrypted name (bytes).
const MAX_NAME_BYTES: u64 = 512;
/// Maximum accepted size of an fscrypt context / xattr blob (bytes).
const MAX_CONTEXT_BYTES: u64 = 4096;
/// Maximum file-content slice handed to a single decrypt call (256 MiB).
const MAX_CONTENT_BYTES: u64 = 256 * 1024 * 1024;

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
