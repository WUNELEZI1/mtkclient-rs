//! Filesystem-backend contract — the "filesystem low level" boundary that
//! mtkclient-rs delegates to `fs_toolkit-rs`.
//!
//! # Division of labour (per user decision)
//!
//! - **fs_toolkit-rs** owns all filesystem low-level work: detect / list / stat
//!   / xattr / by-inode raw reads / write-side commit / format / vendor_boot /
//!   signature verification. It hands mtkclient-rs **raw on-disk bytes only**.
//! - **mtkclient-rs** owns the cryptography (AES-XTS / CBC-CS3 / HKDF / AES-GCM,
//!   already oracle-checked in `crate::crypto`) and the device/DA/Flash flow.
//!
//! This module declares the consumer-side trait and a stub backend that fails
//! loudly (`FsError::Unsupported`) instead of fabricating a filesystem. It is
//! deliberately dependency-free: no crate reference to `fs_toolkit-rs`, only
//! byte slices and owned data. A real backend is a one-line wiring change at
//! the call site once the upstream crate is adopted.
//!
//! Every method runs the shared [`super::guard`] checks first (absolute-defense:
//! size / count anomalies abort before any parsing), then returns
//! `Unsupported`. The stub never returns a plaintext name, an all-zero UUID,
//! or a fabricated partition table.

use crate::error::FsError;

use super::guard::{check_image_size, check_size};
use super::types::{DataUnit, FsEntry, FsKind};

/// Hard cap for an overlay spec / vendor_boot image handed to the backend.
const MAX_SPEC_BYTES: u64 = 512 * 1024 * 1024;
/// Hard cap for entries returned by one directory walk.
const MAX_ENTRIES: u64 = 1_000_000;

/// Consumer contract for filesystem low-level operations.
///
/// Implementors MUST run the shared guards before parsing and MUST NOT fabricate
/// success. The stub arm here documents the exact surface `fs_toolkit-rs` must
/// expose; see `docs/FS_TOOLKIT_RS_BACKEND_REQUIREMENTS.md` for the mapping.
pub trait FsBackend {
    /// Stable backend label for diagnostics / inventory.
    fn label(&self) -> &'static str;

    /// Detect filesystem kind from image magic (read header only).
    fn detect_fs_kind(&self, image: &[u8]) -> Result<FsKind, FsError>;

    /// List the direct children of a directory path.
    fn list_dir(&self, image: &[u8], path: &str) -> Result<Vec<FsEntry>, FsError>;

    /// Recursively walk the whole image into a flat entry list.
    fn walk_tree(&self, image: &[u8]) -> Result<Vec<FsEntry>, FsError>;

    /// Stat one entry by path.
    fn stat_entry(&self, image: &[u8], path: &str) -> Result<FsEntry, FsError>;

    /// Read a whole file by path.
    fn read_file(&self, image: &[u8], path: &str) -> Result<Vec<u8>, FsError>;

    /// Read a named extended attribute by path.
    fn read_xattr(&self, image: &[u8], path: &str, name: &str) -> Result<Option<Vec<u8>>, FsError>;

    /// Return the raw `d_name` bytes of a directory entry by inode.
    fn raw_name_by_inode(&self, image: &[u8], inode: u64) -> Result<Vec<u8>, FsError>;

    /// Read a named xattr by inode (bypasses ciphertext paths).
    fn xattr_by_inode(
        &self,
        image: &[u8],
        inode: u64,
        name: &str,
    ) -> Result<Option<Vec<u8>>, FsError>;

    /// Read raw file content by inode (XTS ciphertext input).
    fn read_by_inode(&self, image: &[u8], inode: u64) -> Result<Vec<u8>, FsError>;

    /// Return the complete fscrypt policy context (v1 28B / v2 40B) by inode.
    fn fscrypt_context_by_inode(&self, image: &[u8], inode: u64) -> Result<Vec<u8>, FsError>;

    /// Return the filesystem UUID (`ext4 s_uuid` @ 0x68), needed for per-mode keys.
    fn fs_uuid(&self, image: &[u8]) -> Result<[u8; 16], FsError>;

    /// Read file data as `(lblk, bytes, is_zero)` units keyed by `ee_block`.
    fn read_inode_data_units(&self, image: &[u8], inode: u64) -> Result<Vec<DataUnit>, FsError>;

    /// Build a filesystem image from an overlay spec (write side).
    fn build_fs_image(&self, kind: FsKind, spec: &[u8]) -> Result<Vec<u8>, FsError>;

    /// Format (erase) a filesystem image of the given logical size.
    fn format_fs_image(&self, kind: FsKind, total_size: u64) -> Result<Vec<u8>, FsError>;

    /// Parse a vendor_boot v3/v4 image into a JSON-ish description.
    fn parse_vendor_boot(&self, image: &[u8]) -> Result<Vec<u8>, FsError>;

    /// Verify a PKCS#1 v1.5 / X.509 signature over `data` with `sig` + `cert`.
    fn verify_signature(&self, data: &[u8], sig: &[u8], cert: &[u8]) -> Result<(), FsError>;
}

/// Stub backend: every capability reports `Unsupported` after guard checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnimplementedFsBackend;

impl UnimplementedFsBackend {
    fn unsupported(token: &'static str) -> FsError {
        FsError::Unsupported(token)
    }

    /// Guard the declared image length before any parsing work.
    ///
    /// Split out so the guard-before-unsupported ordering can be verified in tests
    /// without allocating an image at the limit.
    fn guard_image_len(len: u64) -> Result<(), FsError> {
        check_image_size("image", len)
    }
}

impl FsBackend for UnimplementedFsBackend {
    fn label(&self) -> &'static str {
        "unimplemented-fs-backend"
    }

    fn detect_fs_kind(&self, image: &[u8]) -> Result<FsKind, FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("detect_fs_kind"))
    }

    fn list_dir(&self, image: &[u8], _path: &str) -> Result<Vec<FsEntry>, FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("list_dir"))
    }

    fn walk_tree(&self, image: &[u8]) -> Result<Vec<FsEntry>, FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("walk_tree"))
    }

    fn stat_entry(&self, image: &[u8], _path: &str) -> Result<FsEntry, FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("stat_entry"))
    }

    fn read_file(&self, image: &[u8], _path: &str) -> Result<Vec<u8>, FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("read_file"))
    }

    fn read_xattr(
        &self,
        image: &[u8],
        _path: &str,
        _name: &str,
    ) -> Result<Option<Vec<u8>>, FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("read_xattr"))
    }

    fn raw_name_by_inode(&self, image: &[u8], _inode: u64) -> Result<Vec<u8>, FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("raw_name_by_inode"))
    }

    fn xattr_by_inode(
        &self,
        image: &[u8],
        _inode: u64,
        _name: &str,
    ) -> Result<Option<Vec<u8>>, FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("xattr_by_inode"))
    }

    fn read_by_inode(&self, image: &[u8], _inode: u64) -> Result<Vec<u8>, FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("read_by_inode"))
    }

    fn fscrypt_context_by_inode(&self, image: &[u8], _inode: u64) -> Result<Vec<u8>, FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("fscrypt_context_by_inode"))
    }

    fn fs_uuid(&self, image: &[u8]) -> Result<[u8; 16], FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("fs_uuid"))
    }

    fn read_inode_data_units(&self, image: &[u8], _inode: u64) -> Result<Vec<DataUnit>, FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("read_inode_data_units"))
    }

    fn build_fs_image(&self, _kind: FsKind, spec: &[u8]) -> Result<Vec<u8>, FsError> {
        check_size("spec", spec.len() as u64, MAX_SPEC_BYTES)?;
        Err(Self::unsupported("build_fs_image"))
    }

    fn format_fs_image(&self, _kind: FsKind, total_size: u64) -> Result<Vec<u8>, FsError> {
        check_size("total_size", total_size, MAX_SPEC_BYTES)?;
        Err(Self::unsupported("format_fs_image"))
    }

    fn parse_vendor_boot(&self, image: &[u8]) -> Result<Vec<u8>, FsError> {
        Self::guard_image_len(image.len() as u64)?;
        Err(Self::unsupported("parse_vendor_boot"))
    }

    fn verify_signature(&self, data: &[u8], sig: &[u8], cert: &[u8]) -> Result<(), FsError> {
        check_size("data", data.len() as u64, MAX_SPEC_BYTES)?;
        check_size("sig", sig.len() as u64, MAX_SPEC_BYTES)?;
        check_size("cert", cert.len() as u64, MAX_SPEC_BYTES)?;
        Err(Self::unsupported("verify_signature"))
    }
}

#[cfg(test)]
mod tests {
    use super::super::types::FS_BACKEND_CAPABILITIES;
    use super::*;

    fn token<T>(r: Result<T, FsError>) -> &'static str {
        match r {
            Err(FsError::Unsupported(t)) => t,
            Err(other) => panic!("stub must report Unsupported, got {other:?}"),
            Ok(_) => panic!("stub must not fabricate success"),
        }
    }

    #[test]
    fn inventory_covers_every_method() {
        let b = UnimplementedFsBackend;
        let img: &[u8] = &[];
        let reported: Vec<&str> = vec![
            token(b.detect_fs_kind(img)),
            token(b.list_dir(img, "/")),
            token(b.walk_tree(img)),
            token(b.stat_entry(img, "/x")),
            token(b.read_file(img, "/x")),
            token(b.read_xattr(img, "/x", "security.selinux")),
            token(b.raw_name_by_inode(img, 2)),
            token(b.xattr_by_inode(img, 2, "c")),
            token(b.read_by_inode(img, 2)),
            token(b.fscrypt_context_by_inode(img, 2)),
            token(b.fs_uuid(img)),
            token(b.read_inode_data_units(img, 2)),
            token(b.build_fs_image(FsKind::Ext4, &[])),
            token(b.format_fs_image(FsKind::Ext4, 1024)),
            token(b.parse_vendor_boot(img)),
            token(b.verify_signature(&[], &[], &[])),
        ];
        assert_eq!(reported.len(), FS_BACKEND_CAPABILITIES.len());
        for (got, expected) in reported.iter().zip(FS_BACKEND_CAPABILITIES.iter()) {
            assert_eq!(got, expected, "stub arm drifted from backend inventory");
        }
    }

    #[test]
    fn guards_run_before_unsupported() {
        let b = UnimplementedFsBackend;
        // A guard failure (TooLarge) takes precedence over Unsupported. The guard is the
        // first statement of every trait method; asserting it through the length helper
        // avoids allocating a 64 GiB image just to prove the ordering.
        assert!(matches!(
            UnimplementedFsBackend::guard_image_len(super::super::guard::MAX_IMAGE_BYTES + 1),
            Err(FsError::TooLarge { .. })
        ));
        assert!(UnimplementedFsBackend::guard_image_len(0).is_ok());
        // Guard passes for an empty image, so the stub must report Unsupported.
        assert!(matches!(
            b.detect_fs_kind(&[]),
            Err(FsError::Unsupported(_))
        ));
        assert!(matches!(
            b.format_fs_image(FsKind::Ext4, MAX_SPEC_BYTES + 1),
            Err(FsError::TooLarge { .. })
        ));
    }

    #[test]
    fn stub_is_zero_sized_and_does_not_fabricate_uuid() {
        assert_eq!(std::mem::size_of::<UnimplementedFsBackend>(), 0);
        assert!(UnimplementedFsBackend.fs_uuid(&[]).is_err());
    }

    #[test]
    #[allow(clippy::unused_self)]
    fn label_is_stable() {
        assert_eq!(UnimplementedFsBackend.label(), "unimplemented-fs-backend");
    }

    #[test]
    #[allow(dead_code)]
    fn max_entries_bound_is_documented() {
        // Keep the bound visible to reviewers; a real walk must enforce it.
        assert_eq!(MAX_ENTRIES, 1_000_000);
    }
}
