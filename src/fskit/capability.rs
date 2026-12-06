//! Capability contract the mtkclient-rs side expects from a filesystem toolkit.
//!
//! Each method maps 1:1 to a token in [`crate::fskit::types::CAPABILITIES`]. The
//! trait is intentionally backend-agnostic: the simulator and the eventual real
//! FsToolkit-rs integration both implement it, so call sites are written once.
//!
//! Every method takes borrowed bytes and returns owned data, so no capability can
//! mutate caller state. Implementations MUST run [`crate::fskit::guard`] checks
//! before parsing; the stub does so explicitly and can be tested for it.

use super::types::{CompressionKind, FsPartition};
use crate::error::FsError;

/// Filesystem / container capabilities consumed by mtkclient-rs.
pub trait FsToolkit {
    /// Stable backend label for logs and diagnostics.
    fn label(&self) -> &'static str;

    /// Parse a GPT image into partition entries.
    fn parse_gpt(&self, image: &[u8]) -> Result<Vec<FsPartition>, FsError>;

    /// Build a GPT image from partition entries.
    fn write_gpt(&self, partitions: &[FsPartition]) -> Result<Vec<u8>, FsError>;

    /// Expand an Android sparse image into a raw linear image.
    fn expand_sparse(&self, image: &[u8]) -> Result<Vec<u8>, FsError>;

    /// Extract one partition image from an OTA `payload.bin`.
    fn extract_ota_payload(&self, payload: &[u8], partition: &str) -> Result<Vec<u8>, FsError>;

    /// Decompress one codec (gzip / lz4 / xz / bz2 / zstd).
    fn decompress(&self, kind: CompressionKind, data: &[u8]) -> Result<Vec<u8>, FsError>;

    /// Read a single file out of an ext4 / f2fs / erofs image.
    fn read_fs_file(&self, image: &[u8], path: &str) -> Result<Vec<u8>, FsError>;

    /// Build super / `lp_metadata` dynamic-partition metadata from a spec blob.
    fn write_super_metadata(&self, spec: &[u8]) -> Result<Vec<u8>, FsError>;

    /// Extract members from a `newc` cpio archive.
    fn extract_cpio(&self, archive: &[u8]) -> Result<Vec<u8>, FsError>;

    /// List member names from a ZIP central directory.
    fn list_zip_entries(&self, archive: &[u8]) -> Result<Vec<String>, FsError>;
}
