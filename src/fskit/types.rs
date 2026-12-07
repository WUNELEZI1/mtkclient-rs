//! Plain data types shared by the [`crate::fskit::capability::FsToolkit`] contract.
//!
//! No I/O, no device access — cheap to construct in tests and in the simulator.

/// A partition entry decoded from a GPT image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsPartition {
    pub name: String,
    pub start_lba: u64,
    pub size_lba: u64,
}

/// Compression codecs the toolkit contract can decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionKind {
    Gzip,
    Lz4,
    Xz,
    Bz2,
    Zstd,
}

impl CompressionKind {
    /// All codecs, in stable order (used by inventory tests and layered help).
    pub const ALL: [Self; 5] = [Self::Gzip, Self::Lz4, Self::Xz, Self::Bz2, Self::Zstd];

    /// Stable kebab-case token for CLI / inventory output.
    pub const fn token(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Lz4 => "lz4",
            Self::Xz => "xz",
            Self::Bz2 => "bz2",
            Self::Zstd => "zstd",
        }
    }

    /// Parse a token (case-insensitive, ignores `-` and `_`).
    pub fn parse(s: &str) -> Option<Self> {
        let key: String = s
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect();
        match key.as_str() {
            "gzip" | "gz" => Some(Self::Gzip),
            "lz4" => Some(Self::Lz4),
            "xz" | "lzma" => Some(Self::Xz),
            "bz2" | "bzip2" => Some(Self::Bz2),
            "zstd" | "zst" => Some(Self::Zstd),
            _ => None,
        }
    }
}

/// Filesystem kind detected from image magic. Mirrors the `FsKind` of the
/// reference `fs_toolkit-rs` so the two sides share a vocabulary without any
/// crate dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    Ext4,
    F2fs,
    Erofs,
    /// Android sparse container; expand before parsing the inner filesystem.
    Sparse,
    Unknown,
}

impl FsKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::F2fs => "f2fs",
            Self::Erofs => "erofs",
            Self::Sparse => "sparse",
            Self::Unknown => "unknown",
        }
    }
}

/// Directory entry returned by the filesystem backend.
///
/// `name_raw` is the untouched `d_name` bytes — the CTS ciphertext input for
/// fscrypt; `name` is a lossy display value only and must never be used to
/// locate an encrypted file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsEntry {
    pub name: String,
    pub name_raw: Vec<u8>,
    pub path: String,
    pub inode: u64,
    pub is_dir: bool,
    pub size: u64,
    pub mode: u16,
}

/// One file data unit: `(logical block number, bytes, is_zero)`.
///
/// `is_zero = true` marks a hole or an unwritten extent; the decryptor must
/// skip such units. Mirrors `DataUnit` of the reference `fs_toolkit-rs`.
pub type DataUnit = (u64, Vec<u8>, bool);

/// Capability tokens — the single source of truth for contract coverage tests.
/// Every token must have a matching method on [`crate::fskit::capability::FsToolkit`]
/// and a stub arm in [`crate::fskit::stub::UnimplementedToolkit`].
pub const CAPABILITIES: &[&str] = &[
    "parse_gpt",
    "write_gpt",
    "expand_sparse",
    "extract_ota_payload",
    "decompress",
    "read_fs_file",
    "write_super_metadata",
    "extract_cpio",
    "list_zip_entries",
];

/// Key-supply capability tokens — single source of truth for the
/// [`crate::fskit::key_provider::KeyProvider`] contract coverage test.
/// Kept separate from [`CAPABILITIES`] because key supply is a different
/// concern (TEE/Keymaster-backed unwrap) than filesystem parsing.
pub const KEY_PROVIDER_CAPABILITIES: &[&str] = &[
    "unwrap_metadata_key",
    "unwrap_ce_key",
    "derive_from_empty_password",
    "detect_weaver",
];

/// Gate-2 (fscrypt FBE) capability tokens, declared by
/// [`crate::fskit::fscrypt_resolver`]. Kept separate because filesystem-side
/// raw-name / nonce plumbing is a different concern from key supply (`KeyProvider`)
/// and from bulk filesystem parsing (`CAPABILITIES`).
pub const FSCRYPT_CAPABILITIES: &[&str] = &[
    "raw_filename",
    "file_nonce",
    "decrypt_filename",
    "decrypt_contents",
];

/// Filesystem-backend capability tokens — the surface mtkclient-rs expects
/// from the external `fs_toolkit-rs` (declared in [`crate::fskit::fs_backend`]).
///
/// This is the "filesystem low level" boundary: detection, directory listing,
/// stat, xattr, by-inode reads, write-side commit, format and vendor_boot /
/// signature helpers. The crypto stays in mtkclient-rs; the raw disk bytes come
/// from a backend that implements this trait. Kept separate from CAPABILITIES
/// (bulk image/container parsing) because the two concern different layers.
pub const FS_BACKEND_CAPABILITIES: &[&str] = &[
    "detect_fs_kind",
    "list_dir",
    "walk_tree",
    "stat_entry",
    "read_file",
    "read_xattr",
    "raw_name_by_inode",
    "xattr_by_inode",
    "read_by_inode",
    "fscrypt_context_by_inode",
    "fs_uuid",
    "read_inode_data_units",
    "build_fs_image",
    "format_fs_image",
    "parse_vendor_boot",
    "verify_signature",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_parse_roundtrips() {
        for kind in CompressionKind::ALL {
            assert_eq!(CompressionKind::parse(kind.token()), Some(kind));
        }
        assert_eq!(CompressionKind::parse("GZ"), Some(CompressionKind::Gzip));
        assert_eq!(CompressionKind::parse("bzip2"), Some(CompressionKind::Bz2));
        assert_eq!(CompressionKind::parse("nope"), None);
    }

    #[test]
    fn capabilities_are_unique_and_stable() {
        let mut seen = std::collections::HashSet::new();
        for cap in CAPABILITIES {
            assert!(seen.insert(*cap), "duplicate capability: {cap}");
        }
        assert_eq!(seen.len(), CAPABILITIES.len());
    }

    #[test]
    fn capability_inventories_are_unique_and_disjoint() {
        let mut seen: std::collections::HashSet<&str> = CAPABILITIES.iter().copied().collect();
        for cap in KEY_PROVIDER_CAPABILITIES {
            assert!(
                seen.insert(*cap),
                "duplicate or colliding capability: {cap}"
            );
        }
        for cap in FSCRYPT_CAPABILITIES {
            assert!(
                seen.insert(*cap),
                "duplicate or colliding capability: {cap}"
            );
        }
        for cap in FS_BACKEND_CAPABILITIES {
            assert!(
                seen.insert(*cap),
                "duplicate or colliding capability: {cap}"
            );
        }
        assert_eq!(
            seen.len(),
            CAPABILITIES.len()
                + KEY_PROVIDER_CAPABILITIES.len()
                + FSCRYPT_CAPABILITIES.len()
                + FS_BACKEND_CAPABILITIES.len()
        );
    }
}
