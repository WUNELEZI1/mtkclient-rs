//! Parse Android `fstab.*` files and classify encryption settings.
//!
//! The fstab lives inside the boot/vendor ramdisk (cpio), which is readable
//! offline from a `boot` / `vendor_boot` image or from the corresponding
//! BROM/DA partition. Parsing it is the cheapest way to triage an Android
//! device before attempting any key recovery.
//!
//! What we look for (AOSP semantics):
//! - `fileencryption=<spec>` — file-based encryption (FBE). The spec encodes
//!   contents/filename ciphers, policy version (v1/v2) and inline-crypto hints.
//! - `metadata_encryption=<spec>` — dm-default-key metadata encryption. When
//!   present, the whole userdata block layer is encrypted before fscrypt.
//! - `forceencrypt=<spec>` — legacy FDE flag (Android 5/6 era).
//!
//! This is classification only. No key is derived or unwrapped here.

#![allow(dead_code)]
use crate::error::FsError;
use crate::format::boot::CpioEntry;
use crate::fskit::guard::check_size;

/// Hard cap on a single fstab file (AOSP fstabs are a few KB at most).
const MAX_FSTAB_BYTES: u64 = 512 * 1024;
/// Hard cap on the number of fstab entries we will expose.
const MAX_FSTAB_ENTRIES: u64 = 4096;

/// FBE policy details extracted from a `fileencryption=` option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FbeInfo {
    /// Raw option value, preserved verbatim for diagnostics.
    pub raw: String,
    /// Contents cipher, e.g. `aes-256-xts` or `adiantum`.
    pub contents_cipher: Option<String>,
    /// Filename cipher, e.g. `aes-256-cts`.
    pub filename_cipher: Option<String>,
    /// Policy version: 1 or 2 when explicitly tagged (`v1` / `v2`).
    pub version: Option<u8>,
    /// True when `inlinecrypt` / `inlinecrypt_optimized` / `ice` is requested.
    pub inlinecrypt: bool,
    /// Key directory override (often `/metadata/vold/metadata_encryption`).
    pub keydirectory: Option<String>,
}

/// Metadata-encryption (dm-default-key) details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataEncryptionInfo {
    /// Raw option value.
    pub raw: String,
    /// `wrappedkey` — the key is wrapped by Keymaster/KeyMint.
    pub wrapped_key: bool,
    /// `ice` — inline crypto engine path.
    pub ice: bool,
}

/// One parsed fstab line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FstabEntry {
    /// Block device / source field.
    pub source: String,
    /// Mount point, e.g. `/data`.
    pub mount_point: String,
    /// Filesystem type, e.g. `f2fs` / `ext4`.
    pub fs_type: String,
    /// Raw mount options string.
    pub options: String,
    /// FBE details when `fileencryption=` is present.
    pub fbe: Option<FbeInfo>,
    /// Metadata-encryption details when `metadata_encryption=` is present.
    pub metadata_encryption: Option<MetadataEncryptionInfo>,
    /// Legacy `forceencrypt=` value (FDE / early FBE).
    pub forceencrypt: Option<String>,
}

/// Aggregated triage result across all parsed fstab entries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Triage {
    pub entries: Vec<FstabEntry>,
    /// Any entry has `fileencryption=`.
    pub has_fbe: bool,
    /// Any entry has `metadata_encryption=`.
    pub has_metadata_encryption: bool,
    /// Any FBE entry requests inline crypto (ICE).
    pub has_inlinecrypt: bool,
    /// Any entry has legacy `forceencrypt=`.
    pub has_legacy_forceencrypt: bool,
}

/// Extract `fileencryption=` details from an option value.
fn parse_fbe(raw: &str) -> FbeInfo {
    let lower = raw.to_ascii_lowercase();
    let mut contents = None;
    let mut filename = None;
    for token in lower.split(':') {
        let t = token.trim();
        if t.contains("xts") || t.contains("adiantum") {
            contents = Some(t.to_string());
        } else if t.contains("cts") {
            filename = Some(t.to_string());
        }
    }
    let version = if lower.contains("v2") {
        Some(2)
    } else if lower.contains("v1") {
        Some(1)
    } else {
        None
    };
    let inlinecrypt = lower.contains("inlinecrypt") || lower.contains("ice");
    FbeInfo {
        raw: raw.to_string(),
        contents_cipher: contents,
        filename_cipher: filename,
        version,
        inlinecrypt,
        keydirectory: None,
    }
}

/// Extract `metadata_encryption=` details from an option value.
fn parse_metadata_encryption(raw: &str) -> MetadataEncryptionInfo {
    let lower = raw.to_ascii_lowercase();
    MetadataEncryptionInfo {
        raw: raw.to_string(),
        wrapped_key: lower.contains("wrappedkey"),
        ice: lower.contains("ice"),
    }
}

/// Find an option value by key from a comma-separated option string.
///
/// Returns the value after the first `=`, or `None` for flag-only options.
fn option_value<'a>(options: &'a str, key: &str) -> Option<&'a str> {
    for part in options.split(',') {
        let p = part.trim();
        if let Some(rest) = p.strip_prefix(key)
            && let Some(value) = rest.strip_prefix('=')
        {
            return Some(value);
        }
    }
    None
}

/// Parse a raw fstab file.
///
/// Lines beginning with `#` and blank lines are skipped. Each data line must
/// have at least four whitespace-separated fields (source, mount point, fs
/// type, options); malformed lines are ignored rather than aborting, so a
/// single vendor-specific line does not hide the rest of the table.
pub fn parse_fstab(data: &[u8]) -> Result<Triage, FsError> {
    check_size("fstab", data.len() as u64, MAX_FSTAB_BYTES)?;
    let tk = fs_toolkit::crypto::fstab::parse_fstab(data).map_err(|e| {
        let msg = e.to_string();
        if msg.to_ascii_lowercase().contains("utf-8") {
            FsError::InvalidInput(format!("fstab not UTF-8: {msg}"))
        } else {
            FsError::InvalidInput(msg)
        }
    })?;
    let entries = tk
        .entries
        .into_iter()
        .map(|e| FstabEntry {
            source: e.source,
            mount_point: e.mount_point,
            fs_type: e.fs_type,
            options: e.options,
            fbe: e.fbe.map(|f| FbeInfo {
                raw: f.raw,
                contents_cipher: f.contents_cipher,
                filename_cipher: f.filename_cipher,
                version: f.version,
                inlinecrypt: f.inlinecrypt,
                keydirectory: f.keydirectory,
            }),
            metadata_encryption: e.metadata_encryption.map(|m| MetadataEncryptionInfo {
                raw: m.raw,
                wrapped_key: m.wrapped_key,
                ice: m.ice,
            }),
            forceencrypt: e.forceencrypt,
        })
        .collect();
    Ok(Triage {
        entries,
        has_fbe: tk.has_fbe,
        has_metadata_encryption: tk.has_metadata_encryption,
        has_inlinecrypt: tk.has_inlinecrypt,
        has_legacy_forceencrypt: tk.has_legacy_forceencrypt,
    })
}

/// Locate and parse the first `fstab*` entry inside a boot ramdisk.
///
/// Candidates are matched by basename (`fstab`, `fstab.qcom`, `fstab.mtk`, ...).
/// Returns `None` when no fstab is present.
pub fn triage_from_ramdisk(entries: &[CpioEntry]) -> Result<Option<Triage>, FsError> {
    check_size("ramdisk entries", entries.len() as u64, MAX_FSTAB_ENTRIES)?;
    for e in entries {
        let base = e.name.rsplit('/').next().unwrap_or(&e.name);
        if base == "fstab" || base.starts_with("fstab.") {
            return Ok(Some(parse_fstab(&e.data)?));
        }
    }
    Ok(None)
}
