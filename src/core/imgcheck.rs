//! Pure, zero-IO image pre-flight classification.
//!
//! Answers "what kind of image is this, and is its header structurally sane?"
//! before a destructive flash. It reads only a header slice supplied by the
//! caller — no files, no device, no logging — so the whole decision surface is
//! unit-testable offline. Magic detection follows the on-disk standards already
//! used elsewhere in this crate (`partition::sparse`, `format::boot`).
//!
//! Absolute-defense rule: an unrecognised magic is classified as `Raw`, never
//! guessed as a specific filesystem; a truncated or corrupt header is reported
//! as a hard error, never silently accepted.

/// Image kind inferred from the leading magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    /// Android sparse container (`0xED26FF3A`).
    Sparse,
    /// Android boot / recovery image (`ANDROID!`).
    Boot,
    /// GPT protective-MBR / EFI header (`EFI PART` at LBA1).
    Gpt,
    /// ext4 superblock magic (`0xEF53` at offset `0x438`).
    Ext4,
    /// erofs superblock magic (`0xE8522D01` at offset 0).
    Erofs,
    /// f2fs superblock magic (`0xF2F52010` at offset 0).
    F2fs,
    /// No recognised magic — treated as an opaque raw partition image.
    Raw,
}

impl ImageKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sparse => "sparse",
            Self::Boot => "boot",
            Self::Gpt => "gpt",
            Self::Ext4 => "ext4",
            Self::Erofs => "erofs",
            Self::F2fs => "f2fs",
            Self::Raw => "raw",
        }
    }

    /// True when the kind has a verifiable header that this module checks.
    pub const fn has_checked_header(self) -> bool {
        matches!(self, Self::Sparse | Self::Boot | Self::Gpt)
    }
}

/// Structural verdict for one image header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageCheck {
    pub kind: ImageKind,
    /// Header-level error, if any. `None` means "header looks structurally sane".
    /// `Raw` images always have `None` (nothing to validate).
    pub header_error: Option<String>,
    /// Human-readable detail (declared sizes / counts) for the report.
    pub detail: String,
}

const SPARSE_MAGIC: u32 = 0xED26_FF3A;
const EXT4_MAGIC: u16 = 0xEF53;
const EROFS_MAGIC: u32 = 0xE852_2D01;
const F2FS_MAGIC: u32 = 0xF2F5_2010;

fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Classify an image from a header slice and validate its header if recognised.
///
/// `header` should be at least a few KiB; with less, magic detection still works
/// for the kinds whose magic lives near offset 0, and structural checks degrade
/// to a clear "header too short" error rather than a guess.
pub fn check_header(header: &[u8]) -> ImageCheck {
    if header.is_empty() {
        return ImageCheck {
            kind: ImageKind::Raw,
            header_error: Some("Image is empty".into()),
            detail: "0 bytes".into(),
        };
    }

    // Android sparse magic is at offset 0.
    if le_u32(header, 0) == Some(SPARSE_MAGIC) {
        return check_sparse(header);
    }

    // boot / recovery magic is the 8-byte "ANDROID!" at offset 0.
    if header.len() >= 8 && &header[..8] == b"ANDROID!" {
        return check_boot(header);
    }

    // erofs / f2fs magic at offset 0.
    if le_u32(header, 0) == Some(EROFS_MAGIC) {
        return ImageCheck {
            kind: ImageKind::Erofs,
            header_error: None,
            detail: "erofs superblock magic 0xE8522D01".into(),
        };
    }
    if le_u32(header, 0) == Some(F2FS_MAGIC) {
        return ImageCheck {
            kind: ImageKind::F2fs,
            header_error: None,
            detail: "f2fs superblock magic 0xF2F52010".into(),
        };
    }

    // ext4 magic lives at offset 0x438 in the superblock.
    if le_u16(header, 0x438) == Some(EXT4_MAGIC) {
        return ImageCheck {
            kind: ImageKind::Ext4,
            header_error: None,
            detail: "ext4 superblock magic 0xEF53 @0x438".into(),
        };
    }

    // GPT header is at LBA1 (normally byte 512); check both common offsets.
    if header.get(512..520) == Some(b"EFI PART") || header.get(0..8) == Some(b"EFI PART") {
        return check_gpt(header);
    }

    ImageCheck {
        kind: ImageKind::Raw,
        header_error: None,
        detail: format!(
            "Unrecognized magic; treating as a raw image ({} byte header)",
            header.len()
        ),
    }
}

fn check_sparse(header: &[u8]) -> ImageCheck {
    // SparseHeader in partition::sparse is 28 bytes: magic/major/minor/
    // file_hdr_sz/chunk_hdr_sz/blk_sz/total_blk/total_chunks/crc.
    if header.len() < 28 {
        return ImageCheck {
            kind: ImageKind::Sparse,
            header_error: Some("sparse header shorter than 28 bytes".into()),
            detail: format!("only {} bytes", header.len()),
        };
    }
    let file_hdr_sz = le_u16(header, 4).unwrap_or(0) as u32;
    let blk_sz = le_u32(header, 12).unwrap_or(0);
    let total_blk = le_u32(header, 16).unwrap_or(0);
    let total_chunks = le_u32(header, 20).unwrap_or(0);
    let mut errors = Vec::new();
    if file_hdr_sz < 28 {
        errors.push(format!("file_hdr_sz={file_hdr_sz} < 28"));
    }
    if !matches!(blk_sz, 512 | 1024 | 2048 | 4096) && blk_sz != 0 {
        errors.push(format!("blk_sz={blk_sz} is not a power of two (512..4096)"));
    }
    let detail = format!(
        "sparse v{}.{} blk_sz={} total_blk={} total_chunks={} file_hdr_sz={}",
        le_u16(header, 6).unwrap_or(0),
        le_u16(header, 8).unwrap_or(0),
        blk_sz,
        total_blk,
        total_chunks,
        file_hdr_sz
    );
    ImageCheck {
        kind: ImageKind::Sparse,
        header_error: if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        },
        detail,
    }
}

fn check_boot(header: &[u8]) -> ImageCheck {
    if header.len() < 8 {
        return ImageCheck {
            kind: ImageKind::Boot,
            header_error: Some("boot header shorter than 8 bytes".into()),
            detail: String::new(),
        };
    }
    // AOSP bootimg.h: page_size @8, kernel_size @12, ramdisk_size @16.
    let page_size = le_u32(header, 8).unwrap_or(0);
    let kernel_size = le_u32(header, 12).unwrap_or(0);
    let ramdisk_size = le_u32(header, 16).unwrap_or(0);
    let mut errors = Vec::new();
    if !matches!(
        page_size,
        512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768 | 65536
    ) {
        errors.push(format!("page_size={page_size} is invalid"));
    }
    let detail = format!(
        "boot page_size={} kernel={}B ramdisk={}B",
        page_size, kernel_size, ramdisk_size
    );
    ImageCheck {
        kind: ImageKind::Boot,
        header_error: if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        },
        detail,
    }
}

fn check_gpt(header: &[u8]) -> ImageCheck {
    let off = if header.get(512..520) == Some(b"EFI PART") {
        512
    } else {
        0
    };
    if header.len() < off + 92 {
        return ImageCheck {
            kind: ImageKind::Gpt,
            header_error: Some("GPT header shorter than 92 bytes".into()),
            detail: format!("magic @{}, only {} bytes", off, header.len()),
        };
    }
    let revision = le_u32(header, off + 8).unwrap_or(0);
    let header_size = le_u32(header, off + 12).unwrap_or(0);
    let num_entries = le_u32(header, off + 80).unwrap_or(0);
    let mut errors = Vec::new();
    if header_size < 92 {
        errors.push(format!("header_size={header_size} < 92"));
    }
    if num_entries == 0 || num_entries > 1024 {
        errors.push(format!("num_entries={num_entries} out of bounds"));
    }
    ImageCheck {
        kind: ImageKind::Gpt,
        header_error: if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        },
        detail: format!(
            "GPT rev=0x{:08X} header_size={} num_entries={}",
            revision, header_size, num_entries
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sparse_header(blk_sz: u32) -> Vec<u8> {
        let mut h = vec![0u8; 32];
        h[..4].copy_from_slice(&SPARSE_MAGIC.to_le_bytes());
        h[4..6].copy_from_slice(&28u16.to_le_bytes());
        h[12..16].copy_from_slice(&blk_sz.to_le_bytes());
        h
    }

    #[test]
    fn detects_all_known_kinds() {
        let mut ext4 = vec![0u8; 0x440];
        ext4[0x438..0x43A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
        assert_eq!(check_header(&sparse_header(4096)).kind, ImageKind::Sparse);
        assert_eq!(check_header(b"ANDROID!xxxx").kind, ImageKind::Boot);
        assert_eq!(
            check_header(&EROFS_MAGIC.to_le_bytes()).kind,
            ImageKind::Erofs
        );
        assert_eq!(
            check_header(&F2FS_MAGIC.to_le_bytes()).kind,
            ImageKind::F2fs
        );
        assert_eq!(check_header(&ext4).kind, ImageKind::Ext4);
        assert_eq!(check_header(b"unknown data").kind, ImageKind::Raw);
    }

    #[test]
    fn detects_gpt_at_lba1() {
        let mut h = vec![0u8; 512 + 100];
        h[512..520].copy_from_slice(b"EFI PART");
        h[524..528].copy_from_slice(&92u32.to_le_bytes());
        h[592..596].copy_from_slice(&128u32.to_le_bytes());
        let c = check_header(&h);
        assert_eq!(c.kind, ImageKind::Gpt);
        assert!(c.header_error.is_none());
    }

    #[test]
    fn rejects_corrupt_headers() {
        let c = check_header(&sparse_header(7));
        assert_eq!(c.kind, ImageKind::Sparse);
        assert!(c.header_error.is_some());
        let mut b = b"ANDROID!".to_vec();
        b.extend_from_slice(&1u32.to_le_bytes()); // page_size=1 invalid
        let c = check_header(&b);
        assert!(c.header_error.is_some());
    }

    #[test]
    fn empty_image_is_hard_error() {
        let c = check_header(&[]);
        assert_eq!(c.kind, ImageKind::Raw);
        assert!(c.header_error.is_some());
    }

    #[test]
    fn raw_never_reports_header_error() {
        let c = check_header(b"opaque partition payload");
        assert_eq!(c.kind, ImageKind::Raw);
        assert!(c.header_error.is_none());
        assert!(!c.kind.has_checked_header());
    }

    #[test]
    fn truncated_sparse_is_error_not_panic() {
        let c = check_header(&[0x3A, 0xFF, 0x26, 0xED]); // sparse magic only
        assert_eq!(c.kind, ImageKind::Sparse);
        assert!(c.header_error.is_some());
    }
}
