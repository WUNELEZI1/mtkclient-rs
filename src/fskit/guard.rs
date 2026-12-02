//! Absolute-defense primitives shared by every filesystem-toolkit capability.
//!
//! Rule (project-wide): any size / length / CRC / hash anomaly aborts immediately.
//! No truncation, no guessing, no "best effort" recovery. These helpers are the
//! single place where that rule is encoded for the future FsToolkit integration,
//! so a stub and its eventual real implementation obey identical limits.
//!
//! They are pure functions over byte slices and integers — no I/O, no device
//! access — so the whole defense surface is unit-testable offline.

use super::error::FsError;

/// Hard cap for a single image / blob handed to the toolkit (64 GiB).
///
/// Chosen to match the existing `crate::fs::format_image_as` clamp ceiling. Any
/// declared size above this is rejected before allocation is attempted.
pub const MAX_IMAGE_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Cap for the number of entries (partitions / files / zip members) in one image.
/// Prevents a corrupt count field from driving an unbounded allocation loop.
pub const MAX_ENTRY_COUNT: u64 = 1_000_000;

/// Reject a size above `max`. Returns the offending values for diagnostics.
pub fn check_size(what: &'static str, got: u64, max: u64) -> Result<(), FsError> {
    if got > max {
        Err(FsError::TooLarge { what, got, max })
    } else {
        Ok(())
    }
}

/// Reject an image bigger than [`MAX_IMAGE_BYTES`].
pub fn check_image_size(what: &'static str, got: u64) -> Result<(), FsError> {
    check_size(what, got, MAX_IMAGE_BYTES)
}

/// Reject an entry count bigger than [`MAX_ENTRY_COUNT`].
pub fn check_entry_count(what: &'static str, got: u64) -> Result<(), FsError> {
    check_size(what, got, MAX_ENTRY_COUNT)
}

/// Require `expected == got`; used when a header declares a length that must match
/// the actual byte count (sparse header size, chunk payload, OTA block length).
pub fn check_length(what: &'static str, expected: u64, got: u64) -> Result<(), FsError> {
    if expected != got {
        Err(FsError::LengthMismatch {
            what,
            expected,
            got,
        })
    } else {
        Ok(())
    }
}

/// Compute `base + extra` with overflow / limit checking. Image offsets come from
/// untrusted headers, so a wrapping add must never silently rewind an offset.
pub fn checked_offset(what: &'static str, base: u64, extra: u64) -> Result<u64, FsError> {
    let sum = base
        .checked_add(extra)
        .ok_or_else(|| FsError::InvalidInput(format!("{} offset overflow", what)))?;
    check_image_size(what, sum)?;
    Ok(sum)
}

/// Verify a CRC32 over `data` against a stored value.
pub fn check_crc32(what: &'static str, data: &[u8], expected: u32) -> Result<(), FsError> {
    let got = crate::util::crc32(data);
    if got != expected {
        Err(FsError::CrcMismatch {
            what,
            expected,
            got,
        })
    } else {
        Ok(())
    }
}

/// Verify a SHA-256 digest over `data` against a stored 32-byte value.
pub fn check_sha256(what: &'static str, data: &[u8], expected: &[u8]) -> Result<(), FsError> {
    let got = crate::crypto::hash::Sha256::digest(data);
    if expected.len() != got.len() || expected != got.as_slice() {
        Err(FsError::Sha256Mismatch { what })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_guard_accepts_boundary_and_rejects_over() {
        assert!(check_size("x", MAX_IMAGE_BYTES, MAX_IMAGE_BYTES).is_ok());
        assert_eq!(
            check_size("x", MAX_IMAGE_BYTES + 1, MAX_IMAGE_BYTES),
            Err(FsError::TooLarge {
                what: "x",
                got: MAX_IMAGE_BYTES + 1,
                max: MAX_IMAGE_BYTES,
            })
        );
    }

    #[test]
    fn entry_count_guard_rejects_corrupt_count() {
        assert!(check_entry_count("parts", MAX_ENTRY_COUNT).is_ok());
        assert!(check_entry_count("parts", MAX_ENTRY_COUNT + 1).is_err());
    }

    #[test]
    fn length_guard_requires_exact_match() {
        assert!(check_length("chunk", 4, 4).is_ok());
        assert_eq!(
            check_length("chunk", 4, 3),
            Err(FsError::LengthMismatch {
                what: "chunk",
                expected: 4,
                got: 3,
            })
        );
    }

    #[test]
    fn checked_offset_detects_overflow_and_cap() {
        assert_eq!(checked_offset("img", 100, 20).unwrap(), 120);
        assert!(matches!(
            checked_offset("img", u64::MAX, 1),
            Err(FsError::InvalidInput(_))
        ));
        assert!(matches!(
            checked_offset("img", MAX_IMAGE_BYTES, 1),
            Err(FsError::TooLarge { .. })
        ));
    }

    #[test]
    fn crc_guard_matches_standard_vector() {
        // "123456789" -> 0xCBF43926 (CRC-32/ISO-HDLC)
        assert!(check_crc32("vec", b"123456789", 0xCBF4_3926).is_ok());
        assert!(matches!(
            check_crc32("vec", b"123456789", 0),
            Err(FsError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn sha_guard_matches_known_digest() {
        // SHA-256("abc")
        let abc = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert!(check_sha256("abc", b"abc", &abc).is_ok());
        assert!(matches!(
            check_sha256("abc", b"abcd", &abc),
            Err(FsError::Sha256Mismatch { .. })
        ));
        // Wrong-length stored digest must also be rejected, not truncated.
        assert!(matches!(
            check_sha256("abc", b"abc", &abc[..31]),
            Err(FsError::Sha256Mismatch { .. })
        ));
    }
}
