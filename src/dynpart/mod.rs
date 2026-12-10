//! Android dynamic partition unpack/pack (Phase 2 skeleton).
//!
//! Dependency direction: `dynpart` depends only on `partition::lp` (metadata parsing), not DA / USB / Session,
//! so it works as an offline CLI (`lunpack` / `lpack`) and can be called by Executor.
//!
//! Landing status:
//! - `validate_extent_bounds()` — **fully implemented** (absolute-defense bounds-check primitive);
//! - `unpack()` — stub, implemented in Phase 2.3 (stitch extents into a contiguous image);
//! - `pack()`  — stub, implemented in Phase 2.3 (split image into extents + rebuild metadata).
//!
//! Stubs always return [`DynPartError::NotImplemented`], never fabricated success data.

// Phase 2 skeleton: the command layer (cmd/dynpart.rs) is wired in Phase 2.3; interfaces and defense primitives come first.
#![allow(dead_code)]

pub mod pack;
pub mod unpack;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DynPartError {
    /// This capability is not implemented in this Phase (Phase 2.3)
    NotImplemented(&'static str),
    /// Extent out of bounds / invalid length (absolute defense: abort, no truncation)
    InvalidExtent {
        partition: String,
        offset: u64,
        length: u64,
        image_size: u64,
    },
}

impl std::fmt::Display for DynPartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DynPartError::NotImplemented(what) => {
                write!(f, "{} not yet implemented (Phase 2.3)", what)
            }
            DynPartError::InvalidExtent {
                partition,
                offset,
                length,
                image_size,
            } => write!(
                f,
                "Partition {} extent out of bounds: offset=0x{:X} length=0x{:X} exceeds image 0x{:X}",
                partition, offset, length, image_size
            ),
        }
    }
}

/// Absolute-defense primitive: check that an extent [offset, offset+length) lies fully within the image.
///
/// Uses checked_add to prevent u64 overflow from bypassing the check; any out-of-range returns Err and the caller must abort,
/// never silently truncate the length.
pub fn validate_extent_bounds(
    partition: &str,
    offset: u64,
    length: u64,
    image_size: u64,
) -> Result<(), DynPartError> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| DynPartError::InvalidExtent {
            partition: partition.to_string(),
            offset,
            length,
            image_size,
        })?;
    if end > image_size {
        return Err(DynPartError::InvalidExtent {
            partition: partition.to_string(),
            offset,
            length,
            image_size,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_extent_passes() {
        assert!(validate_extent_bounds("system", 0, 100, 100).is_ok());
        assert!(validate_extent_bounds("vendor", 40, 60, 100).is_ok());
    }

    #[test]
    fn out_of_bounds_is_rejected() {
        assert_eq!(
            validate_extent_bounds("system", 90, 20, 100),
            Err(DynPartError::InvalidExtent {
                partition: "system".into(),
                offset: 90,
                length: 20,
                image_size: 100,
            })
        );
    }

    #[test]
    fn u64_overflow_is_rejected() {
        assert!(validate_extent_bounds("system", u64::MAX, 2, u64::MAX).is_err());
    }

    #[test]
    fn stubs_are_explicitly_not_implemented() {
        assert!(matches!(
            unpack::unpack(&[], 0),
            Err(DynPartError::NotImplemented(_))
        ));
        assert!(matches!(
            pack::pack(&[], &[]),
            Err(DynPartError::NotImplemented(_))
        ));
    }
}
