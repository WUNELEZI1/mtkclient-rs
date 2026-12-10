//! `lunpack` — extract dynamic partitions from a super/metadata image (implemented in Phase 2.3).
//!
//! Interface finalized, implementation stays a stub. Design contract (for Phase 2.3):
//! 1. First parse metadata with `crate::partition::lp::SuperMetadata::parse()`;
//! 2. For each extent of each partition, check bounds with `super::validate_extent_bounds()`;
//! 3. Stitch bytes in extent order; any check failure aborts the whole op, never a half image.

use super::DynPartError;

/// Extract contiguous bytes of the dynamic partition named `partition` from a `super` image.
///
/// Implemented in Phase 2.3; currently returns `NotImplemented`, fabricating no data.
pub fn unpack(image: &[u8], partition_offset: u64) -> Result<Vec<u8>, DynPartError> {
    let _ = (image, partition_offset); // explicit note: parameters not yet consumed
    Err(DynPartError::NotImplemented(
        "lunpack dynamic partition unpacking",
    ))
}
