//! `lunpack` — extract one dynamic partition from a `super`/metadata image.
//!
//! Partition lookup, extent stitching and bounds validation are delegated to
//! `fs_toolkit::image::superimg::unpack_partition`; any failure aborts the whole
//! operation — a half-assembled image is never returned.

use super::DynPartError;

/// Extract the contiguous bytes of the dynamic partition named `partition`.
pub fn unpack(image: &[u8], partition: &str) -> Result<Vec<u8>, DynPartError> {
    fs_toolkit::image::superimg::unpack_partition(image, partition)
        .map_err(|e| DynPartError::InvalidImage(e.to_string()))
}

#[cfg(test)]
#[path = "unpack/tests.rs"]
mod tests;
