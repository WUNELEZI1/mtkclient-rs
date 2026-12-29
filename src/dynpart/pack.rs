//! `lpack` — write sub-partition images back into a `super` image.
//!
//! Extent layout handling (short payloads zero-filled past the payload, oversized
//! payloads rejected, untouched input on error) is delegated to
//! `fs_toolkit::image::superimg::pack_partitions`.

use super::DynPartError;
use crate::partition::lp::SuperMetadata;

/// Write `parts` (`(name, image)`) back into `super_image`.
///
/// Returns a new image buffer; the input is left untouched.
pub fn pack(super_image: &[u8], parts: &[(&str, &[u8])]) -> Result<Vec<u8>, DynPartError> {
    // Validate the metadata even when `parts` is empty so malformed images never
    // round-trip as a plain clone.
    SuperMetadata::parse(super_image).map_err(DynPartError::InvalidImage)?;
    fs_toolkit::image::superimg::pack_partitions(super_image, parts)
        .map_err(|e| DynPartError::InvalidImage(e.to_string()))
}

#[cfg(test)]
#[path = "pack/tests.rs"]
mod tests;
