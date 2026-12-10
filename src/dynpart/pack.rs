//! `lpack` — pack sub-partition images back into super (implemented in Phase 2.3).
//!
//! Interface finalized, implementation stays a stub. Design contract (for Phase 2.3):
//! 1. Input = original super image + list of (partition name -> new image);
//! 2. Write back per the original extent layout; if a new image exceeds total extent size, error rather than truncate;
//! 3. Rebuild lp metadata checksums and write out the new super image.

use super::DynPartError;

/// Pack images in `parts` back into `super_image`.
///
/// `parts` entries are `(partition name, image bytes)`. Implemented in Phase 2.3; currently returns `NotImplemented`.
pub fn pack(super_image: &[u8], parts: &[(&str, &[u8])]) -> Result<Vec<u8>, DynPartError> {
    let _ = (super_image, parts); // explicit note: parameters not yet consumed
    Err(DynPartError::NotImplemented(
        "lpack dynamic partition packing",
    ))
}
