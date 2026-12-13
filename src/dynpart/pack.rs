//! `lpack` — write sub-partition images back into a `super` image.
//!
//! The extent layout is preserved: the metadata is not rebuilt because capacity
//! does not change. A replacement image larger than the partition's total extent
//! capacity is a hard error — never truncated. Short images are zero-filled to the
//! end of their last extent so stale bytes cannot leak into the new partition.

use super::{DynPartError, validate_extent_bounds};
use crate::partition::lp::SuperMetadata;

/// Write `parts` (`(name, image)`) back into `super_image`.
///
/// Returns a new image buffer; the input is left untouched.
pub fn pack(super_image: &[u8], parts: &[(&str, &[u8])]) -> Result<Vec<u8>, DynPartError> {
    let meta = SuperMetadata::parse(super_image).map_err(DynPartError::InvalidImage)?;
    let block = u64::from(meta.block_size);
    if block == 0 {
        return Err(DynPartError::InvalidImage(
            "logical block size is 0".to_string(),
        ));
    }
    let mut out = super_image.to_vec();

    for (name, payload) in parts {
        let entry = meta
            .partitions
            .iter()
            .find(|p| p.name == *name)
            .ok_or_else(|| {
                DynPartError::InvalidImage(format!("no dynamic partition named `{name}`"))
            })?;

        // Resolve and validate the full extent layout before writing a byte.
        let mut layout = Vec::with_capacity(entry.num_extents as usize);
        let mut capacity = 0u64;
        for i in 0..entry.num_extents {
            let index = entry
                .first_extent_index
                .checked_add(i)
                .ok_or_else(|| DynPartError::InvalidImage("extent index overflow".to_string()))?;
            let extent = meta.extents.get(index as usize).ok_or_else(|| {
                DynPartError::InvalidImage(format!(
                    "extent index {index} of `{name}` is out of range"
                ))
            })?;
            let offset = extent
                .target_data
                .checked_mul(block)
                .ok_or_else(|| DynPartError::InvalidImage("extent offset overflow".to_string()))?;
            let length = extent
                .num_sectors
                .checked_mul(block)
                .ok_or_else(|| DynPartError::InvalidImage("extent length overflow".to_string()))?;
            validate_extent_bounds(name, offset, length, super_image.len() as u64)?;
            layout.push((offset as usize, length as usize));
            capacity = capacity
                .checked_add(length)
                .ok_or_else(|| DynPartError::InvalidImage("capacity overflow".to_string()))?;
        }

        if payload.len() as u64 > capacity {
            return Err(DynPartError::InvalidImage(format!(
                "partition `{name}`: replacement is {} bytes but extent capacity is {capacity}",
                payload.len()
            )));
        }

        // Copy across extents, zero-filling everything past the payload.
        let mut written = 0usize;
        for (offset, length) in layout {
            let remaining = payload.len().saturating_sub(written);
            let take = remaining.min(length);
            out[offset..offset + take].copy_from_slice(&payload[written..written + take]);
            out[offset + take..offset + length].fill(0);
            written += take;
        }
    }

    Ok(out)
}

#[cfg(test)]
#[path = "pack/tests.rs"]
mod tests;
