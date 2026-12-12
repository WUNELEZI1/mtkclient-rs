//! `lunpack` — extract one dynamic partition from a `super`/metadata image.
//!
//! Contract: parse the LP metadata, resolve the partition's extent list, verify
//! every extent with the absolute-defense primitive, then stitch the bytes in
//! extent order. Any failure aborts the whole operation — a half-assembled image
//! is never returned.

use super::{DynPartError, validate_extent_bounds};
use crate::partition::lp::SuperMetadata;

/// Extract the contiguous bytes of the dynamic partition named `partition`.
///
/// Extents are read at `target_data * block_size` for `num_sectors * block_size`
/// bytes each, which is the same mapping the partition reader uses on-device.
pub fn unpack(image: &[u8], partition: &str) -> Result<Vec<u8>, DynPartError> {
    let meta = SuperMetadata::parse(image).map_err(DynPartError::InvalidImage)?;
    let block = u64::from(meta.block_size);
    if block == 0 {
        return Err(DynPartError::InvalidImage(
            "logical block size is 0".to_string(),
        ));
    }
    let entry = meta
        .partitions
        .iter()
        .find(|p| p.name == partition)
        .ok_or_else(|| {
            DynPartError::InvalidImage(format!("no dynamic partition named `{partition}`"))
        })?;

    let mut out = Vec::new();
    for i in 0..entry.num_extents {
        let index = entry
            .first_extent_index
            .checked_add(i)
            .ok_or_else(|| DynPartError::InvalidImage("extent index overflow".to_string()))?;
        let extent = meta.extents.get(index as usize).ok_or_else(|| {
            DynPartError::InvalidImage(format!(
                "extent index {index} of `{partition}` is out of range"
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
        validate_extent_bounds(partition, offset, length, image.len() as u64)?;
        let start = offset as usize;
        out.extend_from_slice(&image[start..start + length as usize]);
    }
    Ok(out)
}

#[cfg(test)]
#[path = "unpack/tests.rs"]
mod tests;
