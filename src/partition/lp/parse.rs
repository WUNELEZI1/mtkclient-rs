//! liblp super partition metadata parsing — delegated to `fs_toolkit::image::superimg`.

use fs_toolkit::image::superimg;
use fs_toolkit::io::MemImage;

use super::types::{LpMetadataExtent, LpMetadataPartition};

#[allow(dead_code)]
const GEOMETRY_MAGIC: u32 = 0x616C_4467;
#[allow(dead_code)]
const HEADER_MAGIC: u32 = 0x414C_5030;

/// Parsed super partition metadata (project-facing subset).
#[derive(Debug, Clone)]
pub struct SuperMetadata {
    pub partitions: Vec<LpMetadataPartition>,
    pub extents: Vec<LpMetadataExtent>,
    pub block_size: u32,
}

impl SuperMetadata {
    /// Parse metadata from raw super/metadata partition data via fs_toolkit.
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let mut io = MemImage::new(data);
        let meta = superimg::parse(&mut io).map_err(|e| e.to_string())?;
        Ok(Self {
            partitions: meta.partitions,
            extents: meta.extents,
            block_size: meta.block_size,
        })
    }

    /// Find a logical partition by name; returns (start byte offset, total byte count).
    pub fn find_partition(&self, name: &str) -> Option<(u64, u64)> {
        for part in &self.partitions {
            if part.name == name {
                let mut total_sectors = 0u64;
                let mut start_sector = 0u64;
                let mut first = true;
                for i in 0..part.num_extents {
                    let ext_idx = part.first_extent_index + i;
                    if let Some(ext) = self.extents.get(ext_idx as usize) {
                        if first {
                            start_sector = ext.target_data;
                            first = false;
                        }
                        total_sectors += ext.num_sectors;
                    }
                }
                let sector_size = self.block_size as u64;
                return Some((start_sector * sector_size, total_sectors * sector_size));
            }
        }
        None
    }

    /// Exact name, then `_a` / `_b` suffix fallback.
    pub fn find_partition_smart(&self, name: &str) -> Option<(String, u64, u64)> {
        if let Some((off, size)) = self.find_partition(name) {
            return Some((name.to_string(), off, size));
        }
        for suffix in &["_a", "_b"] {
            let slot_name = format!("{}{}", name, suffix);
            if let Some((off, size)) = self.find_partition(&slot_name) {
                return Some((slot_name, off, size));
            }
        }
        None
    }
}

#[cfg(test)]
#[path = "parse/tests.rs"]
mod tests;
