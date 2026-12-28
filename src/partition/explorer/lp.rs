//! LP extent mapping and lazy metadata parsing — delegated to `fs_toolkit::image::superimg`.

use fs_toolkit::image::superimg::{self, LpExtent as TkExtent};
use fs_toolkit::io::CallbackReader;

/// LP extent mapping: a contiguous physical region in super.img
#[derive(Debug, Clone)]
pub(crate) struct LpExtent {
    pub(crate) phys_offset: u64,
    pub(crate) size: u64,
}

/// LP logical partition
#[derive(Debug, Clone)]
pub(crate) struct LpPartition {
    pub(crate) name: String,
    pub(crate) attributes: u32,
    pub(crate) first_extent_index: u32,
    pub(crate) num_extents: u32,
}

/// LP translator: maps partition logical offsets to super.img physical offsets.
#[derive(Debug, Clone)]
pub(crate) struct LpTranslator {
    pub(crate) extents: Vec<LpExtent>,
    #[allow(dead_code)]
    pub(crate) total_size: u64,
}

impl LpTranslator {
    pub(crate) fn identity(partition_size: u64) -> Self {
        LpTranslator {
            extents: vec![LpExtent {
                phys_offset: 0,
                size: partition_size,
            }],
            total_size: partition_size,
        }
    }

    fn toolkit(&self) -> superimg::LpTranslator {
        let extents = self
            .extents
            .iter()
            .map(|e| TkExtent {
                phys_offset: e.phys_offset,
                size: e.size,
            })
            .collect();
        superimg::LpTranslator::from_extents(extents)
    }

    pub(crate) fn logical_to_abs(&self, logical_offset: u64) -> Result<u64, String> {
        self.toolkit()
            .logical_to_abs(logical_offset)
            .map_err(|e| e.to_string())
    }

    pub(crate) fn translate_range(&self, pos: u64, remaining: u64) -> Vec<(u64, u64)> {
        self.toolkit()
            .translate_range(pos, remaining)
            .unwrap_or_default()
    }
}

/// Parse LP metadata lazily through a caller-provided read callback.
pub(crate) fn read_lp_metadata<F>(
    read_fn: &mut F,
) -> Result<(Vec<LpPartition>, Vec<LpExtent>), String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    let mut reader = CallbackReader::new(u64::MAX, |off, len| {
        read_fn(off, len as u64).map_err(fs_toolkit::Error::msg)
    });
    let meta = superimg::parse(&mut reader).map_err(|e| e.to_string())?;
    let partitions = meta
        .partitions
        .into_iter()
        .map(|p| LpPartition {
            name: p.name,
            attributes: p.attributes,
            first_extent_index: p.first_extent_index,
            num_extents: p.num_extents,
        })
        .collect();
    let extents = meta
        .extents
        .into_iter()
        .map(|e| LpExtent {
            phys_offset: e.phys_offset,
            size: e.size,
        })
        .collect();
    Ok((partitions, extents))
}
