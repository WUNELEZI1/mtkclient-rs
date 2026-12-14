//! Real [`FsToolkit`] backend backed by the vendored `fs_toolkit` crate.
//!
//! Mirrors [`super::backend::FsToolkitBackend`] for the *container* layer: GPT,
//! Android sparse, OTA payload, super/LP metadata, compression, cpio and ZIP.
//! `fs_toolkit` owns the parsing; this module only maps types and errors, and
//! keeps the same absolute-defense rules as the stub (guards first, no invented
//! data, explicit rejection instead of silent truncation).
//!
//! The `write_super_metadata` input uses a small self-describing spec (`SUPS`)
//! so callers do not need to depend on `fs_toolkit`'s internal `LpMetadataSpec`.

use fs_toolkit::api::FsImage;
use fs_toolkit::archive::{cpio, zip};
use fs_toolkit::compress;
use fs_toolkit::image::gpt::{self, GptEntry};
use fs_toolkit::image::payload::Payload;
use fs_toolkit::image::sparse::{SparseChunk, SparseImage};
use fs_toolkit::image::superimg::{
    self, LpBlockDeviceSpec, LpExtent, LpGroupSpec, LpMetadataSpec, LpPartitionSpec,
};
use fs_toolkit::io::MemImage;
use fs_toolkit::{Error as ToolkitError, RandomRead};

use super::capability::FsToolkit;
use super::guard;
use super::types::{CompressionKind, FsPartition};
use crate::error::FsError;

/// Magic of the super/LP metadata spec consumed by [`FsToolkitApi::write_super_metadata`].
///
/// Layout (little endian): `"SUPS" | block_size(u32) | metadata_max(u32) |
/// slot_count(u32) | total_size(u64) | count(u32)`, then per partition
/// `name_len(u32) | name | size_bytes(u64)`. A zero block size / metadata max /
/// slot count selects the Android defaults (4096 / 64 KiB / 2).
const SUPER_SPEC_MAGIC: &[u8; 4] = b"SUPS";
const DEFAULT_BLOCK_SIZE: u32 = 4096;
const DEFAULT_METADATA_MAX: u32 = 64 * 1024;
const DEFAULT_SLOT_COUNT: u32 = 2;
/// First byte available to partition data (AOSP reserves 1 MiB for metadata).
const SUPER_DATA_START: u64 = 1024 * 1024;
const SUPER_GROUP: &str = "default";

/// GPT partition type GUID for "Microsoft basic data"
/// (`EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`, mixed-endian on disk).
const BASIC_DATA_GUID: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

/// Real container/filesystem toolkit backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct FsToolkitApi;

impl FsToolkitApi {
    fn map_err(err: ToolkitError) -> FsError {
        match err.os_code() {
            Some(_) => FsError::Io(err.message().to_string()),
            None => FsError::InvalidInput(err.message().to_string()),
        }
    }

    /// Normalise a sparse parse error into [`FsError`].
    fn map_sparse_err(err: fs_toolkit::image::sparse::SparseError) -> FsError {
        FsError::InvalidInput(err.to_string())
    }
}

impl FsToolkit for FsToolkitApi {
    fn label(&self) -> &'static str {
        "fs-toolkit"
    }

    fn parse_gpt(&self, image: &[u8]) -> Result<Vec<FsPartition>, FsError> {
        guard::check_image_size("gpt image", image.len() as u64)?;
        let table = gpt::parse(image).map_err(Self::map_err)?;
        guard::check_entry_count("gpt entries", table.entries.len() as u64)?;
        Ok(table
            .entries
            .iter()
            .map(|e| FsPartition {
                name: e.name.clone(),
                start_lba: e.first_lba,
                size_lba: e.sectors(),
            })
            .collect())
    }

    fn write_gpt(&self, partitions: &[FsPartition]) -> Result<Vec<u8>, FsError> {
        guard::check_entry_count("gpt partitions", partitions.len() as u64)?;
        let mut entries = Vec::with_capacity(partitions.len());
        let mut last_lba_end = 0u64;
        for (idx, p) in partitions.iter().enumerate() {
            if p.size_lba == 0 {
                return Err(FsError::InvalidInput(format!(
                                        "size_lba of partition {} must not be 0",
                    p.name
                )));
            }
            let last_lba = p
                .start_lba
                .checked_add(p.size_lba - 1)
                                .ok_or_else(|| FsError::InvalidInput(format!("LBA overflow for partition {}", p.name)))?;
            last_lba_end = last_lba_end.max(last_lba);
            entries.push(GptEntry {
                type_guid: BASIC_DATA_GUID,
                unique_guid: guid_from_name(&p.name, idx),
                first_lba: p.start_lba,
                last_lba,
                attributes: 0,
                name: p.name.clone(),
            });
        }
        // 34 sectors: backup GPT header + its 32-sector table + alignment slack.
        let disk_sectors = last_lba_end
            .checked_add(34)
                        .ok_or_else(|| FsError::InvalidInput("GPT disk sector count overflow".to_string()))?;
        guard::check_image_size("gpt image", disk_sectors.saturating_mul(512))?;
        gpt::build(&entries, disk_sectors, 512).map_err(Self::map_err)
    }

    fn expand_sparse(&self, image: &[u8]) -> Result<Vec<u8>, FsError> {
        guard::check_image_size("sparse image", image.len() as u64)?;
        let sparse = SparseImage::parse(image).map_err(Self::map_sparse_err)?;
        // Verify the embedded CRC before materialising anything.
        sparse.verify_crc().map_err(Self::map_sparse_err)?;
        let expanded = sparse.expanded_size();
        guard::check_image_size("expanded sparse", expanded)?;
        let mut out = Vec::with_capacity(expanded as usize);
        for chunk in sparse.chunks() {
            match chunk {
                SparseChunk::Raw(data) => out.extend_from_slice(data),
                SparseChunk::Fill { value, bytes } => {
                    let pattern = value.to_le_bytes();
                    let words = (bytes / 4) as usize;
                    for _ in 0..words {
                        out.extend_from_slice(&pattern);
                    }
                    let tail = (bytes % 4) as usize;
                    out.resize(out.len() + tail, 0);
                }
                SparseChunk::DontCare(bytes) => {
                    out.resize(out.len() + bytes as usize, 0);
                }
                SparseChunk::Crc(_) => {}
            }
        }
        Ok(out)
    }

    fn extract_ota_payload(&self, payload: &[u8], partition: &str) -> Result<Vec<u8>, FsError> {
        guard::check_image_size("ota payload", payload.len() as u64)?;
        let mut io = MemImage::new(payload);
        let parsed = Payload::parse(&mut io).map_err(Self::map_err)?;
        let mut io = MemImage::new(payload);
        let data = parsed.extract(&mut io, partition).map_err(Self::map_err)?;
        guard::check_image_size("payload partition", data.len() as u64)?;
        Ok(data)
    }

    fn decompress(&self, kind: CompressionKind, data: &[u8]) -> Result<Vec<u8>, FsError> {
        guard::check_image_size("compressed data", data.len() as u64)?;
        let out = match kind {
            CompressionKind::Gzip => compress::gzip_decompress(data),
            CompressionKind::Lz4 => {
                // LZ4 has two on-disk shapes; pick by frame magic, default to legacy.
                let is_frame = data.len() >= 4
                    && u32::from_le_bytes(data[0..4].try_into().unwrap()) == 0x184D_2204;
                if is_frame {
                    compress::lz4_frame_decompress(data)
                } else {
                    compress::lz4_legacy_decompress(data)
                }
            }
            CompressionKind::Xz => compress::xz::decompress(data),
            CompressionKind::Bz2 => compress::bzip2_decompress(data),
            CompressionKind::Zstd => compress::zstd_decompress(data),
        }
        .map_err(Self::map_err)?;
        guard::check_image_size("decompressed data", out.len() as u64)?;
        Ok(out)
    }

    fn read_fs_file(&self, image: &[u8], path: &str) -> Result<Vec<u8>, FsError> {
        guard::check_image_size("fs image", image.len() as u64)?;
        let mut io = MemImage::new(image);
        let fs = FsImage::detect(&mut io).map_err(Self::map_err)?;
        let data = fs.read(&mut io, path).map_err(Self::map_err)?;
        guard::check_image_size("file content", data.len() as u64)?;
        Ok(data)
    }

    fn write_super_metadata(&self, spec: &[u8]) -> Result<Vec<u8>, FsError> {
        guard::check_image_size("super spec", spec.len() as u64)?;
        let (parsed, total_size) = parse_super_spec(spec)?;
        guard::check_entry_count("super partitions", parsed.partitions.len() as u64)?;
        guard::check_image_size("super image", total_size)?;
        let (image, _placed) = superimg::build_super(&parsed, total_size).map_err(Self::map_err)?;
        Ok(image)
    }

    fn extract_cpio(&self, archive: &[u8]) -> Result<Vec<u8>, FsError> {
        guard::check_image_size("cpio archive", archive.len() as u64)?;
        let entries = cpio::parse(archive).map_err(Self::map_err)?;
        guard::check_entry_count("cpio entries", entries.len() as u64)?;
        Ok(cpio_json(&entries).into_bytes())
    }

    fn list_zip_entries(&self, archive: &[u8]) -> Result<Vec<String>, FsError> {
        guard::check_image_size("zip archive", archive.len() as u64)?;
        let mut io = MemImage::new(archive);
        let zip = zip::ZipArchive::open(&mut io as &mut dyn RandomRead).map_err(Self::map_err)?;
        guard::check_entry_count("zip entries", zip.entries.len() as u64)?;
        Ok(zip.entries.into_iter().map(|e| e.name).collect())
    }
}

/// Deterministic non-zero GUID derived from a partition name and index.
///
/// Reproducibility matters: regenerating the same partition table must produce
/// byte-identical output, so no randomness is involved.
fn guid_from_name(name: &str, index: usize) -> [u8; 16] {
    // FNV-1a over the name, then a second avalanche for the upper half.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= index as u64;
    let upper = h
        .rotate_left(17)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(index as u64);
    let mut guid = [0u8; 16];
    guid[..8].copy_from_slice(&h.to_le_bytes());
    guid[8..].copy_from_slice(&upper.to_le_bytes());
    if guid == [0u8; 16] {
        guid[15] = 1;
    }
    guid
}

/// Bounds-checked cursor over the `SUPS` spec.
struct SpecCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SpecCursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], FsError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.data.len())
                        .ok_or_else(|| FsError::InvalidInput("super spec truncated".to_string()))?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32, FsError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, FsError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
}

/// Parse a `SUPS` spec into the upstream metadata description.
fn parse_super_spec(spec: &[u8]) -> Result<(LpMetadataSpec, u64), FsError> {
    let mut c = SpecCursor { data: spec, pos: 0 };
    if c.take(4)? != SUPER_SPEC_MAGIC {
        return Err(FsError::InvalidInput(
                        "super spec bad magic (expected SUPS)".to_string(),
        ));
    }
    let block_size = match c.u32()? {
        0 => DEFAULT_BLOCK_SIZE,
        v => v,
    };
    let metadata_max = match c.u32()? {
        0 => DEFAULT_METADATA_MAX,
        v => v,
    };
    let slot_count = match c.u32()? {
        0 => DEFAULT_SLOT_COUNT,
        v => v,
    };
    let total_size = c.u64()?;
    if total_size <= SUPER_DATA_START {
        return Err(FsError::InvalidInput(format!(
                        "super image too small: {total_size} <= data area start {SUPER_DATA_START}"
        )));
    }
    let count = c.u32()?;
    let mut partitions = Vec::with_capacity(count.min(4096) as usize);
    let mut cursor = SUPER_DATA_START;
    for _ in 0..count {
        let name_len = c.u32()? as usize;
        let name = String::from_utf8(c.take(name_len)?.to_vec())
                        .map_err(|_| FsError::InvalidInput("super partition name is not valid UTF-8".to_string()))?;
        let size = c.u64()?;
        if size == 0 {
                        return Err(FsError::InvalidInput(format!("partition {name} has size 0")));
        }
        let end = cursor
            .checked_add(size)
            .filter(|&e| e <= total_size)
                        .ok_or_else(|| FsError::InvalidInput(format!("partition {name} exceeds super capacity")))?;
        partitions.push(LpPartitionSpec {
            name,
            attributes: 0,
            group_index: 0,
            extents: vec![LpExtent {
                phys_offset: cursor,
                size,
            }],
        });
        cursor = end;
    }
    Ok((
        LpMetadataSpec {
            partitions,
            groups: vec![LpGroupSpec {
                name: SUPER_GROUP.to_string(),
                maximum_size: total_size,
            }],
            block_devices: vec![LpBlockDeviceSpec {
                first_logical_sector: SUPER_DATA_START / 512,
                alignment: 0,
                alignment_offset: 0,
                size: total_size - SUPER_DATA_START,
                partition_name: SUPER_GROUP.to_string(),
            }],
            logical_block_size: block_size,
            metadata_max_size: metadata_max,
            metadata_slot_count: slot_count,
        },
        total_size,
    ))
}

/// Serialise cpio entries as a compact JSON array (byte contract for `extract_cpio`).
fn cpio_json(entries: &[cpio::CpioEntry]) -> String {
    let mut out = String::from("[");
    for (i, e) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"name\":\"{}\",\"mode\":{},\"uid\":{},\"gid\":{},\"size\":{},\"nlink\":{}}}",
            json_escape(&e.name),
            e.mode,
            e.uid,
            e.gid,
            e.data.len(),
            e.nlink
        ));
    }
    out.push(']');
    out
}

/// Escape the JSON-significant characters of a free-form string field.
fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
#[path = "toolkit/tests.rs"]
mod tests;
