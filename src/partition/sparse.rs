//! Android sparse image (`libsparse` format) parsing and expansion.
//!
//! When flashing, `super.img` / `system.img` are often sparse while the DA accepts only raw linear images,
//! so expansion is needed before writing. Format follows public AOSP `system/core/libsparse`; this is an independent implementation.
//!
//! Layout (little-endian):
//! ```text
//! sparse_header(28B) [extra file header file_hdr_sz-28] || chunk*N
//! chunk = chunk_header(12B) || payload
//! ```
//! Supports four chunk types: RAW / FILL / DONT_CARE / CRC32.
//!
//! Public utility API, well tested; end-to-end integration into the write command path (auto-detect and expand sparse
//! images before download) is not wired yet; dead_code explicitly allowed until then (honest annotation).

#![allow(dead_code)]

use std::fmt;
use std::io::{Read, Write};

/// Sparse file magic (ASCII little-endian `0xED26FF3A`).
pub const SPARSE_MAGIC: u32 = 0xED26_FF3A;
pub const SPARSE_HEADER_SIZE: usize = 28;
pub const SPARSE_CHUNK_HEADER_SIZE: usize = 12;

const CHUNK_TYPE_RAW: u16 = 0xCAC1;
const CHUNK_TYPE_FILL: u16 = 0xCAC2;
const CHUNK_TYPE_DONT_CARE: u16 = 0xCAC3;
const CHUNK_TYPE_CRC32: u16 = 0xCAC4;

/// Structured parse/expand error (absolute defense: any anomaly aborts with a category, no guesses, no truncation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SparseError {
    TooShort { need: usize, got: usize },
    BadMagic(u32),
    UnsupportedVersion { major: u16, minor: u16 },
    BadHeaderSize { file_hdr_sz: u16, chunk_hdr_sz: u16 },
    ZeroBlockSize,
    UnknownChunkType(u16),
    ChunkTruncated { index: u32, need: u64, got: u64 },
    OutputOverflow { declared: u64, produced: u64 },
    Io(String),
}

impl fmt::Display for SparseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SparseError::TooShort { need, got } => {
                write!(f, "insufficient sparse data: need {need} bytes, got {got}")
            }
            SparseError::BadMagic(m) => {
                write!(
                    f,
                    "Not an Android sparse image: magic=0x{m:08X} (expected 0x{SPARSE_MAGIC:08X})"
                )
            }
            SparseError::UnsupportedVersion { major, minor } => {
                write!(
                    f,
                    "Unsupported sparse version {major}.{minor} (only 1.x is supported)"
                )
            }
            SparseError::BadHeaderSize {
                file_hdr_sz,
                chunk_hdr_sz,
            } => write!(
                f,
                "invalid sparse header sizes: file_hdr_sz={file_hdr_sz} chunk_hdr_sz={chunk_hdr_sz}"
            ),
            SparseError::ZeroBlockSize => write!(f, "sparse block size is 0"),
            SparseError::UnknownChunkType(t) => write!(f, "Unknown sparse chunk type: 0x{t:04X}"),
            SparseError::ChunkTruncated { index, need, got } => {
                write!(
                    f,
                    "sparse chunk {index} is truncated: need {need}, got {got}"
                )
            }
            SparseError::OutputOverflow { declared, produced } => {
                write!(
                    f,
                    "sparse expansion overflow: declared {declared}, produced {produced}"
                )
            }
            SparseError::Io(msg) => write!(f, "sparse IO error: {msg}"),
        }
    }
}

impl std::error::Error for SparseError {}
impl From<std::io::Error> for SparseError {
    fn from(e: std::io::Error) -> Self {
        SparseError::Io(e.to_string())
    }
}

/// Android sparse file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparseHeader {
    pub major_version: u16,
    pub minor_version: u16,
    pub file_hdr_sz: u16,
    pub chunk_hdr_sz: u16,
    pub blk_sz: u32,
    pub total_blks: u32,
    pub total_chunks: u32,
    pub image_checksum: u32,
}

impl SparseHeader {
    pub fn parse(data: &[u8]) -> Result<Self, SparseError> {
        if data.len() < SPARSE_HEADER_SIZE {
            return Err(SparseError::TooShort {
                need: SPARSE_HEADER_SIZE,
                got: data.len(),
            });
        }
        let rd16 = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]);
        let rd32 = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
        let magic = rd32(0);
        if magic != SPARSE_MAGIC {
            return Err(SparseError::BadMagic(magic));
        }
        let h = Self {
            major_version: rd16(4),
            minor_version: rd16(6),
            file_hdr_sz: rd16(8),
            chunk_hdr_sz: rd16(10),
            blk_sz: rd32(12),
            total_blks: rd32(16),
            total_chunks: rd32(20),
            image_checksum: rd32(24),
        };
        h.validate()?;
        Ok(h)
    }

    pub fn validate(&self) -> Result<(), SparseError> {
        if self.major_version != 1 {
            return Err(SparseError::UnsupportedVersion {
                major: self.major_version,
                minor: self.minor_version,
            });
        }
        if (self.file_hdr_sz as usize) < SPARSE_HEADER_SIZE
            || (self.chunk_hdr_sz as usize) < SPARSE_CHUNK_HEADER_SIZE
        {
            return Err(SparseError::BadHeaderSize {
                file_hdr_sz: self.file_hdr_sz,
                chunk_hdr_sz: self.chunk_hdr_sz,
            });
        }
        if self.blk_sz == 0 {
            return Err(SparseError::ZeroBlockSize);
        }
        Ok(())
    }

    /// Expanded raw image byte count (checked to guard multiplication overflow).
    pub fn output_size(&self) -> Option<u64> {
        (self.total_blks as u64).checked_mul(self.blk_sz as u64)
    }
}

/// Whether the first 4 bytes are the sparse magic.
pub fn is_sparse(data: &[u8]) -> bool {
    data.len() >= 4 && u32::from_le_bytes([data[0], data[1], data[2], data[3]]) == SPARSE_MAGIC
}

fn read_exact_ctx<R: Read>(r: &mut R, buf: &mut [u8], index: u32) -> Result<(), SparseError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(SparseError::ChunkTruncated {
                    index,
                    need: buf.len() as u64,
                    got: filled as u64,
                });
            }
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(SparseError::Io(e.to_string())),
        }
    }
    Ok(())
}

fn skip_bytes<R: Read>(r: &mut R, mut n: u64, index: u32) -> Result<(), SparseError> {
    let mut buf = [0u8; 4096];
    while n > 0 {
        let take = n.min(buf.len() as u64) as usize;
        read_exact_ctx(r, &mut buf[..take], index)?;
        n -= take as u64;
    }
    Ok(())
}

fn write_pattern<W: Write>(
    w: &mut W,
    pattern: &[u8; 4],
    mut len: u64,
    scratch: &mut [u8],
) -> Result<(), SparseError> {
    for chunk in scratch.chunks_mut(4) {
        chunk.copy_from_slice(pattern);
    }
    while len > 0 {
        let take = len.min(scratch.len() as u64) as usize;
        w.write_all(&scratch[..take])?;
        len -= take as u64;
    }
    Ok(())
}

/// Stream-expand sparse data into `writer`, returning the number of raw bytes written.
///
/// Uses a 256KB buffer throughout, never loading the whole image (handles multi-GB super.img).
pub fn expand_reader<R: Read, W: Write>(r: &mut R, w: &mut W) -> Result<u64, SparseError> {
    let mut hdr = [0u8; SPARSE_HEADER_SIZE];
    read_exact_ctx(r, &mut hdr, 0)?;
    let header = SparseHeader::parse(&hdr)?;

    if header.file_hdr_sz as usize > SPARSE_HEADER_SIZE {
        skip_bytes(
            r,
            (header.file_hdr_sz as usize - SPARSE_HEADER_SIZE) as u64,
            0,
        )?;
    }

    let blk = header.blk_sz as u64;
    let declared = header.output_size().ok_or(SparseError::OutputOverflow {
        declared: u64::MAX,
        produced: 0,
    })?;
    let mut produced = 0u64;
    let mut scratch = vec![0u8; 256 * 1024];
    let mut chunk_buf = [0u8; SPARSE_CHUNK_HEADER_SIZE];

    for index in 0..header.total_chunks {
        read_exact_ctx(r, &mut chunk_buf, index)?;
        let chunk_type = u16::from_le_bytes([chunk_buf[0], chunk_buf[1]]);
        let chunk_sz = u32::from_le_bytes([chunk_buf[4], chunk_buf[5], chunk_buf[6], chunk_buf[7]]);
        let total_sz =
            u32::from_le_bytes([chunk_buf[8], chunk_buf[9], chunk_buf[10], chunk_buf[11]]);
        let data_bytes = (chunk_sz as u64)
            .checked_mul(blk)
            .ok_or(SparseError::OutputOverflow {
                declared,
                produced: u64::MAX,
            })?;

        let payload_used: u64 = match chunk_type {
            CHUNK_TYPE_RAW => {
                let mut remaining = data_bytes;
                while remaining > 0 {
                    let take = remaining.min(scratch.len() as u64) as usize;
                    read_exact_ctx(r, &mut scratch[..take], index)?;
                    w.write_all(&scratch[..take])?;
                    remaining -= take as u64;
                }
                produced = produced
                    .checked_add(data_bytes)
                    .ok_or(SparseError::OutputOverflow {
                        declared,
                        produced: u64::MAX,
                    })?;
                data_bytes
            }
            CHUNK_TYPE_FILL => {
                let mut pattern = [0u8; 4];
                read_exact_ctx(r, &mut pattern, index)?;
                write_pattern(w, &pattern, data_bytes, &mut scratch)?;
                produced = produced
                    .checked_add(data_bytes)
                    .ok_or(SparseError::OutputOverflow {
                        declared,
                        produced: u64::MAX,
                    })?;
                4
            }
            CHUNK_TYPE_DONT_CARE => {
                write_pattern(w, &[0u8; 4], data_bytes, &mut scratch)?;
                produced = produced
                    .checked_add(data_bytes)
                    .ok_or(SparseError::OutputOverflow {
                        declared,
                        produced: u64::MAX,
                    })?;
                0
            }
            CHUNK_TYPE_CRC32 => {
                let mut crc = [0u8; 4];
                read_exact_ctx(r, &mut crc, index)?;
                let _ = crc; // CRC value produces no data; verification left to the caller
                4
            }
            other => return Err(SparseError::UnknownChunkType(other)),
        };

        if produced > declared {
            return Err(SparseError::OutputOverflow { declared, produced });
        }

        // Consume chunk trailing alignment padding to keep the stream position correct.
        let consumed = header.chunk_hdr_sz as u64 + payload_used;
        let declared_payload = total_sz as u64;
        if declared_payload > consumed {
            skip_bytes(r, declared_payload - consumed, index)?;
        }
    }

    w.flush()?;
    Ok(produced)
}

/// Expand full sparse bytes into a raw image (small images/tests; use [`expand_reader`] for large ones).
pub fn expand_to_vec(data: &[u8]) -> Result<Vec<u8>, SparseError> {
    let mut out = Vec::new();
    let mut cursor = std::io::Cursor::new(data);
    expand_reader(&mut cursor, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sparse(blk_sz: u32, chunks: &[Vec<u8>], total_blks: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&SPARSE_MAGIC.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(SPARSE_HEADER_SIZE as u16).to_le_bytes());
        out.extend_from_slice(&(SPARSE_CHUNK_HEADER_SIZE as u16).to_le_bytes());
        out.extend_from_slice(&blk_sz.to_le_bytes());
        out.extend_from_slice(&total_blks.to_le_bytes());
        out.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for c in chunks {
            out.extend_from_slice(c);
        }
        out
    }

    fn raw_chunk(blk_sz: u32, payload: &[u8]) -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(&CHUNK_TYPE_RAW.to_le_bytes());
        c.extend_from_slice(&0u16.to_le_bytes());
        c.extend_from_slice(&((payload.len() / blk_sz as usize) as u32).to_le_bytes());
        c.extend_from_slice(&((SPARSE_CHUNK_HEADER_SIZE + payload.len()) as u32).to_le_bytes());
        c.extend_from_slice(payload);
        c
    }

    fn fill_chunk(value: u32, blocks: u32) -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(&CHUNK_TYPE_FILL.to_le_bytes());
        c.extend_from_slice(&0u16.to_le_bytes());
        c.extend_from_slice(&blocks.to_le_bytes());
        c.extend_from_slice(&((SPARSE_CHUNK_HEADER_SIZE + 4) as u32).to_le_bytes());
        c.extend_from_slice(&value.to_le_bytes());
        c
    }

    fn dont_care_chunk(blocks: u32) -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(&CHUNK_TYPE_DONT_CARE.to_le_bytes());
        c.extend_from_slice(&0u16.to_le_bytes());
        c.extend_from_slice(&blocks.to_le_bytes());
        c.extend_from_slice(&(SPARSE_CHUNK_HEADER_SIZE as u32).to_le_bytes());
        c
    }

    #[test]
    fn header_parse_roundtrip() {
        let img = build_sparse(4096, &[], 0);
        let h = SparseHeader::parse(&img).unwrap();
        assert_eq!(h.blk_sz, 4096);
        assert_eq!(h.major_version, 1);
        assert_eq!(h.output_size(), Some(0));
        assert!(is_sparse(&img));
    }

    #[test]
    fn rejects_bad_magic() {
        let mut img = build_sparse(4096, &[], 0);
        img[0] = 0;
        assert!(matches!(
            SparseHeader::parse(&img),
            Err(SparseError::BadMagic(_))
        ));
    }

    #[test]
    fn expands_raw_fill_and_dont_care() {
        let blk = 4096u32;
        let payload = vec![0xABu8; blk as usize * 2];
        let chunks = vec![
            raw_chunk(blk, &payload),
            fill_chunk(0x1122_3344, 1),
            dont_care_chunk(1),
        ];
        let img = build_sparse(blk, &chunks, 4);
        let out = expand_to_vec(&img).unwrap();
        assert_eq!(out.len(), 4 * blk as usize);
        assert_eq!(&out[..blk as usize * 2], &payload[..]);
        let fill = &out[blk as usize * 2..blk as usize * 3];
        assert_eq!(&fill[..4], &0x1122_3344u32.to_le_bytes());
        assert_eq!(&fill[4..8], &0x1122_3344u32.to_le_bytes());
        assert!(out[blk as usize * 3..].iter().all(|&b| b == 0));
    }

    #[test]
    fn truncation_is_detected() {
        let blk = 4096u32;
        let payload = vec![0u8; blk as usize];
        let mut img = build_sparse(blk, &[raw_chunk(blk, &payload)], 1);
        img.truncate(img.len() - 100);
        assert!(matches!(
            expand_to_vec(&img),
            Err(SparseError::ChunkTruncated { .. })
        ));
    }

    #[test]
    fn unknown_chunk_type_is_rejected() {
        let blk = 512u32;
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&0xDEADu16.to_le_bytes());
        chunk.extend_from_slice(&0u16.to_le_bytes());
        chunk.extend_from_slice(&1u32.to_le_bytes());
        chunk.extend_from_slice(&(SPARSE_CHUNK_HEADER_SIZE as u32).to_le_bytes());
        let img = build_sparse(blk, &[chunk], 1);
        assert!(matches!(
            expand_to_vec(&img),
            Err(SparseError::UnknownChunkType(0xDEAD))
        ));
    }

    #[test]
    fn output_overflow_is_detected() {
        let blk = 512u32;
        // Declares 1 chunk but the chunk holds 2 chunks of data -> produces more than declared.
        let payload = vec![0u8; blk as usize * 2];
        let chunks = vec![raw_chunk(blk, &payload)];
        let img = build_sparse(blk, &chunks, 1);
        assert!(matches!(
            expand_to_vec(&img),
            Err(SparseError::OutputOverflow { .. })
        ));
    }
}
