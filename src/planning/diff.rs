//! Differential flashing / incremental dump (`--diff <index>`).
//!
//! A [`BlockIndex`] records which blocks of an image are *valid* and the CRC32
//! of each. Comparing a stored index against a target image yields a
//! [`DiffPlan`]: only the changed / newly-valid blocks need to be written, and
//! only valid blocks need to be dumped. Adjacent changed blocks are coalesced
//! into [`WriteSpan`]s to reduce the number of DA commands (the dominant cost
//! on 128 GB devices).
//!
//! **Correctness first (D1).** A stale index is the dangerous failure mode:
//! using yesterday's index against today's image silently skips blocks and
//! bricks the device. Therefore every index carries an [`ImageFingerprint`]
//! (size + whole-image CRC32 + optional mtime); [`BlockIndex::verify`] refuses
//! to load an index whose fingerprint does not match the target image, and the
//! on-disk form has its own checksum. The diff is an *optimization*: callers
//! must keep full-write as the default and fall back to full on any doubt.
//!
//! This module is pure logic — it reads byte slices, never touches a device —
//! so the whole path is verifiable in simulation. Wiring it into `ops::write`
//! is done by the command layer, which supplies `WriteSpan`s as write ranges.

use crate::ops::checkpoint::crc32;

/// Identity of the image an index was built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageFingerprint {
    pub size: u64,
    /// CRC32 over the whole image (0 for an empty image).
    pub crc: u32,
    /// Source mtime in seconds since epoch; 0 means "not recorded" and is
    /// ignored during verification (content CRC is authoritative).
    pub mtime_secs: u64,
}

impl ImageFingerprint {
    /// Compute a fingerprint from raw image bytes.
    pub fn of(data: &[u8]) -> Self {
        Self {
            size: data.len() as u64,
            crc: crc32(data),
            mtime_secs: 0,
        }
    }
}

/// A run of consecutive valid blocks sharing no per-block payload here; the
/// CRC32 of each block is recorded so a diff can detect in-place changes even
/// when the valid-block layout is unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockSpan {
    /// First block index (inclusive).
    pub start: u64,
    /// Number of blocks in this run.
    pub blocks: u64,
    /// CRC32 of the run's bytes (block_size * blocks).
    pub crc: u32,
}

/// A byte range to write or dump, in bytes from image offset 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteSpan {
    pub offset: u64,
    pub length: u64,
}

/// Index over one image's valid blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockIndex {
    pub block_size: u64,
    pub fingerprint: ImageFingerprint,
    pub spans: Vec<BlockSpan>,
}

impl BlockIndex {
    /// Build an index treating every block of `data` as valid.
    ///
    /// Per-block CRC32 values are independent and computed on the rayon pool
    /// (M9 Step 1). `par_chunks(...).enumerate().collect()` is order-preserving,
    /// so `spans` is byte-for-byte identical to a serial build — determinism is
    /// required because a wrong span order yields a wrong differential plan.
    pub fn build_full(data: &[u8], block_size: u64) -> Result<Self, String> {
        use rayon::prelude::*;
        if block_size == 0 {
            return Err("block_size must be > 0".to_string());
        }
        let fp = ImageFingerprint::of(data);
        let bs = block_size as usize;
        let spans: Vec<BlockSpan> = data
            .par_chunks(bs)
            .enumerate()
            .map(|(i, chunk)| BlockSpan {
                start: i as u64,
                blocks: 1,
                crc: crc32(chunk),
            })
            .collect();
        Ok(Self {
            block_size,
            fingerprint: fp,
            spans,
        })
    }

    /// Build an index from explicit valid byte ranges (bmap-style sparse layout).
    /// Ranges are clipped to the image size and rounded out to whole blocks.
    pub fn from_ranges(
        data: &[u8],
        block_size: u64,
        ranges: &[(u64, u64)],
    ) -> Result<Self, String> {
        use rayon::prelude::*;
        if block_size == 0 {
            return Err("block_size must be > 0".to_string());
        }
        let fp = ImageFingerprint::of(data);
        let nblocks = data.len().div_ceil(block_size as usize) as u64;
        let mut valid = vec![false; nblocks as usize];
        for &(start, len) in ranges {
            if len == 0 {
                continue;
            }
            let first = start / block_size;
            let last = (start + len - 1) / block_size;
            for b in first..=last.min(nblocks.saturating_sub(1)) {
                if (b as usize) < valid.len() {
                    valid[b as usize] = true;
                }
            }
        }
        let bs = block_size as usize;
        // CRC only over valid blocks, parallelized with order preserved. The
        // filter over the valid mask keeps only in-range indices; `par_chunks`
        // yields exactly the same byte window as `data[off..end]` above.
        let spans: Vec<BlockSpan> = data
            .par_chunks(bs)
            .enumerate()
            .filter(|(i, _)| valid.get(*i).copied().unwrap_or(false))
            .map(|(i, chunk)| BlockSpan {
                start: i as u64,
                blocks: 1,
                crc: crc32(chunk),
            })
            .collect();
        Ok(Self {
            block_size,
            fingerprint: fp,
            spans,
        })
    }

    /// Verify this index still matches the **baseline** image it describes —
    /// i.e. the content currently on the device. A mismatch means the index is
    /// stale (the device changed since the index was built) and must not be
    /// used: callers should refuse to diff and fall back to a full write.
    ///
    /// This is deliberately separate from [`diff_against`]: the *target* image
    /// is supposed to differ from the baseline (that is the whole point of a
    /// diff), so the target must never be passed here.
    pub fn verify(&self, baseline: &[u8]) -> Result<(), String> {
        let actual = ImageFingerprint::of(baseline);
        if actual.size != self.fingerprint.size {
            return Err(format!(
                "index fingerprint size mismatch: index {} vs image {}",
                self.fingerprint.size, actual.size
            ));
        }
        if actual.crc != self.fingerprint.crc {
            return Err(format!(
                "index fingerprint CRC mismatch: index {:08X} vs image {:08X}",
                self.fingerprint.crc, actual.crc
            ));
        }
        // mtime is advisory only: content CRC is authoritative.
        Ok(())
    }

    /// Total number of valid blocks in the index.
    pub fn valid_blocks(&self) -> u64 {
        self.spans.iter().map(|s| s.blocks).sum()
    }

    /// Byte ranges covering all valid blocks (for an incremental dump).
    pub fn dump_spans(&self) -> Vec<WriteSpan> {
        coalesce_spans(self.spans.iter().map(|s| WriteSpan {
            offset: s.start * self.block_size,
            length: s.blocks * self.block_size,
        }))
    }

    /// Serialize to a compact binary form with a trailing checksum.
    ///
    /// Layout (all little-endian):
    ///   magic "MTKDIF\x01" (8) | block_size u64 | size u64 | crc u32 | mtime u64 |
    ///   span_count u64 | [start u64, blocks u64, crc u32] * count | checksum u32
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"MTKDIF\x01\0");
        out.extend_from_slice(&self.block_size.to_le_bytes());
        out.extend_from_slice(&self.fingerprint.size.to_le_bytes());
        out.extend_from_slice(&self.fingerprint.crc.to_le_bytes());
        out.extend_from_slice(&self.fingerprint.mtime_secs.to_le_bytes());
        out.extend_from_slice(&(self.spans.len() as u64).to_le_bytes());
        for s in &self.spans {
            out.extend_from_slice(&s.start.to_le_bytes());
            out.extend_from_slice(&s.blocks.to_le_bytes());
            out.extend_from_slice(&s.crc.to_le_bytes());
        }
        let sum = crc32(&out);
        out.extend_from_slice(&sum.to_le_bytes());
        out
    }

    /// Parse a binary index produced by [`Self::to_bytes`]. Verifies the
    /// trailing checksum and structural bounds; never trusts raw counts.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        const HEADER: usize = 8 + 8 + 8 + 4 + 8 + 8; // magic + 5 fields
        if bytes.len() < HEADER + 4 {
            return Err("diff index truncated".to_string());
        }
        if &bytes[..8] != b"MTKDIF\x01\0" {
            return Err("diff index bad magic".to_string());
        }
        let payload = &bytes[..bytes.len() - 4];
        let want_sum = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
        if crc32(payload) != want_sum {
            return Err("diff index checksum mismatch".to_string());
        }
        let mut cur = 8usize;
        // Read helpers as free functions on an explicit cursor to avoid a
        // long-lived mutable borrow of `cur` across u32 reads.
        fn rd_u64(buf: &[u8], cur: &mut usize) -> Result<u64, String> {
            if *cur + 8 > buf.len() {
                return Err("diff index truncated while reading u64".to_string());
            }
            let v = u64::from_le_bytes(buf[*cur..*cur + 8].try_into().unwrap());
            *cur += 8;
            Ok(v)
        }
        fn rd_u32(buf: &[u8], cur: &mut usize) -> Result<u32, String> {
            if *cur + 4 > buf.len() {
                return Err("diff index truncated while reading u32".to_string());
            }
            let v = u32::from_le_bytes(buf[*cur..*cur + 4].try_into().unwrap());
            *cur += 4;
            Ok(v)
        }
        let block_size = rd_u64(payload, &mut cur)?;
        let size = rd_u64(payload, &mut cur)?;
        let crc = rd_u32(payload, &mut cur)?;
        let mtime_secs = rd_u64(payload, &mut cur)?;
        let count = rd_u64(payload, &mut cur)?;
        if block_size == 0 {
            return Err("diff index block_size is zero".to_string());
        }
        let per_span = 8 + 8 + 4;
        if count > (payload.len().saturating_sub(cur) / per_span) as u64 {
            return Err("diff index span count exceeds payload".to_string());
        }
        let mut spans = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let start = rd_u64(payload, &mut cur)?;
            let blocks = rd_u64(payload, &mut cur)?;
            let crc = rd_u32(payload, &mut cur)?;
            spans.push(BlockSpan { start, blocks, crc });
        }
        Ok(Self {
            block_size,
            fingerprint: ImageFingerprint {
                size,
                crc,
                mtime_secs,
            },
            spans,
        })
    }
}

/// The result of comparing an index against a target image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffPlan {
    pub block_size: u64,
    /// Byte ranges that differ (or newly valid) and must be written.
    pub write_spans: Vec<WriteSpan>,
    /// Number of blocks skipped because they are unchanged and still valid.
    pub kept_blocks: u64,
}

impl DiffPlan {
    /// Fraction of blocks that can be skipped, 0.0..=1.0 (1.0 when nothing changed).
    pub fn skip_ratio(&self) -> f64 {
        let kept = self.kept_blocks as f64;
        let total = kept
            + self
                .write_spans
                .iter()
                .map(|s| s.length.div_ceil(self.block_size))
                .sum::<u64>() as f64;
        if total == 0.0 { 1.0 } else { kept / total }
    }
}

/// Compute the write ranges needed to turn the device's current content into
/// `target`.
///
/// `baseline` is the bytes actually read back from the device (or the exact
/// image the index was built from). The function **verifies** that `baseline`
/// matches `index` before doing anything: if the device content has drifted
/// from the index, refusing is the only safe choice — using a stale index
/// would skip blocks and leave a corrupt image. Only blocks that are (a) valid
/// in the index and (b) unchanged in `target` are skipped; changed or invalid
/// blocks are written in full.
pub fn diff_against(
    index: &BlockIndex,
    baseline: &[u8],
    target: &[u8],
) -> Result<DiffPlan, String> {
    use rayon::prelude::*;
    index.verify(baseline)?; // the device must still match the index baseline
    let bs = index.block_size as usize;
    // Per-target-block CRC32 parallelized (M9 Step 1); the indexed collect keeps
    // block i at slot i, so the changed-block decision and coalescing are unchanged.
    let target_blocks: Vec<u32> = target.par_chunks(bs).map(crc32).collect();
    let indexed: std::collections::HashMap<u64, u32> = index
        .spans
        .iter()
        .flat_map(|s| (0..s.blocks).map(move |k| (s.start + k, s.crc)))
        .collect();
    let mut changed = Vec::new();
    let mut kept = 0u64;
    for (i, tc) in target_blocks.iter().enumerate() {
        match indexed.get(&(i as u64)) {
            Some(&ic) if ic == *tc => kept += 1,
            _ => changed.push(WriteSpan {
                offset: i as u64 * index.block_size,
                length: index.block_size,
            }),
        }
    }
    Ok(DiffPlan {
        block_size: index.block_size,
        write_spans: coalesce_spans(changed.into_iter()),
        kept_blocks: kept,
    })
}

/// Merge adjacent/overlapping byte spans to reduce command count.
pub fn coalesce_spans(spans: impl Iterator<Item = WriteSpan>) -> Vec<WriteSpan> {
    let mut sorted: Vec<WriteSpan> = spans.filter(|s| s.length > 0).collect();
    sorted.sort_by_key(|s| s.offset);
    let mut out: Vec<WriteSpan> = Vec::new();
    for s in sorted {
        if let Some(last) = out.last_mut() {
            let last_end = last.offset + last.length;
            if s.offset <= last_end {
                let new_end = last_end.max(s.offset + s.length);
                last.length = new_end - last.offset;
                continue;
            }
        }
        out.push(s);
    }
    out
}

/// Parse the subset of bmap XML we need: `BlockSize` and `BlockRange`.
/// Unknown tags and attributes are ignored. This is deliberately minimal —
/// bmap's checksums are not trusted; the caller must still verify the index
/// against the actual image with [`BlockIndex::verify`].
pub fn parse_bmap_block_size(xml: &str) -> Option<u64> {
    let marker = "<BlockSize>";
    let start = xml.find(marker)? + marker.len();
    let end = xml[start..].find("</BlockSize>")? + start;
    xml[start..end].trim().parse::<u64>().ok()
}

/// Extract `(start, length_in_bytes)` ranges from bmap `<BlockRange start=".." end=".."/>`
/// entries, using the given block size. `end` is exclusive (bmap convention).
pub fn parse_bmap_ranges(xml: &str, block_size: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut search = 0usize;
    while let Some(rel) = xml[search..].find("<BlockRange") {
        let begin = search + rel;
        let tag_end = match xml[begin..].find('>') {
            Some(e) => begin + e + 1,
            None => break,
        };
        let tag = &xml[begin..tag_end];
        let attr = |name: &str| -> Option<u64> {
            let needle = format!("{}=\"", name);
            let i = tag.find(&needle)? + needle.len();
            let j = tag[i..].find('"')? + i;
            tag[i..j].parse().ok()
        };
        if let (Some(start), Some(end)) = (attr("start"), attr("end"))
            && end > start
        {
            out.push((start * block_size, (end - start) * block_size));
        }
        search = tag_end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 31 + i / 7) & 0xFF) as u8).collect()
    }

    #[test]
    fn full_index_roundtrip() {
        let data = pattern(4096);
        let idx = BlockIndex::build_full(&data, 512).unwrap();
        assert_eq!(idx.valid_blocks(), 8);
        let bytes = idx.to_bytes();
        let parsed = BlockIndex::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, idx);
    }

    #[test]
    fn from_bytes_rejects_corruption() {
        let data = pattern(1024);
        let mut bytes = BlockIndex::build_full(&data, 256).unwrap().to_bytes();
        bytes[20] ^= 0xFF; // flip a payload byte
        assert!(BlockIndex::from_bytes(&bytes).is_err());
    }

    #[test]
    fn from_bytes_rejects_bad_magic() {
        let mut bytes = BlockIndex::build_full(&pattern(512), 256)
            .unwrap()
            .to_bytes();
        bytes[0] = b'X';
        assert!(BlockIndex::from_bytes(&bytes).is_err());
    }

    #[test]
    fn stale_fingerprint_is_refused() {
        let old = pattern(1024);
        let idx = BlockIndex::build_full(&old, 256).unwrap();
        let mut drifted = old.clone();
        drifted[100] ^= 0xFF; // device content changed since index was built
        let target = pattern(2048);
        assert!(idx.verify(&drifted).is_err());
        // A stale device baseline must be refused even though target is valid.
        assert!(diff_against(&idx, &drifted, &target).is_err());
    }

    #[test]
    fn identical_image_needs_no_writes() {
        let data = pattern(1024);
        let idx = BlockIndex::build_full(&data, 256).unwrap();
        let plan = diff_against(&idx, &data, &data).unwrap();
        assert!(plan.write_spans.is_empty());
        assert_eq!(plan.kept_blocks, 4);
        assert_eq!(plan.skip_ratio(), 1.0);
    }

    #[test]
    fn changed_block_is_isolated_then_coalesced() {
        // `baseline` = what is currently on the device, `target` = new image.
        let baseline = pattern(2048);
        let idx = BlockIndex::build_full(&baseline, 256).unwrap();
        let mut target = baseline.clone();
        target[256..512].fill(0); // block 1 changed
        target[1536..1792].fill(0); // block 6 changed
        let plan = diff_against(&idx, &baseline, &target).unwrap();
        assert_eq!(plan.write_spans.len(), 2);
        assert_eq!(
            plan.write_spans[0],
            WriteSpan {
                offset: 256,
                length: 256
            }
        );
        assert_eq!(
            plan.write_spans[1],
            WriteSpan {
                offset: 1536,
                length: 256
            }
        );
    }

    #[test]
    fn adjacent_changed_blocks_are_merged() {
        let baseline = pattern(2048);
        let idx = BlockIndex::build_full(&baseline, 256).unwrap();
        let mut target = baseline.clone();
        target[256..1024].fill(0); // blocks 1,2,3 changed
        let plan = diff_against(&idx, &baseline, &target).unwrap();
        assert_eq!(
            plan.write_spans,
            vec![WriteSpan {
                offset: 256,
                length: 768
            }]
        );
    }

    #[test]
    fn sparse_ranges_dump_only_valid_blocks() {
        let data = pattern(1024);
        let idx = BlockIndex::from_ranges(&data, 256, &[(0, 256), (512, 256)]).unwrap();
        assert_eq!(idx.valid_blocks(), 2);
        assert_eq!(
            idx.dump_spans(),
            vec![
                WriteSpan {
                    offset: 0,
                    length: 256
                },
                WriteSpan {
                    offset: 512,
                    length: 256
                },
            ]
        );
    }

    #[test]
    fn coalesce_merges_overlaps() {
        let spans = vec![
            WriteSpan {
                offset: 0,
                length: 100,
            },
            WriteSpan {
                offset: 80,
                length: 100,
            },
            WriteSpan {
                offset: 300,
                length: 50,
            },
        ];
        assert_eq!(
            coalesce_spans(spans.into_iter()),
            vec![
                WriteSpan {
                    offset: 0,
                    length: 180
                },
                WriteSpan {
                    offset: 300,
                    length: 50
                },
            ]
        );
    }

    #[test]
    fn bmap_minimal_parse() {
        let xml = r#"<?xml version="1.0"?>
<bmap version="1.2">
  <BlockSize>4096</BlockSize>
  <BlockCount>8</BlockCount>
  <Map>
    <BlockRange start="0" end="2"/>
    <BlockRange start="5" end="8"/>
  </Map>
</bmap>"#;
        assert_eq!(parse_bmap_block_size(xml), Some(4096));
        assert_eq!(
            parse_bmap_ranges(xml, 4096),
            vec![(0, 8192), (20480, 12288)]
        );
    }

    #[test]
    fn parallel_build_matches_serial_and_keeps_order() {
        // Determinism contract for M9 Step 1: the parallel CRC map must produce
        // exactly the same spans (start + crc, in order) as a serial reference.
        let data = pattern(64 * 1024 + 137); // many blocks + a partial tail
        let bs = 512usize;
        let idx = BlockIndex::build_full(&data, bs as u64).unwrap();
        let mut serial = Vec::new();
        for (i, chunk) in data.chunks(bs).enumerate() {
            serial.push(BlockSpan {
                start: i as u64,
                blocks: 1,
                crc: crc32(chunk),
            });
        }
        assert_eq!(idx.spans, serial, "parallel spans must equal serial order");

        // from_ranges (parallel filter+CRC) must also match the serial subset.
        let ranges = [(0u64, 2048u64), (10_000, 5000), (60_000, 9000)];
        let sparse = BlockIndex::from_ranges(&data, bs as u64, &ranges).unwrap();
        let mut nblocks = vec![false; data.len().div_ceil(bs)];
        for &(start, len) in &ranges {
            if len == 0 {
                continue;
            }
            let first = start / bs as u64;
            let last = (start + len - 1) / bs as u64;
            for b in first..=last.min(nblocks.len() as u64 - 1) {
                nblocks[b as usize] = true;
            }
        }
        let mut serial_sparse = Vec::new();
        for (i, chunk) in data.chunks(bs).enumerate() {
            if nblocks.get(i).copied().unwrap_or(false) {
                serial_sparse.push(BlockSpan {
                    start: i as u64,
                    blocks: 1,
                    crc: crc32(chunk),
                });
            }
        }
        assert_eq!(sparse.spans, serial_sparse, "sparse spans must be ordered");
    }
}
