//! Streaming file variants of the differential-flash index operations.
//!
//! [`BlockIndex::build_full`] and [`diff_against`] work on in-memory slices
//! (used by simulations and unit tests). Real firmware images can be many GB,
//! so the CLI uses these file-based variants, which hold only one block plus a
//! 1 MiB read buffer in memory regardless of image size.

use super::{BlockIndex, BlockSpan, DiffPlan, ImageFingerprint, WriteSpan, coalesce_spans};
use crate::ops::checkpoint::{Crc32, crc32};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const READ_BUF: usize = 1 << 20;

fn read_exact_or_eof(f: &mut std::fs::File, buf: &mut [u8]) -> Result<usize, String> {
    let mut filled = 0;
    while filled < buf.len() {
        match f.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read failed: {e}")),
        }
    }
    Ok(filled)
}

impl BlockIndex {
    /// Build an index from a file without loading the whole image into memory.
    pub fn build_full_file(path: &Path, block_size: u64) -> Result<Self, String> {
        if block_size == 0 {
            return Err("block_size must be > 0".to_string());
        }
        let bs = usize::try_from(block_size).map_err(|_| "block_size too large".to_string())?;
        let mut f =
            std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        let size = f
            .metadata()
            .map_err(|e| format!("stat {}: {e}", path.display()))?
            .len();
        let mut whole = Crc32::new();
        let mut spans = Vec::new();
        let mut block = vec![0u8; bs.min(READ_BUF)];
        let mut idx = 0u64;
        let mut remaining = size;
        while remaining > 0 {
            let want = (remaining as usize).min(bs);
            // Grow the buffer when the configured block is larger than READ_BUF.
            if block.len() < want {
                block.resize(want, 0);
            }
            let n = read_exact_or_eof(&mut f, &mut block[..want])?;
            if n == 0 {
                break;
            }
            let slice = &block[..n];
            whole.update(slice);
            spans.push(BlockSpan {
                start: idx,
                blocks: 1,
                crc: crc32(slice),
            });
            remaining -= n as u64;
            idx += 1;
        }
        Ok(Self {
            block_size,
            fingerprint: ImageFingerprint {
                size,
                crc: whole.finalize(),
                mtime_secs: 0,
            },
            spans,
        })
    }

    /// bmap variant of [`build_full_file`]: only blocks covered by `ranges` get
    /// CRC entries, while the fingerprint still covers the whole file.
    pub fn from_ranges_file(
        path: &Path,
        block_size: u64,
        ranges: &[(u64, u64)],
    ) -> Result<Self, String> {
        if block_size == 0 {
            return Err("block_size must be > 0".to_string());
        }
        let bs = usize::try_from(block_size).map_err(|_| "block_size too large".to_string())?;
        let mut f =
            std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        let size = f
            .metadata()
            .map_err(|e| format!("stat {}: {e}", path.display()))?
            .len();
        let nblocks = size.div_ceil(block_size);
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
        let mut whole = Crc32::new();
        let mut spans = Vec::new();
        let mut block = vec![0u8; bs.min(READ_BUF)];
        let mut idx = 0u64;
        let mut remaining = size;
        while remaining > 0 {
            let want = (remaining as usize).min(bs);
            if block.len() < want {
                block.resize(want, 0);
            }
            let n = read_exact_or_eof(&mut f, &mut block[..want])?;
            if n == 0 {
                break;
            }
            let slice = &block[..n];
            whole.update(slice);
            if valid.get(idx as usize).copied().unwrap_or(false) {
                spans.push(BlockSpan {
                    start: idx,
                    blocks: 1,
                    crc: crc32(slice),
                });
            }
            remaining -= n as u64;
            idx += 1;
        }
        Ok(Self {
            block_size,
            fingerprint: ImageFingerprint {
                size,
                crc: whole.finalize(),
                mtime_secs: 0,
            },
            spans,
        })
    }

    /// Verify a baseline file against this index without loading it into memory.
    pub fn verify_file(&self, path: &Path) -> Result<(), String> {
        let mut f =
            std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        let size = f
            .metadata()
            .map_err(|e| format!("stat {}: {e}", path.display()))?
            .len();
        if size != self.fingerprint.size {
            return Err(format!(
                "index fingerprint size mismatch: index {} vs image {}",
                self.fingerprint.size, size
            ));
        }
        let mut whole = Crc32::new();
        let mut buf = vec![0u8; READ_BUF];
        loop {
            let n = f.read(&mut buf).map_err(|e| format!("read failed: {e}"))?;
            if n == 0 {
                break;
            }
            whole.update(&buf[..n]);
        }
        if whole.finalize() != self.fingerprint.crc {
            return Err(format!(
                "index fingerprint CRC mismatch: index {:08X} vs image {:08X}",
                self.fingerprint.crc,
                whole.finalize()
            ));
        }
        Ok(())
    }
}

/// Streaming [`diff_against`]: verifies the baseline file and compares target
/// blocks one at a time. Returns the same [`DiffPlan`] as the in-memory path.
pub fn diff_against_files(
    index: &BlockIndex,
    baseline: &Path,
    target: &Path,
) -> Result<DiffPlan, String> {
    index.verify_file(baseline)?;
    let bs = usize::try_from(index.block_size).map_err(|_| "block_size too large".to_string())?;
    let indexed: HashMap<u64, u32> = index
        .spans
        .iter()
        .flat_map(|s| (0..s.blocks).map(move |k| (s.start + k, s.crc)))
        .collect();
    let mut f =
        std::fs::File::open(target).map_err(|e| format!("open {}: {e}", target.display()))?;
    let _ = f.seek(SeekFrom::Start(0));
    let mut block = vec![0u8; bs.min(READ_BUF)];
    let mut changed = Vec::new();
    let mut kept = 0u64;
    let mut i = 0u64;
    loop {
        if block.len() < bs {
            block.resize(bs, 0);
        }
        let n = read_exact_or_eof(&mut f, &mut block)?;
        if n == 0 {
            break;
        }
        let crc = crc32(&block[..n]);
        match indexed.get(&i) {
            Some(&ic) if ic == crc => kept += 1,
            _ => changed.push(WriteSpan {
                offset: i * index.block_size,
                length: index.block_size,
            }),
        }
        i += 1;
        if n < bs {
            break;
        }
    }
    Ok(DiffPlan {
        block_size: index.block_size,
        write_spans: coalesce_spans(changed.into_iter()),
        kept_blocks: kept,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("mtk_difffile_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn streaming_build_verify_and_plan_match_in_memory_paths() {
        let dir = tmp("basic");
        let base = dir.join("base.bin");
        let target = dir.join("target.bin");
        let mut data = vec![0u8; 10_000];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let mut tgt = data.clone();
        tgt[1024..2048].fill(0xEE);
        tgt[9000..9003].fill(0x11);
        std::fs::write(&base, &data).unwrap();
        std::fs::write(&target, &tgt).unwrap();

        for bs in [512u64, 1024, 4096] {
            let mem = BlockIndex::build_full(&data, bs).unwrap();
            let file = BlockIndex::build_full_file(&base, bs).unwrap();
            assert_eq!(file.fingerprint, mem.fingerprint, "fingerprint bs={bs}");
            assert_eq!(file.spans, mem.spans, "spans bs={bs}");
            file.verify_file(&base).unwrap();

            let mem_plan = super::super::diff_against(&mem, &data, &tgt).unwrap();
            let file_plan = diff_against_files(&file, &base, &target).unwrap();
            assert_eq!(file_plan, mem_plan, "plan bs={bs}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_verify_detects_changed_baseline() {
        let dir = tmp("verify");
        let p = dir.join("img.bin");
        std::fs::write(&p, vec![1u8; 4096]).unwrap();
        let idx = BlockIndex::build_full_file(&p, 1024).unwrap();
        idx.verify_file(&p).unwrap();
        std::fs::write(&p, vec![2u8; 4096]).unwrap();
        assert!(idx.verify_file(&p).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_bmap_index_matches_in_memory() {
        let dir = tmp("bmap");
        let p = dir.join("img.bin");
        let data: Vec<u8> = (0..8192).map(|i| (i % 199) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        let ranges = [(0u64, 1024u64), (4096, 2048)];
        let mem = BlockIndex::from_ranges(&data, 1024, &ranges).unwrap();
        let file = BlockIndex::from_ranges_file(&p, 1024, &ranges).unwrap();
        assert_eq!(file.fingerprint, mem.fingerprint);
        assert_eq!(file.spans, mem.spans);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
