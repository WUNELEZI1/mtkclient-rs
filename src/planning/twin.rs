//! Offline digital-twin planning and incremental-flash diffing.
//!
//! Compares an existing device image directory (`--base`) with a target
//! firmware directory (`--new`) block by block, producing per-partition
//! changed byte spans, an estimated write time, disk-space accounting and a
//! risk classification. Pure file I/O + hashing; no device access.

use crate::crypto::hash::Sha256;
use std::path::Path;

/// Minimum accepted block size for streaming diff/snapshot operations.
pub const MIN_BLOCK_SIZE: u64 = 512;
/// Maximum accepted block size (bounds per-block buffer memory).
pub const MAX_BLOCK_SIZE: u64 = 16 * 1024 * 1024;

/// Validate a user-supplied block size and return it as `usize`.
pub fn validate_block_size(block_size: u64) -> Result<usize, String> {
    if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) {
        return Err(format!(
            "block size must be in {MIN_BLOCK_SIZE}..={MAX_BLOCK_SIZE} bytes (got {block_size})"
        ));
    }
    Ok(block_size as usize)
}

/// Risk class of writing a partition (mirrors the CLI risk tiers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TwinRisk {
    Safe,
    High,
    Irreversible,
}

impl TwinRisk {
    pub const fn token(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::High => "high",
            Self::Irreversible => "irreversible",
        }
    }
}

/// A contiguous byte range in the target image that must be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub offset: u64,
    pub length: u64,
}

/// Per-partition result of the comparison.
#[derive(Debug, Clone)]
pub struct PartitionPlan {
    pub name: String,
    /// `skip` | `incremental` | `full`
    pub action: &'static str,
    pub old_size: u64,
    pub new_size: u64,
    pub changed_bytes: u64,
    pub changed_blocks: u64,
    pub total_blocks: u64,
    pub spans: Vec<Span>,
    pub sha256: String,
    pub risk: TwinRisk,
    pub requires_confirmation: bool,
    pub warnings: Vec<String>,
}

/// Complete twin plan across all partitions.
#[derive(Debug, Clone)]
pub struct TwinPlan {
    pub block_size: u64,
    pub throughput_mib_s: f64,
    pub partitions: Vec<PartitionPlan>,
    pub total_changed_bytes: u64,
    pub estimated_seconds: f64,
    pub warnings: Vec<String>,
}

/// Level of a partition name.
pub fn classify_risk(name: &str) -> (TwinRisk, Vec<String>) {
    let base = name.to_ascii_lowercase();
    let stem = base.split('_').next().unwrap_or(&base);
    let mut notes = Vec::new();
    let irreversible = [
        "preloader",
        "seccfg",
        "nvram",
        "nvdata",
        "nvcfg",
        "persist",
        "proinfo",
        "rpmb",
        "frp",
    ];
    if irreversible.contains(&stem) || irreversible.contains(&base.as_str()) {
        notes.push("writing this partition can brick the device / lose calibration data".into());
        return (TwinRisk::Irreversible, notes);
    }
    let high = [
        "boot",
        "init_boot",
        "vendor_boot",
        "dtbo",
        "vbmeta",
        "lk",
        "tee",
        "super",
        "system",
        "vendor",
        "product",
        "system_ext",
        "odm",
        "recovery",
        "userdata",
        "metadata",
        "md1img",
    ];
    if high.contains(&stem) || high.contains(&base.as_str()) {
        if base.starts_with("userdata") {
            notes.push("userdata write erases user data (erase-before-write semantics)".into());
        }
        return (TwinRisk::High, notes);
    }
    (TwinRisk::Safe, notes)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Compare two byte slices at `block_size` granularity and return changed spans
/// (adjacent changed blocks are merged into one contiguous span).
pub fn diff_spans(old: &[u8], new: &[u8], block_size: usize) -> (Vec<Span>, u64) {
    let (bs, new_len) = (block_size.max(1), new.len());
    let blocks = new_len.div_ceil(bs);
    let mut spans: Vec<Span> = Vec::new();
    let mut changed_bytes = 0u64;
    for i in 0..blocks {
        let start = i * bs;
        let end = (start + bs).min(new_len);
        let old_block = old.get(start..end);
        let new_block = &new[start..end];
        if old_block == Some(new_block) {
            continue;
        }
        changed_bytes += new_block.len() as u64;
        if let Some(last) = spans.last_mut()
            && last.offset + last.length == start as u64
        {
            last.length += new_block.len() as u64;
            continue;
        }
        spans.push(Span {
            offset: start as u64,
            length: new_block.len() as u64,
        });
    }
    (spans, changed_bytes)
}

/// Result of a streaming file comparison.
#[derive(Debug, Clone)]
pub struct FileDiff {
    pub spans: Vec<Span>,
    pub changed_bytes: u64,
    pub total_blocks: u64,
    pub sha256: String,
    pub old_size: u64,
    pub new_size: u64,
}

/// Streaming comparison of two files at `block_size` granularity.
///
/// Only one block per side is held in memory, so multi-GB partitions are
/// supported without loading the whole image. Returns
/// `(spans, changed_bytes, total_blocks, new_sha256, old_size, new_size)`.
pub fn diff_files(
    old_path: Option<&Path>,
    new_path: &Path,
    block_size: usize,
) -> Result<FileDiff, String> {
    use std::io::{Read, Seek, SeekFrom};
    let bs = block_size.max(1);
    let mut new_file =
        std::fs::File::open(new_path).map_err(|e| format!("open {}: {e}", new_path.display()))?;
    let new_len = new_file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", new_path.display()))?
        .len();
    let mut old_file = match old_path {
        Some(p) if p.exists() => {
            Some(std::fs::File::open(p).map_err(|e| format!("open {}: {e}", p.display()))?)
        }
        _ => None,
    };
    let old_len = match &old_file {
        Some(f) => f
            .metadata()
            .map_err(|e| format!("stat old body: {e}"))?
            .len(),
        None => 0,
    };
    let total_blocks = new_len.div_ceil(bs as u64);
    let mut spans: Vec<Span> = Vec::new();
    let mut changed_bytes = 0u64;
    let mut hasher = Sha256::new();
    let mut new_buf = vec![0u8; bs];
    let mut old_buf = vec![0u8; bs];
    let mut offset = 0u64;
    while offset < new_len {
        let want = ((new_len - offset) as usize).min(bs);
        new_file
            .read_exact(&mut new_buf[..want])
            .map_err(|e| format!("read {} @0x{offset:X}: {e}", new_path.display()))?;
        hasher.update(&new_buf[..want]);
        let mut same = false;
        if let Some(f) = old_file.as_mut()
            && offset < old_len
        {
            let old_want = ((old_len - offset) as usize).min(bs);
            f.seek(SeekFrom::Start(offset))
                .map_err(|e| format!("seek old @0x{offset:X}: {e}"))?;
            f.read_exact(&mut old_buf[..old_want])
                .map_err(|e| format!("read old @0x{offset:X}: {e}"))?;
            same = old_want == want && old_buf[..want] == new_buf[..want];
        }
        if !same {
            changed_bytes += want as u64;
            if let Some(last) = spans.last_mut()
                && last.offset + last.length == offset
            {
                last.length += want as u64;
                offset += want as u64;
                continue;
            }
            spans.push(Span {
                offset,
                length: want as u64,
            });
        }
        offset += want as u64;
    }
    let sha = hex(&hasher.finalize());
    Ok(FileDiff {
        spans,
        changed_bytes,
        total_blocks,
        sha256: sha,
        old_size: old_len,
        new_size: new_len,
    })
}

/// Streaming incremental apply: copies `base` (if any) to `out`, then writes
/// only the changed spans from `new`, and finally verifies `out == new` byte
/// for byte using a bounded buffer. Returns `(spans, bytes_written, sha256)`.
pub fn apply_files(
    base_path: Option<&Path>,
    new_path: &Path,
    out_path: &Path,
    block_size: usize,
) -> Result<(Vec<Span>, u64, String), String> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let bs = block_size.max(1);
    let new_len = std::fs::metadata(new_path)
        .map_err(|e| format!("stat {}: {e}", new_path.display()))?
        .len();
    let (spans, written) = match base_path.filter(|p| p.exists()) {
        Some(base) => {
            let base_len = std::fs::metadata(base)
                .map_err(|e| format!("stat {}: {e}", base.display()))?
                .len();
            if base_len > new_len {
                return Err(format!(
                    "incremental apply cannot shrink the image ({base_len} -> {new_len})"
                ));
            }
            std::fs::copy(base, out_path)
                .map_err(|e| format!("copy base -> {}: {e}", out_path.display()))?;
            let out_file = std::fs::OpenOptions::new()
                .write(true)
                .open(out_path)
                .map_err(|e| format!("open {}: {e}", out_path.display()))?;
            out_file
                .set_len(new_len)
                .map_err(|e| format!("resize {}: {e}", out_path.display()))?;
            drop(out_file);
            let diff = diff_files(Some(base), new_path, bs)?;
            let spans = diff.spans;
            let bytes = diff.changed_bytes;
            let mut new_file = std::fs::File::open(new_path).map_err(|e| e.to_string())?;
            let mut out_file = std::fs::OpenOptions::new()
                .write(true)
                .open(out_path)
                .map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; bs];
            for sp in &spans {
                new_file
                    .seek(SeekFrom::Start(sp.offset))
                    .map_err(|e| e.to_string())?;
                out_file
                    .seek(SeekFrom::Start(sp.offset))
                    .map_err(|e| e.to_string())?;
                let mut remaining = sp.length;
                while remaining > 0 {
                    let take = (remaining as usize).min(bs);
                    new_file
                        .read_exact(&mut buf[..take])
                        .map_err(|e| e.to_string())?;
                    out_file
                        .write_all(&buf[..take])
                        .map_err(|e| e.to_string())?;
                    remaining -= take as u64;
                }
            }
            (spans, bytes)
        }
        None => {
            std::fs::copy(new_path, out_path).map_err(|e| {
                format!("copy {} -> {}: {e}", new_path.display(), out_path.display())
            })?;
            (
                vec![Span {
                    offset: 0,
                    length: new_len,
                }],
                new_len,
            )
        }
    };
    // Bounded-memory verification: chunked byte comparison.
    let mut a = std::fs::File::open(out_path).map_err(|e| format!("open out: {e}"))?;
    let mut b = std::fs::File::open(new_path).map_err(|e| format!("open new: {e}"))?;
    let mut buf_a = vec![0u8; 1 << 20];
    let mut buf_b = vec![0u8; 1 << 20];
    loop {
        let na = a.read(&mut buf_a).map_err(|e| e.to_string())?;
        let nb = b.read(&mut buf_b).map_err(|e| e.to_string())?;
        if na != nb || buf_a[..na] != buf_b[..nb] {
            return Err("patched image differs from target after applying spans".into());
        }
        if na == 0 {
            break;
        }
    }
    let mut hasher = Sha256::new();
    let mut f = std::fs::File::open(new_path).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((spans, written, hex(&hasher.finalize())))
}

/// Plan an update from `base_dir` (may be empty / missing) to `new_dir`.
pub fn plan_dirs(
    base_dir: &Path,
    new_dir: &Path,
    block_size: u64,
    throughput_mib_s: f64,
    only: Option<&[String]>,
) -> Result<TwinPlan, String> {
    let bs = validate_block_size(block_size)?;
    let mut names: Vec<(String, std::path::PathBuf)> = Vec::new();
    let rd = std::fs::read_dir(new_dir)
        .map_err(|e| format!("read new dir {}: {e}", new_dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("read new dir entry: {e}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || name.ends_with(".resume") {
            continue;
        }
        if let Some(filter) = only
            && !filter.iter().any(|f| f.eq_ignore_ascii_case(&name))
        {
            continue;
        }
        names.push((name, path));
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));
    if names.is_empty() {
        return Err(format!(
            "no partition images found in {}",
            new_dir.display()
        ));
    }

    use rayon::prelude::*;
    // Partitions are independent; diff them in parallel on the CPU pool while
    // keeping the sorted directory order (rayon's indexed collect preserves it).
    let partitions: Vec<PartitionPlan> = names
        .into_par_iter()
        .map(|(name, new_path)| -> Result<PartitionPlan, String> {
            let old_path = base_dir.join(&name);
            let old_file = old_path.exists().then_some(old_path.as_path());
            let diff = diff_files(old_file, &new_path, bs)?;
            let (risk_level, risk_notes) = classify_risk(&name);
            let mut p_warnings = risk_notes;
            if old_file.is_none() {
                p_warnings.push("no base image: full write required".into());
            }
            if diff.old_size != diff.new_size && old_file.is_some() {
                p_warnings.push(format!(
                    "size changes {} -> {} bytes (tail or shrink cannot be applied incrementally)",
                    diff.old_size, diff.new_size
                ));
            }
            let action = if diff.spans.is_empty() {
                "skip"
            } else if old_file.is_none() {
                "full"
            } else {
                "incremental"
            };
            let mut changed_blocks = 0u64;
            for span in &diff.spans {
                changed_blocks += span.length.div_ceil(bs as u64);
            }
            Ok(PartitionPlan {
                name,
                action,
                old_size: diff.old_size,
                new_size: diff.new_size,
                changed_bytes: diff.changed_bytes,
                changed_blocks,
                total_blocks: diff.total_blocks,
                spans: diff.spans,
                sha256: diff.sha256,
                risk: risk_level,
                requires_confirmation: action != "skip",
                warnings: p_warnings,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let total_changed: u64 = partitions.iter().map(|p| p.changed_bytes).sum();
    let mut warnings = Vec::new();

    if partitions.iter().all(|p| p.action == "skip") {
        warnings.push("target is identical to the base: nothing to flash".into());
    }
    let seconds = if throughput_mib_s <= 0.0 {
        0.0
    } else {
        total_changed as f64 / (throughput_mib_s * 1024.0 * 1024.0)
    };
    Ok(TwinPlan {
        block_size: bs as u64,
        throughput_mib_s,
        partitions,
        total_changed_bytes: total_changed,
        estimated_seconds: seconds,
        warnings,
    })
}

/// Apply only the changed blocks from `new` onto a copy of `base` (or an empty
/// buffer when `base` is missing), returning the patched image.
#[allow(dead_code)]
pub fn apply_spans(base: &[u8], new: &[u8], block_size: usize) -> Result<(Vec<u8>, u64), String> {
    if new.len() < base.len() {
        return Err(format!(
            "incremental apply cannot shrink the image ({} -> {})",
            base.len(),
            new.len()
        ));
    }
    let (spans, _) = diff_spans(base, new, block_size.max(1));
    let mut out = base.to_vec();
    if out.len() < new.len() {
        out.resize(new.len(), 0);
    }
    for span in &spans {
        let start = span.offset as usize;
        let end = start + span.length as usize;
        out[start..end].copy_from_slice(&new[start..end]);
    }
    // Verify the patched result equals the target byte for byte.
    if out != new {
        return Err("patched image differs from target after applying spans".into());
    }
    let written: u64 = spans.iter().map(|s| s.length).sum();
    Ok((out, written))
}

#[cfg(test)]
mod tests;
