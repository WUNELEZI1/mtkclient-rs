//! Offline digital-twin planning and incremental-flash diffing.
//!
//! Compares an existing device image directory (`--base`) with a target
//! firmware directory (`--new`) block by block, producing per-partition
//! changed byte spans, an estimated write time, disk-space accounting and a
//! risk classification. Pure file I/O + hashing; no device access.

use crate::crypto::hash::Sha256;
use std::path::Path;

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

/// Plan an update from `base_dir` (may be empty / missing) to `new_dir`.
pub fn plan_dirs(
    base_dir: &Path,
    new_dir: &Path,
    block_size: u64,
    throughput_mib_s: f64,
    only: Option<&[String]>,
) -> Result<TwinPlan, String> {
    let bs = block_size.max(512) as usize;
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

    let mut partitions = Vec::with_capacity(names.len());
    let mut total_changed = 0u64;
    let mut warnings = Vec::new();
    for (name, new_path) in names {
        let new =
            std::fs::read(&new_path).map_err(|e| format!("read {}: {e}", new_path.display()))?;
        let old_path = base_dir.join(&name);
        let old = if old_path.exists() {
            std::fs::read(&old_path).map_err(|e| format!("read {}: {e}", old_path.display()))?
        } else {
            Vec::new()
        };
        let (spans, changed_bytes) = diff_spans(&old, &new, bs);
        let (risk_level, risk_notes) = classify_risk(&name);
        let mut p_warnings = risk_notes;
        if old.is_empty() {
            p_warnings.push("no base image: full write required".into());
        }
        if old.len() != new.len() && !old.is_empty() {
            p_warnings.push(format!(
                "size changes {} -> {} bytes (tail or shrink cannot be applied incrementally)",
                old.len(),
                new.len()
            ));
        }
        let action = if spans.is_empty() {
            "skip"
        } else if old.is_empty() {
            "full"
        } else {
            "incremental"
        };
        total_changed += changed_bytes;
        let sha = hex(&Sha256::digest(&new));
        partitions.push(PartitionPlan {
            name,
            action,
            old_size: old.len() as u64,
            new_size: new.len() as u64,
            changed_bytes,
            changed_blocks: spans.len() as u64,
            total_blocks: new.len().div_ceil(bs) as u64,
            spans,
            sha256: sha,
            risk: risk_level,
            requires_confirmation: action != "skip",
            warnings: p_warnings,
        });
    }

    // Note: changed_blocks above is later corrected to block count by callers
    // that need it; spans remain the authoritative write list.
    for p in &mut partitions {
        let mut blocks = 0u64;
        for span in &p.spans {
            blocks += span.length.div_ceil(bs as u64);
        }
        p.changed_blocks = blocks;
    }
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
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("mtk_twin_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn diff_spans_merges_adjacent_changed_blocks() {
        let old = vec![0u8; 4096];
        let mut new = old.clone();
        new[512..1024].fill(1);
        new[1024..1536].fill(2);
        new[3072..3584].fill(3);
        let (spans, bytes) = diff_spans(&old, &new, 512);
        assert_eq!(bytes, 1536);
        assert_eq!(
            spans,
            vec![
                Span {
                    offset: 512,
                    length: 1024
                },
                Span {
                    offset: 3072,
                    length: 512
                }
            ]
        );
    }

    #[test]
    fn risk_classification_covers_critical_partitions() {
        assert_eq!(classify_risk("preloader").0, TwinRisk::Irreversible);
        assert_eq!(classify_risk("seccfg").0, TwinRisk::Irreversible);
        assert_eq!(classify_risk("boot_a").0, TwinRisk::High);
        assert!(
            classify_risk("userdata")
                .1
                .iter()
                .any(|w| w.contains("user data"))
        );
        assert_eq!(classify_risk("logo").0, TwinRisk::Safe);
    }

    #[test]
    fn plan_and_incremental_apply_round_trip() {
        let dir = tmp("plan");
        let base = dir.join("base");
        let new = dir.join("new");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&new).unwrap();
        let old_img: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        let mut new_img = old_img.clone();
        new_img[2048..3072].fill(0xAA);
        std::fs::write(base.join("boot_a.img"), &old_img).unwrap();
        std::fs::write(new.join("boot_a.img"), &new_img).unwrap();
        std::fs::write(new.join("logo.img"), vec![7u8; 1024]).unwrap();

        let plan = plan_dirs(&base, &new, 512, 25.0, None).unwrap();
        assert_eq!(plan.partitions.len(), 2);
        let boot = plan
            .partitions
            .iter()
            .find(|p| p.name == "boot_a.img")
            .unwrap();
        assert_eq!(boot.action, "incremental");
        assert_eq!(boot.changed_bytes, 1024);
        assert!(boot.requires_confirmation);
        let logo = plan
            .partitions
            .iter()
            .find(|p| p.name == "logo.img")
            .unwrap();
        assert_eq!(logo.action, "full");
        assert!(plan.estimated_seconds > 0.0);

        let (patched, written) = apply_spans(&old_img, &new_img, 512).unwrap();
        assert_eq!(patched, new_img);
        assert_eq!(written, 1024);
        // Applying without base materializes the whole target.
        let (full, written_full) = apply_spans(&[], &new_img, 512).unwrap();
        assert_eq!(full, new_img);
        assert_eq!(written_full, new_img.len() as u64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shrinking_image_is_rejected() {
        assert!(apply_spans(&[1u8; 1024], &[1u8; 512], 512).is_err());
    }
}
