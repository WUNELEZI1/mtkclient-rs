//! Unit tests for digital-twin planning and streaming diff/apply.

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
#[test]
fn streaming_diff_and_apply_match_in_memory_results() {
    let dir = tmp("stream");
    let base_path = dir.join("base.img");
    let new_path = dir.join("new.img");
    let out_path = dir.join("out.img");
    let old: Vec<u8> = (0..10000).map(|i| (i % 241) as u8).collect();
    let mut new = old.clone();
    new[1024..2048].fill(9);
    new[6000..6001].fill(7);
    new.extend_from_slice(&[1, 2, 3]);
    std::fs::write(&base_path, &old).unwrap();
    std::fs::write(&new_path, &new).unwrap();
    let diff = diff_files(Some(&base_path), &new_path, 512).unwrap();
    let (spans, changed, blocks, sha) = (
        diff.spans.clone(),
        diff.changed_bytes,
        diff.total_blocks,
        diff.sha256.clone(),
    );
    assert_eq!(diff.old_size, old.len() as u64);
    assert_eq!(diff.new_size, new.len() as u64);
    assert_eq!(blocks, new.len().div_ceil(512) as u64);
    let expected_changed: u64 = spans.iter().map(|s| s.length).sum();
    assert_eq!(changed, expected_changed);
    assert!(changed >= 1024 + 1 + 3);
    assert_eq!(sha.len(), 64);

    let (sp, written, sha2) = apply_files(Some(&base_path), &new_path, &out_path, 512).unwrap();
    assert_eq!(sp, spans);
    assert_eq!(written, changed);
    assert_eq!(sha2, sha);
    assert_eq!(std::fs::read(&out_path).unwrap(), new);

    let (_, full_written, _) = apply_files(None, &new_path, &dir.join("full.img"), 512).unwrap();
    assert_eq!(full_written, new.len() as u64);
    assert_eq!(std::fs::read(dir.join("full.img")).unwrap(), new);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn block_size_is_bounded() {
    assert!(validate_block_size(512).is_ok());
    assert!(validate_block_size(64 * 1024).is_ok());
    assert!(validate_block_size(0).is_err());
    assert!(validate_block_size(511).is_err());
    assert!(validate_block_size(MAX_BLOCK_SIZE + 1).is_err());
}

#[test]
fn streaming_diff_matches_in_memory_across_off_by_one_sizes() {
    let dir = tmp("prop");
    let mut seed = 0x1234_5678_9ABC_DEF0u64;
    let mut next = || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as usize
    };
    for size in [0usize, 1, 511, 512, 513, 1023, 1024, 4097, 10000] {
        let old: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut new = old.clone();
        // Flip random bytes and occasionally grow/shrink by a few bytes.
        for _ in 0..4 {
            if !new.is_empty() {
                let pos = next() % new.len();
                new[pos] ^= 0x5A;
            }
        }
        if size % 3 == 0 {
            new.extend_from_slice(&[1, 2, 3]);
        }
        let base_p = dir.join(format!("b_{size}.bin"));
        let new_p = dir.join(format!("n_{size}.bin"));
        let out_p = dir.join(format!("o_{size}.bin"));
        std::fs::write(&base_p, &old).unwrap();
        std::fs::write(&new_p, &new).unwrap();
        let (mem_spans, mem_changed) = diff_spans(&old, &new, 512);
        let diff = diff_files(Some(&base_p), &new_p, 512).unwrap();
        assert_eq!(diff.spans, mem_spans, "spans size={size}");
        assert_eq!(diff.changed_bytes, mem_changed, "bytes size={size}");
        assert_eq!(diff.old_size, old.len() as u64);
        assert_eq!(diff.new_size, new.len() as u64);
        let (_, _, sha) = apply_files(Some(&base_p), &new_p, &out_p, 512).unwrap();
        assert_eq!(std::fs::read(&out_p).unwrap(), new);
        assert_eq!(sha.len(), 64);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
