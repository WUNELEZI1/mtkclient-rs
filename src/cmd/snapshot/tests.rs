//! Unit tests for snapshot bundles (moved out to keep the module under 500 lines).

use super::*;
use manifest::load_bundle;

#[test]
fn manifest_round_trip() {
    let m = Manifest {
        name: "boot.img".into(),
        size: 4096,
        sha256: "ab".repeat(32),
        block_size: 512,
        base_sha256: Some("cd".repeat(32)),
        chunks: vec![Chunk {
            offset: 512,
            length: 512,
            sha256: "ef".repeat(32),
        }],
    };
    let text = render_manifest(&m);
    let back = parse_manifest(&text).unwrap();
    assert_eq!(back.name, m.name);
    assert_eq!(back.size, m.size);
    assert_eq!(back.base_sha256, m.base_sha256);
    assert_eq!(back.chunks.len(), 1);
    assert_eq!(back.chunks[0].offset, 512);
    assert!(parse_manifest("BAD\n").is_err());
}

#[test]
fn delta_bundle_restore_and_tamper_detection() {
    let dir = std::env::temp_dir().join(format!("mtk_snap_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let base_path = dir.join("base.img");
    let new_path = dir.join("new.img");
    let bundle = dir.join("bundle");
    let restored = dir.join("restored.img");
    let old: Vec<u8> = (0..4096).map(|i| (i % 97) as u8).collect();
    let mut new = old.clone();
    new[1024..1536].fill(0x5A);
    std::fs::write(&base_path, &old).unwrap();
    std::fs::write(&new_path, &new).unwrap();
    let args: Vec<String> = vec![
        "create".into(),
        new_path.to_string_lossy().to_string(),
        "--out".into(),
        bundle.to_string_lossy().to_string(),
        "--base".into(),
        base_path.to_string_lossy().to_string(),
        "--block-size".into(),
        "512".into(),
    ];
    create(&args, &positionals(&args), OutputFormat::Text).unwrap();
    let (m, data) = load_bundle(&bundle).unwrap();
    assert_eq!(m.chunks.len(), 1);
    assert_eq!(data.len(), 512);
    let vargs = vec![
        "verify".into(),
        bundle.to_string_lossy().to_string(),
        "--base".into(),
        base_path.to_string_lossy().to_string(),
    ];
    verify(&vargs, &positionals(&vargs), OutputFormat::Text).unwrap();
    let rargs = vec![
        "restore".into(),
        bundle.to_string_lossy().to_string(),
        "--base".into(),
        base_path.to_string_lossy().to_string(),
        "--out".into(),
        restored.to_string_lossy().to_string(),
    ];
    restore(&rargs, &positionals(&rargs), OutputFormat::Text).unwrap();
    assert_eq!(std::fs::read(&restored).unwrap(), new);

    // Tampered data.bin must fail verification.
    let mut bad = std::fs::read(bundle.join("data.bin")).unwrap();
    bad[0] ^= 1;
    std::fs::write(bundle.join("data.bin"), &bad).unwrap();
    assert!(verify_data_chunks(&m, &bundle.join("data.bin")).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn full_snapshot_and_growing_delta_bundle_round_trip() {
    let dir = std::env::temp_dir().join(format!("mtk_snap_full_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let new_path = dir.join("img.bin");
    let new: Vec<u8> = (0..5000).map(|i| (i % 13) as u8).collect();
    std::fs::write(&new_path, &new).unwrap();
    let bundle = dir.join("b_full");
    let args: Vec<String> = vec![
        "create".into(),
        new_path.to_string_lossy().to_string(),
        "--out".into(),
        bundle.to_string_lossy().to_string(),
    ];
    create(&args, &positionals(&args), OutputFormat::Text).unwrap();
    let (m, _) = load_bundle(&bundle).unwrap();
    assert!(m.base_sha256.is_none());
    let out = dir.join("out.bin");
    reconstruct_to_file(&m, &bundle, None, &out).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), new);

    // Base shorter than the new image -> delta chunks cover the tail.
    let base_path = dir.join("base.bin");
    std::fs::write(&base_path, &new[..3000]).unwrap();
    let bundle2 = dir.join("b_delta");
    let args2: Vec<String> = vec![
        "create".into(),
        new_path.to_string_lossy().to_string(),
        "--out".into(),
        bundle2.to_string_lossy().to_string(),
        "--base".into(),
        base_path.to_string_lossy().to_string(),
        "--block-size".into(),
        "1024".into(),
    ];
    create(&args2, &positionals(&args2), OutputFormat::Text).unwrap();
    let (m2, _) = load_bundle(&bundle2).unwrap();
    assert!(m2.base_sha256.is_some());
    assert!(!m2.chunks.is_empty());
    let out2 = dir.join("out2.bin");
    reconstruct_to_file(&m2, &bundle2, Some(&base_path), &out2).unwrap();
    assert_eq!(std::fs::read(&out2).unwrap(), new);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn identical_base_yields_empty_delta_and_wrong_base_is_rejected() {
    let dir = std::env::temp_dir().join(format!("mtk_snap_same_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("img.bin");
    let data = vec![0x5Au8; 4096];
    std::fs::write(&img, &data).unwrap();
    let bundle = dir.join("b");
    let args: Vec<String> = vec![
        "create".into(),
        img.to_string_lossy().to_string(),
        "--out".into(),
        bundle.to_string_lossy().to_string(),
        "--base".into(),
        img.to_string_lossy().to_string(),
    ];
    create(&args, &positionals(&args), OutputFormat::Text).unwrap();
    let (m, raw) = load_bundle(&bundle).unwrap();
    assert_eq!(m.chunks.len(), 0);
    assert!(raw.is_empty());
    let out = dir.join("out.bin");
    reconstruct_to_file(&m, &bundle, Some(&img), &out).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), data);

    // A different base must be rejected by hash verification.
    let other = dir.join("other.bin");
    std::fs::write(&other, vec![0u8; 4096]).unwrap();
    assert!(reconstruct_to_file(&m, &bundle, Some(&other), &dir.join("bad.bin")).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

// The snapshot manifest parser is a pure byte-level parser fed from disk; it
// must never panic on truncated or mutated input (fail with an error instead).
#[test]
fn manifest_parser_survives_mutations() {
    let valid = "MTKSNAP1\nname=boot.img\nsize=4096\nsha256=".to_string()
        + &"ab".repeat(32)
        + "\nblock_size=512\nbase=none\nchunks=1\nchunk 0 512 512 ";
    let valid = valid + &"cd".repeat(32) + "\n";
    let mut state = 0x1234_5678_9ABC_DEF1u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..3000 {
        let mut bytes = valid.as_bytes().to_vec();
        for _ in 0..1 + (next() % 3) {
            if bytes.is_empty() {
                break;
            }
            let i = (next() as usize) % bytes.len();
            match next() % 4 {
                0 => bytes[i] = (next() & 0xFF) as u8,
                1 => {
                    bytes.remove(i);
                }
                2 => bytes.insert(i, (next() & 0xFF) as u8),
                _ => bytes.truncate(i),
            }
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            // Panicking on any input is the only failure mode here.
            let _ = parse_manifest(text);
        }
    }
}
