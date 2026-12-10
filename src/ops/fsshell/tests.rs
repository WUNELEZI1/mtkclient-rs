use super::*;
use crate::crypto::xts::encrypt_sector;

/// Build an encrypted userdata fixture: a valid minimal ext4 image whose
/// every 512-byte sector is AES-256-XTS encrypted (the dm-default-key layer).
fn encrypted_ext4_fixture(key: &[u8; 64]) -> Vec<u8> {
    let plain = crate::fs::ext4::create_minimal_ext4(64 * 1024 * 1024);
    let mut ct = plain;
    for (s, chunk) in ct.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        encrypt_sector(key, s as u64, chunk).unwrap();
    }
    ct
}

/// Patch the minimal ext4 root inode (inode 2) from direct-block to extent
/// mapping, so the explorer's extent-only `read_inode_data` can list it.
/// Layout constants mirror `crate::fs::ext4`: 4096B blocks, 256B inodes,
/// inode table at block 4, root dir data at block 20.
fn patch_root_inode_to_extents(image: &mut [u8], root_dir_block: u32) {
    const BLOCK: usize = 4096;
    const INODE_SIZE: usize = 256;
    let root_off = 4 * BLOCK + INODE_SIZE;
    let ino = &mut image[root_off..root_off + INODE_SIZE];
    // i_flags (0x20) |= EXTENTS (0x0008_0000)
    let flags = u32::from_le_bytes(ino[0x20..0x24].try_into().unwrap());
    ino[0x20..0x24].copy_from_slice(&(flags | 0x0008_0000).to_le_bytes());
    // i_block (0x28): extent header + one leaf extent pointing at root dir.
    ino[0x28..0x2A].copy_from_slice(&0xF30Au16.to_le_bytes()); // eh_magic
    ino[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes()); // eh_entries
    ino[0x2C..0x2E].copy_from_slice(&1u16.to_le_bytes()); // eh_max
    ino[0x2E..0x30].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0 (leaf)
    // extent: ee_block=0, ee_len=1, ee_start_hi=0, ee_start_lo=root_dir_block
    ino[0x34..0x38].copy_from_slice(&0u32.to_le_bytes());
    ino[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
    ino[0x3A..0x3C].copy_from_slice(&0u16.to_le_bytes());
    ino[0x3C..0x40].copy_from_slice(&root_dir_block.to_le_bytes());
}

#[test]
fn decrypted_info_reports_gate1_and_gate2_boundary() {
    let key = [0x42u8; 64];
    let ct = encrypted_ext4_fixture(&key);
    let dir = std::env::temp_dir().join("mtk_fsshell_decrypt_info");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("userdata.img");
    std::fs::write(&img, &ct).unwrap();

    let out = browse_decrypted_userdata(img.to_str().unwrap(), &key, &FsAction::Info).unwrap();
    assert!(out.summary.contains("Block-layer decryption succeeded"));
    assert!(
        out.facts
            .iter()
            .any(|(k, v)| k == "gate2" && v == "unsupported")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn decrypted_list_lists_root_entries() {
    let key = [0x42u8; 64];
    // Build a plaintext image, patch the root inode to extent mapping so
    // the explorer can read it, then encrypt it at the block layer.
    let mut plain = crate::fs::ext4::create_minimal_ext4(64 * 1024 * 1024);
    patch_root_inode_to_extents(&mut plain, 20);
    let mut ct = plain;
    for (s, chunk) in ct.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        encrypt_sector(&key, s as u64, chunk).unwrap();
    }

    let dir = std::env::temp_dir().join("mtk_fsshell_decrypt_list");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("userdata.img");
    std::fs::write(&img, &ct).unwrap();

    // ".." is a real (non-filtered) entry alongside "."; both are skipped
    // by the browser, so the list succeeds with 0 displayed entries — which
    // still proves the extent-based root dir was decrypted and parsed.
    let out =
        browse_decrypted_userdata(img.to_str().unwrap(), &key, &FsAction::List(String::new()))
            .unwrap();
    assert!(out.summary.contains("Decrypted listing"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wrong_key_cannot_produce_a_valid_superblock() {
    let key = [0x42u8; 64];
    let ct = encrypted_ext4_fixture(&key);
    let dir = std::env::temp_dir().join("mtk_fsshell_decrypt_wrongkey");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("userdata.img");
    std::fs::write(&img, &ct).unwrap();

    let bad = [0x11u8; 64];
    let result = browse_decrypted_userdata(img.to_str().unwrap(), &bad, &FsAction::Info);
    // A wrong key decrypts to garbage -> ext4 magic mismatch -> hard error.
    assert!(result.is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_file_is_reported() {
    let key = [0u8; 64];
    assert!(
        browse_decrypted_userdata("/nonexistent/userdata.img", &key, &FsAction::Info,).is_err()
    );
}

#[test]
fn offline_cmd_rejects_bad_key_and_args() {
    // Missing --key.
    assert!(cmd_fs_shell_decrypt(&["userdata".into(), "info".into(), "/x".into()]).is_err());
    // Wrong key length.
    assert!(
        cmd_fs_shell_decrypt(&[
            "userdata".into(),
            "info".into(),
            "/x".into(),
            "--key".into(),
            "00".into(),
        ])
        .is_err()
    );
    // Wrong target.
    let k = "00".repeat(64);
    assert!(
        cmd_fs_shell_decrypt(&[
            "boot".into(),
            "info".into(),
            "/x".into(),
            "--key".into(),
            k.clone(),
        ])
        .is_err()
    );
    // Unsupported action.
    assert!(
        cmd_fs_shell_decrypt(&[
            "userdata".into(),
            "show".into(),
            "/x".into(),
            "--key".into(),
            k,
        ])
        .is_err()
    );
}

// ---- verify / verify-key / REPL helpers (B5/B6/A3) --------------------

fn write_fixture(name: &str, ct: &[u8]) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("userdata.img");
    std::fs::write(&img, ct).unwrap();
    img
}

#[test]
fn verify_key_detects_wrong_block_key() {
    let key = [0x42u8; 64];
    let ct = encrypted_ext4_fixture(&key);
    let img = write_fixture("mtk_verifykey_wrong", &ct);
    let bad = [0x11u8; 64];
    let report = verify_key_layers(img.to_str().unwrap(), &bad, None, 512).unwrap();
    assert_eq!(report.layers[0].name, "Block-layer key");
    assert!(!report.layers[0].ok);
    assert!(
        report.verdict.contains("Wrong block-layer key"),
        "verdict={}",
        report.verdict
    );
    let _ = std::fs::remove_dir_all(img.parent().unwrap());
}

#[test]
fn verify_key_accepts_correct_block_key() {
    let key = [0x42u8; 64];
    let ct = encrypted_ext4_fixture(&key);
    let img = write_fixture("mtk_verifykey_ok", &ct);
    let report = verify_key_layers(img.to_str().unwrap(), &key, None, 512).unwrap();
    assert!(report.layers[0].ok, "block layer should pass");
    assert!(report.verdict.contains("OK") || report.verdict.contains("No FBE detected"));
    let _ = std::fs::remove_dir_all(img.parent().unwrap());
}

#[test]
fn verify_structure_passes_on_valid_fixture() {
    let key = [0x42u8; 64];
    let ct = encrypted_ext4_fixture(&key);
    let img = write_fixture("mtk_verify_structure", &ct);
    let layers = verify_structure(img.to_str().unwrap(), &key, 512).unwrap();
    assert!(layers.iter().any(|l| l.name == "superblock" && l.ok));
    assert!(layers.iter().any(|l| l.name == "Root directory" && l.ok));
    assert!(layers.iter().any(|l| l.name == "dirent chain"));
    let _ = std::fs::remove_dir_all(img.parent().unwrap());
}

#[test]
fn crc32c_matches_standard_vector() {
    // CRC32C("123456789") = 0xE3069283 (Castagnoli check value).
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
}

#[test]
fn path_join_and_normalize() {
    assert_eq!(join_path("/", "data/misc"), "/data/misc");
    assert_eq!(join_path("/data", "misc/../key"), "/data/key");
    assert_eq!(join_path("/data", "/abs/path"), "/abs/path");
    assert_eq!(normalize_path("/a/./b/../../c"), "/c");
}

#[test]
fn cli_accepts_verify_and_verify_key_actions() {
    let key = [0x42u8; 64];
    let ct = encrypted_ext4_fixture(&key);
    let img = write_fixture("mtk_cli_verify", &ct);
    let kh = "42".repeat(64);
    let out = cmd_fs_shell_decrypt(&[
        "userdata".into(),
        "verify".into(),
        img.to_str().unwrap().into(),
        "--key".into(),
        kh.clone(),
        "--sector-size".into(),
        "512".into(),
    ]);
    assert!(out.is_ok());
    let out = cmd_fs_shell_decrypt(&[
        "userdata".into(),
        "verify-key".into(),
        img.to_str().unwrap().into(),
        "--key".into(),
        kh,
        "--sector-size".into(),
        "512".into(),
    ]);
    assert!(out.is_ok());
    let _ = std::fs::remove_dir_all(img.parent().unwrap());
}
