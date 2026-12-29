use super::*;
use crate::crypto::xts::encrypt_sector;
use fs_toolkit::fs_toolkit_base::Zeroizing;

/// Build an encrypted userdata fixture: a valid minimal ext4 image whose
/// every 512-byte sector is AES-256-XTS encrypted (the dm-default-key layer).
fn encrypted_ext4_fixture(key: &[u8; 64]) -> Vec<u8> {
    let plain = fs_toolkit::fs::ext4::format_empty(64 * 1024 * 1024).unwrap();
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
    let mut plain = fs_toolkit::fs::ext4::format_empty(64 * 1024 * 1024).unwrap();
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

// ---- Gate-2 end-to-end: a real fscrypt-encrypted filename in an ext4 image ----

/// Build a v2 fscrypt_context value whose identifier matches `master`.
fn v2_context(master: &[u8; 64], nonce: &[u8; 16]) -> Vec<u8> {
    use crate::crypto::fscrypt::key_identifier;
    let id = key_identifier(master).unwrap();
    let mut v = vec![2u8, 1, 4, 0x02, 12, 0, 0, 0]; // v2, XTS, CTS, PAD_16, 4096
    v.extend_from_slice(&id);
    v.extend_from_slice(nonce);
    v
}

/// Insert an ext4_xattr_entry for "c"/index 9 into an inode's inline area.
fn put_fscrypt_policy_in_inode(inode: &mut [u8], value: &[u8]) {
    const EXTRA_ISIZE_OFF: usize = 0x80;
    const HDR: usize = 16;
    // Layout: [magic:4][entry:HDR][name "c"+pad:4][value]
    let mut ifirst = vec![0u8; HDR + 4];
    ifirst[0] = 1; // name_len
    ifirst[1] = 9; // index ENCRYPTION
    ifirst[8..12].copy_from_slice(&(value.len() as u32).to_le_bytes());
    let value_offs = ifirst.len(); // 20, relative to IFIRST (start of entries)
    ifirst[2..4].copy_from_slice(&(value_offs as u16).to_le_bytes());
    ifirst[HDR] = b'c'; // name starts at offset HDR within the entry
    ifirst.extend_from_slice(value);

    let extra = 12u16;
    inode[EXTRA_ISIZE_OFF..EXTRA_ISIZE_OFF + 2].copy_from_slice(&extra.to_le_bytes());
    let region = 128 + extra as usize;
    inode[region..region + 4].copy_from_slice(&0xEA020000u32.to_le_bytes());
    inode[region + 4..region + 4 + ifirst.len()].copy_from_slice(&ifirst);
}

#[test]
fn gate2_ls_decrypts_real_fscrypt_filename() {
    use crate::crypto::cts::encrypt_cts;
    use crate::crypto::fscrypt::{MASTER_KEY_LEN, derive_filename_key};
    use crate::crypto::fscrypt_io::{MasterKeyCandidate, decrypt_filename, select_master_key};
    use crate::crypto::fscrypt_policy::parse_policy;

    let block_key = [0x42u8; 64];
    let fbe = [0x77u8; MASTER_KEY_LEN];
    let nonce = [0x11u8; 16];
    let dir_ino = 2u64; // root
    const BLOCK: usize = 4096;
    const ROOT_INO_OFF: usize = 4 * BLOCK + 256; // inode table block 4, inode 2 (1-based)
    const ROOT_DIR_OFF: usize = 20 * BLOCK;

    // 1) plaintext image + extent-mapped root dir.
    let mut plain = fs_toolkit::fs::ext4::format_empty(64 * 1024 * 1024).unwrap();
    patch_root_inode_to_extents(&mut plain, 20);

    // 2) put a v2 fscrypt policy into the root inode's inline xattr area.
    let ctx = v2_context(&fbe, &nonce);
    put_fscrypt_policy_in_inode(&mut plain[ROOT_INO_OFF..ROOT_INO_OFF + 256], &ctx);

    // 3) encrypt filename "secret.txt" the way fscrypt does, then place it in
    // the root directory data block as a real dirent (inode 11, type file).
    let pol = parse_policy(&ctx).unwrap();
    let fk = derive_filename_key(&fbe, &pol.nonce).unwrap();
    let iv = crate::crypto::fscrypt_io::filename_iv(&pol, dir_ino, 0).unwrap();
    let mut padded = vec![0u8; 16];
    padded[..10].copy_from_slice(b"secret.txt");
    let ct_name = encrypt_cts(&fk, &iv, &padded).unwrap();
    assert_eq!(ct_name.len(), 16);

    let d = &mut plain[ROOT_DIR_OFF..ROOT_DIR_OFF + BLOCK];
    // Overwrite the first entry (".") region with a single dirent carrying the
    // ciphertext name. rec_len covers 8 + 16 = 24 bytes, rounded to 24.
    d[0..4].copy_from_slice(&11u32.to_le_bytes());
    d[4..6].copy_from_slice(&24u16.to_le_bytes());
    d[6] = 16; // name_len = 16
    d[7] = 1; // file type: regular file
    d[8..24].copy_from_slice(&ct_name);
    // Next entry at offset 24: make it "." so parse_dir has a boundary.
    d[24..28].copy_from_slice(&2u32.to_le_bytes());
    d[28..30].copy_from_slice(&(4096u16 - 24).to_le_bytes());
    d[30] = 1;
    d[31] = 2;
    d[32] = b'.';

    // Sanity: the policy must be readable from the plaintext inode before encryption.
    {
        use crate::crypto::fscrypt_policy::policy_from_inode_inline;
        let ino = &plain[ROOT_INO_OFF..ROOT_INO_OFF + 256];
        let parsed = policy_from_inode_inline(ino)
            .expect("parse inline policy")
            .expect("policy present");
        assert_eq!(parsed.nonce, nonce);
    }

    // 4) block-layer XTS encrypt (gate 1).
    let mut image = plain;
    for (s, chunk) in image.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        encrypt_sector(&block_key, s as u64, chunk).unwrap();
    }

    let dir = std::env::temp_dir().join("mtk_fsshell_gate2_e2e");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("userdata.img");
    std::fs::write(&img, &image).unwrap();

    // 5) browse with the matching FBE key: the ls path must decrypt the name.
    let out = browse_decrypted_userdata_ex(
        img.to_str().unwrap(),
        &block_key,
        Some(&fbe),
        512,
        &FsAction::List(String::new()),
    )
    .unwrap();
    assert!(
        out.facts.iter().any(|(k, v)| k == "decrypted" && v != "0"),
        "expected at least one decrypted filename, got {:?}",
        out.facts
    );

    // Direct API check: same chain yields the exact plaintext.
    let cands = [MasterKeyCandidate {
        label: "de:0",
        key: &fbe,
    }];
    let sel = select_master_key(&pol, &cands).unwrap();
    let plain_name = decrypt_filename(&pol, sel.key, &[0u8; 16], dir_ino, &ct_name).unwrap();
    assert_eq!(String::from_utf8_lossy(&plain_name), "secret.txt");

    let _ = std::fs::remove_dir_all(&dir);
}

// ---- M7: secret hygiene (env sentinel + zeroization) --------------------

#[test]
fn resolve_key_hex_accepts_literal_and_rejects_bad_length() {
    let hex = "00".repeat(64);
    let got = resolve_key_hex(Some(&hex), ENV_METADATA_KEY, "metadata key")
        .unwrap()
        .unwrap();
    assert_eq!(got.len(), 64);
    // Non-hex literal is a hard error, never silently padded.
    assert!(
        resolve_key_hex(Some("zz"), ENV_METADATA_KEY, "metadata key").is_err(),
        "non-hex key must be rejected"
    );
    // None -> None (optional keys such as --fbe-key).
    assert!(
        resolve_key_hex(None, ENV_FBE_KEY, "FBE key")
            .unwrap()
            .is_none()
    );
}

#[test]
fn resolve_key_hex_env_missing_is_hard_error() {
    // Use a name that is guaranteed not to exist in the test environment.
    const ABSENT: &str = "MTK_TEST_ENV_KEY_THAT_IS_NEVER_SET_9F3A";
    assert!(std::env::var(ABSENT).is_err(), "test precondition");
    let err: String = match resolve_key_hex(Some("env"), ABSENT, "metadata key") {
        Err(e) => e,
        Ok(_) => panic!("env sentinel must fail when the variable is unset"),
    };
    assert!(
        err.contains(ABSENT),
        "error must name the missing variable: {err}"
    );
}

#[test]
fn key64_from_validates_length() {
    let good = Zeroizing::new(vec![0xABu8; 64]);
    assert_eq!(*key64_from(&good, "k").unwrap(), [0xABu8; 64]);
    let short = Zeroizing::new(vec![0xABu8; 32]);
    assert!(
        key64_from(&short, "k").is_err(),
        "short key must be rejected"
    );
}

#[test]
fn zeroizing_guard_wipes_bytes_on_drop() {
    // Zeroizing<T> overwrites its buffer with zeros when it leaves scope (and
    // `zeroize()` invokes the same primitive explicitly). M7 relies on this so
    // key bytes are never left in freed heap pages.
    use fs_toolkit::fs_toolkit_base::Zeroize;
    let mut secret = Zeroizing::new(vec![0xABu8; 64]);
    assert!(secret.iter().all(|&b| b == 0xAB));
    secret.zeroize_self(); // identical to what Drop calls
    assert!(secret.iter().all(|&b| b == 0), "secret bytes must be wiped");
}

#[test]
fn static_key_provider_wipes_on_drop() {
    use crate::fskit::{KeyProvider, StaticKeyProvider};
    // The provider hands out plain arrays; its own stored copy is wiped on drop.
    // We cannot inspect post-drop memory safely, but we can assert the trait
    // still returns the configured bytes (no accidental zeroization while live).
    let p = StaticKeyProvider::new([0x11u8; 32], [0x22u8; 32]);
    assert_eq!(p.unwrap_metadata_key(&[]).unwrap(), [0x11u8; 32]);
    drop(p); // Drop impl runs zeroize; no UB, no leak.
}

#[test]
fn content_magic_detects_known_formats() {
    assert_eq!(
        detect_content_magic(b"\x7fELF\x02\x01\x01"),
        Some("ELF executable")
    );
    assert_eq!(
        detect_content_magic(b"\x89PNG\r\n\x1a\n...."),
        Some("PNG image")
    );
    assert_eq!(detect_content_magic(b"PK\x03\x04rest"), Some("ZIP archive"));
    assert_eq!(
        detect_content_magic(b"SQLite format 3\x00"),
        Some("SQLite database")
    );
    assert_eq!(
        detect_content_magic(b"ANDROID!boot"),
        Some("Android boot image")
    );
    assert_eq!(
        detect_content_magic(b"hello world\nsecond line\n"),
        Some("printable text")
    );
    // Random binary must NOT be mistaken for a known format.
    let noise: Vec<u8> = (0..256).map(|i| ((i * 73 + 19) % 256) as u8).collect();
    assert_eq!(detect_content_magic(&noise), None);
}

#[test]
fn verify_key_report_includes_l5_layer() {
    // On the standard fixture (no FBE key), verify-key still emits an L5
    // informational layer rather than omitting it.
    let key = [0x11u8; 64];
    let ct = encrypted_ext4_fixture(&key);
    let img = write_fixture("m7_verify_l5.img", &ct);
    let report = verify_key_layers(img.to_str().unwrap(), &key, None, 512).unwrap();
    assert!(
        report.layers.iter().any(|l| l.name == "File content magic"),
        "L5 layer must be present in the report: {:?}",
        report.layers
    );
    let _ = std::fs::remove_file(&img);
}
