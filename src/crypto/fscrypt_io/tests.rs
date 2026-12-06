use super::*;
use crate::crypto::cts::encrypt_cts;
use crate::crypto::fscrypt::{derive_contents_key, derive_filename_key};
use crate::crypto::fscrypt_policy::POLICY_V2_LEN;
use crate::crypto::xts::encrypt_xts;

const MASTER: [u8; MASTER_KEY_LEN] = [0x42u8; MASTER_KEY_LEN];
const UUID: [u8; 16] = [0u8; 16];

fn policy(flags: u8) -> FscryptPolicy {
    let mut v = vec![2u8, 1, 4, flags, 12, 0, 0, 0];
    v.extend_from_slice(&[0u8; 16]);
    v.extend_from_slice(&[0x33u8; 16]);
    assert_eq!(v.len(), POLICY_V2_LEN);
    crate::crypto::fscrypt_policy::parse_policy(&v).unwrap()
}

#[test]
fn selects_master_key_by_identifier() {
    let p = policy(0);
    let id = key_identifier(&MASTER).unwrap();
    let mut p2 = p.clone();
    p2.identifier = id;
    let wrong = [0x77u8; MASTER_KEY_LEN];
    let cands = [
        MasterKeyCandidate {
            label: "wrong",
            key: &wrong,
        },
        MasterKeyCandidate {
            label: "right",
            key: &MASTER,
        },
    ];
    let sel = select_master_key(&p2, &cands).unwrap();
    assert_eq!(sel.label, "right");
}

#[test]
fn identifier_mismatch_is_hard_error() {
    let p = policy(0); // identifier all zero, MASTER won't match
    let cands = [MasterKeyCandidate {
        label: "m",
        key: &MASTER,
    }];
    assert!(matches!(
        select_master_key(&p, &cands),
        Err(FsError::AuthFailure { .. })
    ));
}

#[test]
fn empty_candidates_rejected() {
    assert!(select_master_key(&policy(0), &[]).is_err());
}

#[test]
fn content_iv_normal_is_lblk_le64() {
    let iv = content_iv(&policy(0), 5, 0x1234, 0).unwrap();
    assert_eq!(&iv[..8], &0x1234u64.to_le_bytes());
    assert_eq!(&iv[8..], &[0u8; 8]);
}

#[test]
fn content_iv_ino_lblk_64_packs_inode() {
    let iv = content_iv(&policy(FLAG_IV_INO_LBLK_64), 7, 0x1234, 0).unwrap();
    let expected = (0x1234u64 | (7u64 << 32)).to_le_bytes();
    assert_eq!(&iv[..8], &expected);
}

#[test]
fn filename_iv_normal_is_zero() {
    assert_eq!(filename_iv(&policy(0), 9, 0).unwrap(), [0u8; 16]);
}

#[test]
fn filename_iv_ino_lblk_64() {
    let iv = filename_iv(&policy(FLAG_IV_INO_LBLK_64), 9, 0).unwrap();
    assert_eq!(&iv[..8], &(9u64 << 32).to_le_bytes());
}

#[test]
fn filename_roundtrip_with_padding() {
    let p = policy(0x02); // pad 16
    let fk = derive_filename_key(&MASTER, &p.nonce).unwrap();
    let iv = filename_iv(&p, 2, 0).unwrap();
    let plaintext = b"lost+found";
    // fscrypt pads plaintext to olen = round_up(max(len,16), pad) = 16, NUL-filled.
    let mut padded = vec![0u8; 16];
    padded[..plaintext.len()].copy_from_slice(plaintext);
    let ct = encrypt_cts(&fk, &iv, &padded).unwrap();
    let dec = decrypt_filename(&p, &MASTER, &UUID, 2, &ct).unwrap();
    assert_eq!(dec, plaintext);
}

#[test]
fn filename_roundtrip_ino_lblk_64() {
    // IV_INO_LBLK_64 uses a per-mode key (context 4, info=mode||uuid),
    // NOT the per-file key. Encrypt with the same key the decryptor uses.
    let p = policy(FLAG_IV_INO_LBLK_64 | 0x02);
    let fk = derive_mode_key(
        &MASTER,
        crate::crypto::fscrypt::context::IV_INO_LBLK_64_KEY,
        MODE_AES_256_CTS,
        &UUID,
        true,
        PER_FILE_KEY_LEN,
    )
    .unwrap();
    let iv = filename_iv(&p, 12, 0).unwrap();
    let mut padded = vec![0u8; 16];
    padded[..3].copy_from_slice(b"abc");
    let ct = encrypt_cts(&fk, &iv, &padded).unwrap();
    assert_eq!(
        decrypt_filename(&p, &MASTER, &UUID, 12, &ct).unwrap(),
        b"abc"
    );
}

#[test]
fn filename_and_content_roundtrip_ino_lblk_32() {
    // IV_INO_LBLK_32: per-mode key (context 6) + SipHash inode in IV.
    let p = policy(FLAG_IV_INO_LBLK_32 | 0x02);
    let ino = 77u64;
    let hashed = inode_hash_for(&p, &MASTER, ino).unwrap();
    // filename: per-mode CTS key + IV = LE64(hashed_ino)
    let fk = derive_mode_key(
        &MASTER,
        crate::crypto::fscrypt::context::IV_INO_LBLK_32_KEY,
        MODE_AES_256_CTS,
        &UUID,
        true,
        PER_FILE_KEY_LEN,
    )
    .unwrap();
    let fiv = filename_iv(&p, ino, hashed).unwrap();
    assert_eq!(&fiv[..8], &(hashed as u64).to_le_bytes());
    let mut padded = vec![0u8; 16];
    padded[..3].copy_from_slice(b"abc");
    let ct = encrypt_cts(&fk, &fiv, &padded).unwrap();
    assert_eq!(
        decrypt_filename(&p, &MASTER, &UUID, ino, &ct).unwrap(),
        b"abc"
    );

    // content: per-mode XTS key + IV = LE64((hashed_ino + lblk) mod 2^32)
    let ck: [u8; CONTENTS_KEY_LEN] = derive_mode_key(
        &MASTER,
        crate::crypto::fscrypt::context::IV_INO_LBLK_32_KEY,
        MODE_AES_256_XTS,
        &UUID,
        true,
        CONTENTS_KEY_LEN,
    )
    .unwrap()
    .try_into()
    .unwrap();
    let lblk = 5u64;
    let civ = content_iv(&p, ino, lblk, hashed).unwrap();
    let expected = (hashed as u64).wrapping_add(lblk) as u32 as u64;
    assert_eq!(&civ[..8], &expected.to_le_bytes());
    let plain: Vec<u8> = (0..4096u16).map(|i| (i % 131) as u8).collect();
    let mut block = plain.clone();
    crate::crypto::xts::encrypt_xts(&ck, &civ, &mut block).unwrap();
    decrypt_content_block(&p, &MASTER, &UUID, ino, lblk, &mut block).unwrap();
    assert_eq!(block, plain);
}

#[test]
fn wrong_master_key_filename_is_rejected() {
    let p = policy(0x02);
    let fk = derive_filename_key(&MASTER, &p.nonce).unwrap();
    let mut padded = vec![0u8; 16];
    padded[..4].copy_from_slice(b"data");
    let ct = encrypt_cts(&fk, &[0u8; 16], &padded).unwrap();
    let wrong = [0x99u8; MASTER_KEY_LEN];
    // Wrong key -> decrypted bytes won't be clean NUL-padded printable; may
    // still succeed, so just assert it's not the original (never fabricate).
    if let Ok(dec) = decrypt_filename(&p, &wrong, &UUID, 2, &ct) {
        assert_ne!(dec, b"data");
    }
}

#[test]
fn content_block_roundtrip() {
    let p = policy(0);
    let ck: [u8; CONTENTS_KEY_LEN] = derive_contents_key(&MASTER, &p.nonce).unwrap();
    let iv = content_iv(&p, 3, 0, 0).unwrap();
    let plain: Vec<u8> = (0..4096u16).map(|i| (i % 251) as u8).collect();
    let mut block = plain.clone();
    encrypt_xts(&ck, &iv, &mut block).unwrap();
    decrypt_content_block(&p, &MASTER, &UUID, 3, 0, &mut block).unwrap();
    assert_eq!(block, plain);
}

#[test]
fn content_block_size_must_match_data_unit() {
    let p = policy(0);
    let mut block = vec![0u8; 512]; // wrong: policy data unit is 4096
    assert!(matches!(
        decrypt_content_block(&p, &MASTER, &UUID, 3, 0, &mut block),
        Err(FsError::LengthMismatch { .. })
    ));
}

#[test]
fn unsupported_policy_is_rejected() {
    let mut p = policy(0);
    p.flags = 0x04; // DIRECT_KEY
    assert!(content_iv(&p, 1, 0, 0).is_err());
    assert!(decrypt_filename(&p, &MASTER, &UUID, 1, &[0u8; 16]).is_err());
}

/// Full gate-2 call chain, in the same order `fs_shell userdata` uses:
/// policy → identifier match → filename decrypt → content decrypt.
#[test]
fn full_gate2_chain_decrypts_name_and_content() {
    // Build a real v2 policy whose identifier matches MASTER.
    let mut p = policy(0x02); // PAD_16
    p.identifier = key_identifier(&MASTER).unwrap();

    // Simulate a directory listing: candidate keys, select by identifier.
    let decoy = [0x77u8; MASTER_KEY_LEN];
    let cands = [
        MasterKeyCandidate {
            label: "decoy",
            key: &decoy,
        },
        MasterKeyCandidate {
            label: "de:0",
            key: &MASTER,
        },
    ];
    let sel = select_master_key(&p, &cands).unwrap();
    assert_eq!(sel.label, "de:0");

    // Encrypt a filename the way fscrypt would (pad to 16, CTS).
    let fk = derive_filename_key(sel.key, &p.nonce).unwrap();
    let fiv = filename_iv(&p, 2, 0).unwrap();
    let mut name_padded = vec![0u8; 16];
    name_padded[..10].copy_from_slice(b"secret.txt");
    let name_ct = encrypt_cts(&fk, &fiv, &name_padded).unwrap();
    let name_plain = decrypt_filename(&p, sel.key, &UUID, 2, &name_ct).unwrap();
    assert_eq!(name_plain, b"secret.txt");

    // Encrypt one 4096-byte content data unit the way fscrypt would.
    let ck: [u8; CONTENTS_KEY_LEN] = derive_contents_key(sel.key, &p.nonce).unwrap();
    let civ = content_iv(&p, 11, 0, 0).unwrap();
    let content_plain: Vec<u8> = (0..4096u16).map(|i| (i % 97) as u8).collect();
    let mut content_ct = content_plain.clone();
    encrypt_xts(&ck, &civ, &mut content_ct).unwrap();
    decrypt_content_block(&p, sel.key, &UUID, 11, 0, &mut content_ct).unwrap();
    assert_eq!(content_ct, content_plain);
}
