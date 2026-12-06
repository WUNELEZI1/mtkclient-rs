use super::*;

// Real device blob (MT6768, Android 12), dumped via od.
const KM_HEX: &str = "704b4d626c6f62000020000000f7e3bd9e57b801b1d46dfab38def12be63297e0c6377dc55171f03f8c2b3793e00000000000000000000000000000c000000610000000200001020000000030000300001000001000020000000000100002001000000040000202000000006000020010000000800003080000000f701007001be02001000000000c1020030c0d40100c2020030a7160300bd020060c88549e725010000757aad1f520e123b";
const EK_HEX: &str = "c39f6463ee6c5f07a979cae488fcc9dd13f7310f0dcc639bb111c6ff7a8bc645b75ef6a2a481f71945bd77d33ebe21d58a3681486238b55523fdc9d9ac7c3440f25cfc1753d53315e5ca2ba7ec3c042605819062afddff27de8f3c7c";
const METADATA_KEY_HEX: &str = "f2da50c17c34828d2735b6b638798f9539a1782be97f017584fc5705f43e08c28b7423e4b35f569238690de02f172fc5ab68e59033dfb2403c085a091cef5516";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xf) as usize] as char);
    }
    s
}

#[test]
fn sha512_matches_standard_vector() {
    // SHA-512("abc") per FIPS 180-4.
    let d = sha512(b"abc");
    assert_eq!(
        hex_encode(&d),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
}

#[test]
fn real_blob_unwrap_matches_device_key() {
    let km = hex(KM_HEX);
    let ek = hex(EK_HEX);
    let wk = wrapping_key_from_blob(&km).unwrap();
    assert_eq!(
        hex_encode(&wk),
        "f7e3bd9e57b801b1d46dfab38def12be63297e0c6377dc55171f03f8c2b3793e"
    );
    let key = unwrap_key_blob(&wk, &ek).unwrap();
    assert_eq!(hex_encode(&key), METADATA_KEY_HEX);
}

#[test]
fn wrong_wrapping_key_fails_auth() {
    let ek = hex(EK_HEX);
    let mut wk = wrapping_key_from_blob(&hex(KM_HEX)).unwrap();
    wk[0] ^= 0xff;
    assert!(matches!(
        unwrap_key_blob(&wk, &ek),
        Err(FsError::AuthFailure { .. })
    ));
}

#[test]
fn short_blob_is_rejected_before_unwrap() {
    let wk = [0u8; 32];
    let short = [0u8; MIN_ENCRYPTED_KEY_LEN - 1];
    assert!(matches!(
        unwrap_key_blob(&wk, &short),
        Err(FsError::LengthMismatch { .. })
    ));
}

#[test]
fn hkdf_sha512_matches_oracle() {
    // Raw standard HKDF-SHA512 (salt=64*0, info=0x02, len=64) oracle.
    let master = hex(METADATA_KEY_HEX);
    let hk = Hkdf::<Sha512>::new(Some(&[0u8; 64]), &master);
    let mut out = [0u8; 64];
    hk.expand(&[2u8], &mut out).unwrap();
    assert_eq!(
        hex_encode(&out),
        "0697b16c2480da3a422ce6381275808f821aa1a6679e7ca139fa7d69e60c7eb7eb4a20a2700243689ec2f54c3629dd973be8fed29c46f35134dec1a275e8b836"
    );
}

#[test]
fn metadata_key_identifier_matches_device() {
    // Real device: metadata key identifier == af149701e7914b2defb7ec09719c5cc9.
    let master = hex(METADATA_KEY_HEX);
    assert_eq!(
        hex_encode(&key_identifier(&master).unwrap()),
        "af149701e7914b2defb7ec09719c5cc9"
    );
}

#[test]
fn default_de_key_identifier_matches_device() {
    // Real device: default-DE key identifier == 07925b165385a1fed73c7633e60e6cf8.
    let master = hex(
        "ee37b0c01caebbd52b99ade6d5dee5b876e0b1ff43d5ecf0f4553321c853225c3f2013f7d4448ade5cbaaa84108e573770aedcaecc65c223c552f908046e1615",
    );
    assert_eq!(
        hex_encode(&key_identifier(&master).unwrap()),
        "07925b165385a1fed73c7633e60e6cf8"
    );
}

#[test]
fn per_file_key_v2_matches_oracle() {
    // Kernel-faithful HKDF: info = "fscrypt\0" || 0x02 || nonce.
    // Oracle computed by the exact Linux fscrypt_hkdf_expand algorithm.
    let master = hex(METADATA_KEY_HEX);
    let nonce = [0x11u8; 16];
    let k = derive_per_file_key_v2(&master, &nonce).unwrap();
    assert_eq!(
        hex_encode(&k),
        "3213ad9f203f8200048216a857a5b1784263805125d08a7e30e579efd733024c"
    );
}

#[test]
fn per_file_key_lengths_are_fixed() {
    let master = hex(METADATA_KEY_HEX);
    let nonce = [0x11u8; 16];
    let k = derive_filename_key(&master, &nonce).unwrap();
    assert_eq!(k.len(), 32);
    assert!(derive_filename_key(&[0u8; 32], &nonce).is_err());
}

#[test]
fn contents_and_filename_keys_share_hkdf_prefix() {
    // Both keys use context=2 + the same nonce; the 32-byte filename key is
    // exactly the first 32 bytes of the 64-byte contents key (HKDF expand
    // prefix property). This mirrors the kernel's per-mode key derivation.
    let master = hex(METADATA_KEY_HEX);
    let nonce = [0x11u8; 16];
    let contents = derive_contents_key(&master, &nonce).unwrap();
    let filename = derive_filename_key(&master, &nonce).unwrap();
    assert_eq!(contents.len(), 64);
    assert_eq!(filename.len(), 32);
    assert_eq!(&contents[..32], &filename[..]);
}

// ---- IV_INO_LBLK_64/32 per-mode key derivation (B2) -------------------

#[test]
fn siphash24_matches_standard_vector() {
    // SipHash-2-4 reference vectors (key = 000102..0f, keyed hash of i).
    // Source: siphasher crate's own documented vectors / Aumasson-Bernstein.
    let key: [u8; 16] = (0..16u8).collect::<Vec<_>>().try_into().unwrap();
    // SipHash-2-4(k, empty) = 0x726fdb47dd0e0e31 (low u32 = 0xdd0e0e31)
    use siphasher::sip::SipHasher24;
    use std::hash::Hasher as _;
    let mut h = SipHasher24::new_with_key(&key);
    h.write(&[]);
    assert_eq!(h.finish(), 0x726f_db47_dd0e_0e31);
}

#[test]
fn hash_inode_number_is_u32_of_siphash24() {
    let key: [u8; 16] = (0..16u8).collect::<Vec<_>>().try_into().unwrap();
    use siphasher::sip::SipHasher24;
    use std::hash::Hasher as _;
    let mut h = SipHasher24::new_with_key(&key);
    h.write(&42u64.to_le_bytes());
    let expected = h.finish() as u32;
    assert_eq!(hash_inode_number(&key, 42), expected);
}

#[test]
fn per_mode_key_depends_on_context_mode_and_uuid() {
    let master = hex(METADATA_KEY_HEX);
    let uuid = [0xABu8; 16];
    let k1 = derive_mode_key(&master, context::IV_INO_LBLK_64_KEY, 1, &uuid, true, 64).unwrap();
    let k2 = derive_mode_key(&master, context::IV_INO_LBLK_32_KEY, 1, &uuid, true, 64).unwrap();
    let k3 = derive_mode_key(&master, context::IV_INO_LBLK_64_KEY, 4, &uuid, true, 32).unwrap();
    let uuid2 = [0xCDu8; 16];
    let k4 = derive_mode_key(&master, context::IV_INO_LBLK_64_KEY, 1, &uuid2, true, 64).unwrap();
    assert_eq!(k1.len(), 64);
    assert_eq!(k3.len(), 32);
    assert_ne!(k1, k2, "context 4 vs 6 must differ");
    assert_ne!(k1, k3, "mode 1 vs 4 must differ");
    assert_ne!(k1, k4, "different fs_uuid must differ");
    // Per-mode key must NOT equal the per-file key (context 2).
    let pf = derive_contents_key(&master, &[0u8; 16]).unwrap();
    assert_ne!(k1.as_slice(), &pf[..]);
}

#[test]
fn per_mode_key_rejects_bad_length() {
    let master = hex(METADATA_KEY_HEX);
    assert!(derive_mode_key(&master, 4, 1, &[0; 16], true, 0).is_err());
    assert!(derive_mode_key(&master, 4, 1, &[0; 16], true, 65).is_err());
}

#[test]
fn inode_hash_key_is_deterministic_and_context_isolated() {
    let master = hex(METADATA_KEY_HEX);
    let k = derive_inode_hash_key(&master).unwrap();
    assert_eq!(k, derive_inode_hash_key(&master).unwrap());
    // context 7 output must differ from context 1 (identifier) prefix.
    let id = key_identifier(&master).unwrap();
    assert_ne!(&k[..16], &id[..]);
}
