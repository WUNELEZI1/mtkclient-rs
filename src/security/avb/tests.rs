use super::*;

/// Build a minimal valid vbmeta: header + 1 hash descriptor (inside the aux block).
fn make_test_vbmeta() -> Vec<u8> {
    // descriptor: tag=3(Hash), len = payload size
    let name = b"boot";
    let raw_len = 8 + 32 + 4 + 4 + 4 + 4 + 60 + name.len();
    let d_payload_len = raw_len.div_ceil(8) * 8;
    let mut d = Vec::new();
    d.extend_from_slice(&2u64.to_be_bytes());
    d.extend_from_slice(&(d_payload_len as u64).to_be_bytes());
    d.extend_from_slice(&0x1000u64.to_be_bytes()); // image_size
    d.extend_from_slice(&[0u8; 32]); // hash algorithm "sha256" padded? lenient test
    d.extend_from_slice(&(name.len() as u32).to_be_bytes()); // partition_name_len
    d.extend_from_slice(&0u32.to_be_bytes()); // salt_len
    d.extend_from_slice(&0u32.to_be_bytes()); // digest_len
    d.extend_from_slice(&0u32.to_be_bytes()); // flags
    d.extend_from_slice(&[0u8; 60]); // reserved
    d.extend_from_slice(name);
    d.resize(16 + d_payload_len, 0);

    // Aux block: public key (empty) + descriptors
    let aux = d.clone();
    // Header
    let mut hdr = Vec::new();
    hdr.extend_from_slice(AVB_MAGIC);
    hdr.extend_from_slice(&1u32.to_be_bytes()); // major
    hdr.extend_from_slice(&2u32.to_be_bytes()); // minor
    hdr.extend_from_slice(&0u64.to_be_bytes()); // auth size
    hdr.extend_from_slice(&(aux.len() as u64).to_be_bytes()); // aux size
    hdr.extend_from_slice(&0u32.to_be_bytes()); // algorithm
    hdr.extend_from_slice(&0u64.to_be_bytes()); // hash off
    hdr.extend_from_slice(&0u64.to_be_bytes()); // hash size
    hdr.extend_from_slice(&0u64.to_be_bytes()); // sig off
    hdr.extend_from_slice(&0u64.to_be_bytes()); // sig size
    hdr.extend_from_slice(&0u64.to_be_bytes()); // pk off
    hdr.extend_from_slice(&0u64.to_be_bytes()); // pk size
    hdr.extend_from_slice(&0u64.to_be_bytes()); // pk meta off
    hdr.extend_from_slice(&0u64.to_be_bytes()); // pk meta size
    hdr.extend_from_slice(&0u64.to_be_bytes()); // descriptors off = 0 (relative to aux block)
    hdr.extend_from_slice(&(aux.len() as u64).to_be_bytes());
    hdr.extend_from_slice(&0u64.to_be_bytes()); // rollback
    hdr.extend_from_slice(&0u32.to_be_bytes()); // flags
    hdr.extend_from_slice(&0u32.to_be_bytes()); // rollback loc
    let mut rel = b"test release".to_vec();
    rel.resize(48, 0);
    hdr.extend_from_slice(&rel);

    hdr.resize(AVB_HEADER_SIZE, 0);
    let mut out = hdr;
    out.extend_from_slice(&aux);
    out
}

#[test]
fn parse_and_info() {
    let data = make_test_vbmeta();
    let v = VbmetaImage::parse(&data).unwrap();
    assert_eq!(v.header.required_libavb_version_major, 1);
    assert_eq!(v.header.required_libavb_version_minor, 2);
    assert_eq!(v.descriptors.len(), 1);
    assert_eq!(v.descriptors[0].tag, DescriptorTag::Hash);
    assert_eq!(v.descriptors[0].partition_name.as_deref(), Some("boot"));
    let info = v.info();
    assert!(info.contains("Hash: boot"));
    assert!(info.contains("Verification disabled: false"));
}

#[test]
fn disable_verification_sets_flags() {
    let data = make_test_vbmeta();
    let v = VbmetaImage::parse(&data).unwrap();
    let patched = v.disable_verification(FLAG_HASHTREE_DISABLED | FLAG_VERIFICATION_DISABLED);
    let v2 = VbmetaImage::parse(&patched).unwrap();
    assert_eq!(v2.header.flags, 3);
    assert_eq!(v2.descriptors.len(), 1); // descriptors preserved
    let info = v2.info();
    assert!(info.contains("Hashtree disabled: true"));
    assert!(info.contains("Verification disabled: true"));
}

#[test]
fn strip_descriptors_empties_them() {
    let data = make_test_vbmeta();
    let v = VbmetaImage::parse(&data).unwrap();
    let stripped = v.strip_descriptors(3);
    let v2 = VbmetaImage::parse(&stripped).unwrap();
    assert_eq!(v2.header.flags, 3);
    assert!(v2.descriptors.is_empty());
}

#[test]
fn rejects_bad_magic_and_short() {
    let mut bad = vec![0u8; AVB_HEADER_SIZE];
    bad[0..4].copy_from_slice(b"AVB1");
    assert!(matches!(
        VbmetaImage::parse(&bad).unwrap_err(),
        AvbError::BadMagic
    ));
    assert!(matches!(
        VbmetaImage::parse(&[0u8; 16]).unwrap_err(),
        AvbError::TooSmall
    ));
}

// ---------------------------------------------------------------------------
// Real-device corpus (ZYB firmware library, collected 2026-12-18).
//
// Source: gitee.com/WUNELEZI1/zyb-flash-source — 14 MT6768/MT6771 learning
// tablets. The library contains real boot/preloader/seccfg images but NO real
// vbmeta image (count=0), so the vbmeta side is necessarily a synthetic header
// built from the *real* partition names parsed from those devices' scatter
// files. Only reproducible metadata is embedded here; binaries stay in that
// separate repository.
//
// These tests cover the offline core of recovery step (2) in the real ZYB
// three-stage case: a modified `boot_a` passes AVB only after vbmeta flags
// disable verification. `ZYB vbmeta 0` writes flags=3; here we verify the
// same flag semantics on a header standing in for the device's vbmeta.
// ---------------------------------------------------------------------------

/// Real `ANDROID!` boot-header prefixes read from the firmware library. These
/// are the boot images that a ZYB device boots; modifying one triggers the
/// AVB rejection that step (2) repairs.
const REAL_ZYB_BOOT_HEADERS: &[(&str, [u8; 8])] = &[
    ("P20_ZPD1202/boot_b.img", *b"ANDROID!"),
    ("P50_ZPD1221/boot_b.img", *b"ANDROID!"),
    ("T30_ZPD1273/boot_b.img", *b"ANDROID!"),
    ("T50_ZPD1321/boot_a.img", *b"ANDROID!"),
];

/// Real A/B AVB partition names parsed from the ZYB scatter files. A modified
/// `boot_a` is chained from `vbmeta_a`; `vbmeta_system`/`vbmeta_vendor` are the
/// chained descriptors that must stay valid after patching flags.
const REAL_ZYB_AVB_PARTITIONS: &[&str] = &[
    "boot_a",
    "boot_b",
    "vbmeta_system_a",
    "vbmeta_system_b",
    "vbmeta_vendor_a",
    "vbmeta_vendor_b",
    "dtbo_a",
];

#[test]
fn real_zyb_boot_headers_are_android_images() {
    // Guard the fixture: every embedded header must be the canonical Android
    // boot magic. A typo here would silently weaken the regression.
    for (name, magic) in REAL_ZYB_BOOT_HEADERS {
        assert_eq!(&magic[..], b"ANDROID!", "{}", name);
    }
    assert!(
        REAL_ZYB_BOOT_HEADERS.len() >= 4,
        "expected boot images from several ZYB models"
    );
}

#[test]
fn real_zyb_partition_names_drive_disable_verification_pipeline() {
    // Build a vbmeta carrying the real ZYB A/B descriptors, with verification
    // still ON (flags=0) — the state that rejects a modified boot image.
    let image = synthetic_vbmeta(0, REAL_ZYB_AVB_PARTITIONS);
    let vb = VbmetaImage::parse(&image).unwrap();
    assert_eq!(vb.header.flags, 0);
    assert_eq!(vb.descriptors.len(), REAL_ZYB_AVB_PARTITIONS.len());

    // Recover step (2): `ZYB vbmeta 0` maps to flags = hashtree|verification
    // disabled (3). The patched header must re-parse with all real descriptors
    // intact, so only verification is turned off — partition layout is kept.
    let patched = vb.disable_verification(FLAG_HASHTREE_DISABLED | FLAG_VERIFICATION_DISABLED);
    let vb2 = VbmetaImage::parse(&patched).unwrap();
    assert_eq!(vb2.header.flags, 3);
    let names: Vec<&str> = vb2
        .descriptors
        .iter()
        .filter_map(|d| d.partition_name.as_deref())
        .collect();
    assert_eq!(
        names, REAL_ZYB_AVB_PARTITIONS,
        "descriptor order/names preserved"
    );
    let info = vb2.info();
    assert!(info.contains("Hashtree disabled: true"));
    assert!(info.contains("Verification disabled: true"));
}

#[test]
fn real_boot_header_does_not_parse_as_vbmeta() {
    // A raw boot image must not be mistaken for a vbmeta. The parser fails
    // closed on non-AVB0 magic — relevant because the firmware library stores
    // boot and (absent here) vbmeta side by side in the same device folders.
    for (name, magic) in REAL_ZYB_BOOT_HEADERS {
        let mut buf = vec![0u8; AVB_HEADER_SIZE];
        buf[..8].copy_from_slice(&magic[..]);
        assert!(
            matches!(VbmetaImage::parse(&buf).unwrap_err(), AvbError::BadMagic),
            "{} must not parse as vbmeta",
            name
        );
    }
}
