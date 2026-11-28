use super::fstab::{parse_fstab, triage_from_ramdisk};
use super::layout::{FsKind, inspect_userdata};
use crate::format::boot::CpioEntry;
use crate::fskit::error::FsError;

fn fstab(text: &str) -> &'static [u8] {
    Box::leak(text.as_bytes().to_vec().into_boxed_slice())
}

#[test]
fn fstab_classifies_fbe_v2_inlinecrypt() {
    let raw = fstab(
        "# Android fstab\n\
         /dev/block/by-name/userdata /data f2fs rw,noatime,fileencryption=aes-256-xts:aes-256-cts:v2+inlinecrypt_optimized,keydirectory=/metadata/vold/metadata_encryption 0 0\n",
    );
    let t = parse_fstab(raw).unwrap();
    assert!(t.has_fbe);
    assert!(!t.has_metadata_encryption);
    assert!(t.has_inlinecrypt);
    let e = &t.entries[0];
    let fbe = e.fbe.as_ref().unwrap();
    assert_eq!(fbe.version, Some(2));
    assert!(fbe.inlinecrypt);
    assert_eq!(fbe.contents_cipher.as_deref(), Some("aes-256-xts"));
    assert_eq!(fbe.filename_cipher.as_deref(), Some("aes-256-cts"));
}

#[test]
fn fstab_classifies_metadata_encryption() {
    let raw = fstab(
        "/dev/block/by-name/userdata /data f2fs rw,fileencryption=aes-256-xts,metadata_encryption=aes-256-xts:wrappedkey 0 0\n",
    );
    let t = parse_fstab(raw).unwrap();
    assert!(t.has_fbe);
    assert!(t.has_metadata_encryption);
    let m = t.entries[0].metadata_encryption.as_ref().unwrap();
    assert!(m.wrapped_key);
    assert!(!m.ice);
}

#[test]
fn fstab_classifies_legacy_forceencrypt() {
    let raw = fstab("/dev/block/mmcblk0p2 /data ext4 rw,nosuid,forceencrypt=footer 0 0\n");
    let t = parse_fstab(raw).unwrap();
    assert!(t.has_legacy_forceencrypt);
    assert!(!t.has_fbe);
}

#[test]
fn fstab_ignores_comments_and_malformed_lines() {
    let raw = fstab("# comment\n\nshort line\n/dev/block/x /data ext4 rw 0 0\n");
    let t = parse_fstab(raw).unwrap();
    assert_eq!(t.entries.len(), 1);
    assert_eq!(t.entries[0].mount_point, "/data");
}

#[test]
fn fstab_rejects_non_utf8() {
    let bad = [0xFF, 0xFE, 0x00];
    assert!(matches!(parse_fstab(&bad), Err(FsError::InvalidInput(_))));
}

#[test]
fn triage_from_ramdisk_finds_fstab_variant() {
    let entries = vec![
        CpioEntry {
            name: "init".into(),
            mode: 0,
            uid: 0,
            gid: 0,
            data: vec![],
        },
        CpioEntry {
            name: "fstab.mtk".into(),
            mode: 0,
            uid: 0,
            gid: 0,
            data: b"/dev/block/u /data f2fs rw,fileencryption=aes-256-xts 0 0\n".to_vec(),
        },
    ];
    let t = triage_from_ramdisk(&entries).unwrap().unwrap();
    assert!(t.has_fbe);
}

#[test]
fn triage_from_ramdisk_returns_none_without_fstab() {
    let entries = vec![CpioEntry {
        name: "init".into(),
        mode: 0,
        uid: 0,
        gid: 0,
        data: vec![],
    }];
    assert!(triage_from_ramdisk(&entries).unwrap().is_none());
}

fn ext4_sample(encrypt: bool) -> Vec<u8> {
    let mut data = vec![0u8; 2048];
    data[0x438..0x438 + 2].copy_from_slice(&0xEF53u16.to_le_bytes());
    let feat: u32 = if encrypt { 0x40 } else { 0 };
    data[0x460..0x460 + 4].copy_from_slice(&feat.to_le_bytes());
    data
}

fn f2fs_sample(encrypt: bool) -> Vec<u8> {
    let mut data = vec![0u8; 1024 + 0x884 + 4];
    data[1024..1024 + 4].copy_from_slice(&0xF2F52010u32.to_le_bytes());
    let feat: u32 = if encrypt { 0x8 } else { 0 };
    data[1024 + 0x884..1024 + 0x884 + 4].copy_from_slice(&feat.to_le_bytes());
    data
}

#[test]
fn layout_detects_ext4_encrypted() {
    let info = inspect_userdata(&ext4_sample(true)).unwrap();
    assert_eq!(info.kind, FsKind::Ext4);
    assert!(info.fscrypt_feature);
}

#[test]
fn layout_detects_ext4_plain() {
    let info = inspect_userdata(&ext4_sample(false)).unwrap();
    assert_eq!(info.kind, FsKind::Ext4);
    assert!(!info.fscrypt_feature);
}

#[test]
fn layout_detects_f2fs_encrypted() {
    let info = inspect_userdata(&f2fs_sample(true)).unwrap();
    assert_eq!(info.kind, FsKind::F2fs);
    assert!(info.fscrypt_feature);
}

#[test]
fn layout_detects_unknown() {
    let data = vec![0u8; 4096];
    let info = inspect_userdata(&data).unwrap();
    assert_eq!(info.kind, FsKind::Unknown);
    assert!(!info.fscrypt_feature);
}

#[test]
fn layout_rejects_short_sample() {
    let data = vec![0u8; 16];
    assert!(matches!(
        inspect_userdata(&data),
        Err(FsError::InvalidInput(_))
    ));
}
