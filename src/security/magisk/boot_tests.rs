use super::*;
use fs_toolkit::image::bootimg::Version;

fn payload() -> MagiskPayload {
    MagiskPayload {
        magiskinit: vec![0x11; 2048],
        magisk: vec![0x22; 4096],
        init_ld: vec![0x33; 1024],
        source: "v31.1-test".into(),
    }
}

fn stock_cpio() -> Vec<u8> {
    let mut e = CpioEditor::from_entries(Vec::new());
    e.add_file("init", vec![0xAA; 512]).unwrap();
    e.add_file(
        "etc/fstab",
        b"/dev/block/by-name/system /system ext4 ro\n".to_vec(),
    )
    .unwrap();
    e.build().unwrap()
}

fn stock_boot(cpio: &[u8], version: fs_toolkit::image::bootimg::Version) -> Vec<u8> {
    let header = BootHeader {
        version,
        page_size: if matches!(version, Version::V3 | Version::V4) {
            4096
        } else {
            2048
        },
        header_size: version.default_header_size(),
        kernel: Default::default(),
        ramdisk: Default::default(),
        second: Default::default(),
        dtb: Default::default(),
        dtbo: Default::default(),
        signature: Default::default(),
        name: String::new(),
        cmdline: String::new(),
        extra_cmdline: String::new(),
        os_version: 0,
        kernel_addr: 0,
        ramdisk_addr: 0,
        second_addr: 0,
        tags_addr: 0,
        dtb_addr: 0,
        recovery_dtbo_offset: 0,
        id: [0; 8],
        reserved: [0; 4],
    };
    let mut parts = BootParts::from_ramdisk_cpio(Vec::new());
    parts.kernel = vec![0xBB; 1024];
    parts.ramdisk = compress_cpio(cpio, "gzip").unwrap();
    pack_from_parts(&header, &parts, &PackOptions::default()).unwrap()
}

#[test]
fn ab_partition_resolution() {
    assert_eq!(resolve_boot_partition(Some('a'), Some('b')), "boot_a");
    assert_eq!(resolve_boot_partition(None, Some('b')), "boot_b");
    assert_eq!(resolve_boot_partition(None, None), "boot");
    assert_eq!(
        partition_from_filename("C:\\img\\boot_b.img"),
        Some("boot_b".into())
    );
    assert_eq!(partition_from_filename("recovery.img"), None);
}

#[test]
fn inspects_and_patches_stock_boot_then_rejects_repatch() {
    let boot = stock_boot(&stock_cpio(), Version::V4);
    let info = inspect(&boot).unwrap();
    assert_eq!(info.state, BootState::Stock);
    assert_eq!(info.ramdisk_format, "gzip");

    let patched =
        patch_boot_bytes_checked(&boot, &payload(), &BootExtras::default(), false).unwrap();
    assert_eq!(patched.added_entries.len(), 8);
    let info2 = inspect(&patched.bytes).unwrap();
    assert_eq!(info2.state, BootState::AlreadyMagiskPatched);
    assert!(
        patch_boot_bytes_checked(&patched.bytes, &payload(), &BootExtras::default(), false)
            .is_err()
    );
}

#[test]
fn injects_adb_and_user_script_extras() {
    let boot = stock_boot(&stock_cpio(), Version::V4);
    let extras = BootExtras {
        adb: true,
        adb_port: 5555,
        adb_insecure: false,
        adb_su: true,
        script: Some("echo hello-from-boot\n".into()),
    };
    let patched = patch_boot_bytes_checked(&boot, &payload(), &extras, false).unwrap();
    assert_eq!(patched.added_entries.len(), 10);
    assert!(
        patched
            .added_entries
            .contains(&"overlay.d/mtkclient.rc".into())
    );
    assert!(
        patched
            .added_entries
            .contains(&"overlay.d/sbin/mtkclient_boot.sh".into())
    );
    assert_eq!(patched.extras.len(), 1);
    assert!(patched.extras[0].contains("adb(port 5555, shell-su)"));
    let info = inspect(&patched.bytes).unwrap();
    assert_eq!(info.state, BootState::AlreadyMagiskPatched);
    assert_eq!(info.cpio_entries, 11);
}

fn recovery_cpio() -> Vec<u8> {
    let mut e = CpioEditor::from_entries(Vec::new());
    e.add_file("init", vec![0xAA; 512]).unwrap();
    e.add_file(
        "system/etc/init/hw/init.rc",
        b"service recovery /system/bin/recovery\n    disabled\n".to_vec(),
    )
    .unwrap();
    e.build().unwrap()
}

#[test]
fn refuses_recovery_style_ramdisk_unless_forced() {
    let boot = stock_boot(&recovery_cpio(), Version::V4);
    let info = inspect(&boot).unwrap();
    assert!(info.recovery_style);
    let err =
        patch_boot_bytes_checked(&boot, &payload(), &BootExtras::default(), false).unwrap_err();
    assert!(err.contains("recovery-as-boot"), "{err}");
    assert!(err.contains("vendor_boot"), "{err}");
    let forced = patch_boot_bytes_checked(&boot, &payload(), &BootExtras::default(), true).unwrap();
    assert!(forced.inspection.recovery_style);
    assert_eq!(
        inspect(&forced.bytes).unwrap().state,
        BootState::AlreadyMagiskPatched
    );
}

#[test]
fn rejects_invalid_boot() {
    assert!(inspect(&[]).is_err());
    assert!(inspect(b"NOT_A_BOOT_IMAGE").is_err());
}
