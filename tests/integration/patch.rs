//! Black-box CLI tests for the experimental `patch` commands.

use crate::mock_device::{run_clean_in, stdout, text};
use std::path::PathBuf;

fn fresh_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mtkclient_patch_it_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Build a minimal ZIP containing only the three allowlisted arm64 components.
fn make_test_apk(dir: &std::path::Path) -> PathBuf {
    let entries: [(&str, Vec<u8>); 3] = [
        ("lib/arm64-v8a/libmagiskinit.so", vec![0x11; 2048]),
        ("lib/arm64-v8a/libmagisk.so", vec![0x22; 4096]),
        ("lib/arm64-v8a/libinit-ld.so", vec![0x33; 1024]),
    ];
    let mut buf = Vec::new();
    let mut offsets = Vec::new();
    let mut cur = 0u32;
    for (name, data) in &entries {
        offsets.push(cur);
        cur += 30 + name.len() as u32 + data.len() as u32;
        let crc = crc32(data);
        buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(data);
    }
    let cd_start = buf.len() as u32;
    for (idx, (name, data)) in entries.iter().enumerate() {
        let crc = crc32(data);
        buf.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&[0u8; 12]);
        buf.extend_from_slice(&offsets[idx].to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
    }
    let cd_size = buf.len() as u32 - cd_start;
    buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    buf.extend_from_slice(&[0u8; 4]);
    buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_start.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    let path = dir.join("Magisk-test.apk");
    std::fs::write(&path, &buf).unwrap();
    path
}

fn cpio_entry(name: &str, data: &[u8], mode: u32, ino: u32) -> Vec<u8> {
    let name_b = format!("{name}\0").into_bytes();
    let fields = [
        "070701".to_string(),
        format!("{ino:08X}"),
        format!("{mode:08X}"),
        "00000000".into(),
        "00000000".into(),
        "00000001".into(),
        "00000000".into(),
        format!("{:08X}", data.len()),
        "00000000".into(),
        "00000000".into(),
        "00000000".into(),
        "00000000".into(),
        format!("{:08X}", name_b.len()),
        "00000000".into(),
    ];
    let mut out = fields.concat().into_bytes();
    out.extend_from_slice(&name_b);
    out.resize((out.len() + 3) & !3, 0);
    out.extend_from_slice(data);
    out.resize((out.len() + 3) & !3, 0);
    out
}

fn gzip_compress(data: &[u8]) -> Vec<u8> {
    // Minimal stored DEFLATE stream inside gzip (RFC 1952) -- no external crate needed.
    let mut out = vec![0x1F, 0x8B, 0x08, 0, 0, 0, 0, 0, 0, 3];
    let mut pos = 0;
    while pos < data.len() {
        let end = (pos + 0xFFFF).min(data.len());
        let chunk = &data[pos..end];
        let last = u8::from(end == data.len());
        out.push(last);
        out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!chunk.len() as u16).to_le_bytes());
        out.extend_from_slice(chunk);
        pos = end;
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// Build a minimal Android boot v4 image with a gzip CPIO ramdisk.
fn make_stock_boot(dir: &std::path::Path, name: &str) -> PathBuf {
    make_boot_with_entries(dir, name, &[])
}

fn make_boot_with_entries(
    dir: &std::path::Path,
    name: &str,
    extra: &[(&str, &[u8], u32)],
) -> PathBuf {
    let mut cpio = cpio_entry("init", b"#!/system/bin/sh\necho stock\n", 0o100755, 1);
    cpio.extend_from_slice(&cpio_entry(
        "etc/fstab",
        b"/dev/block/by-name/system /system ext4 ro\n",
        0o100644,
        2,
    ));
    for (i, (path, data, mode)) in extra.iter().enumerate() {
        cpio.extend_from_slice(&cpio_entry(path, data, *mode, 3 + i as u32));
    }
    let trailer = b"TRAILER!!!\0";
    let mut hdr = "070701".to_string();
    for _ in 0..11 {
        hdr.push_str("00000000");
    }
    hdr.push_str(&format!("{:08X}", trailer.len()));
    hdr.push_str("00000000");
    cpio.extend_from_slice(hdr.as_bytes());
    cpio.extend_from_slice(trailer);
    cpio.resize((cpio.len() + 3) & !3, 0);

    let ramdisk = gzip_compress(&cpio);
    let kernel = vec![0xAB; 1024];
    let page = 4096usize;
    let mut header = vec![0u8; page];
    header[0..8].copy_from_slice(b"ANDROID!");
    header[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
    header[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
    header[40..44].copy_from_slice(&4u32.to_le_bytes());
    let mut img = header;
    img.extend_from_slice(&kernel);
    img.resize(page + kernel.len().div_ceil(page) * page, 0);
    img.extend_from_slice(&ramdisk);
    img.resize(
        page + kernel.len().div_ceil(page) * page + ramdisk.len().div_ceil(page) * page,
        0,
    );
    let path = dir.join(name);
    std::fs::write(&path, &img).unwrap();
    path
}

#[test]
fn patch_lk_unlock_applies_rules_and_reports_json() {
    let dir = fresh_dir();
    let mut lk = vec![0xAAu8; 4096];
    lk[16..24].copy_from_slice(&[0x2d, 0xe9, 0xf0, 0x4f, 0xad, 0xf5, 0xac, 0x5d]);
    lk[100..108].copy_from_slice(&[0x30, 0xb5, 0x83, 0xb0, 0x02, 0xab, 0x00, 0x22]);
    let input = dir.join("lk.img");
    let output = dir.join("lk.unlocked.img");
    std::fs::write(&input, &lk).unwrap();

    let out = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--format",
            "json",
            "patch",
            "lk",
            "unlock",
            "lk.img",
            "lk.unlocked.img",
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.contains("\"applied\":2"), "{s}");
    assert!(s.contains("\"offset\":16"), "{s}");
    let patched = std::fs::read(&output).unwrap();
    assert_eq!(&patched[16..20], &[0x00, 0x20, 0x70, 0x47]);
    assert_eq!(&patched[100..104], &[0x00, 0x20, 0x70, 0x47]);
    assert_eq!(&patched[24..32], &lk[24..32]);
}

#[test]
fn patch_boot_magisk_injects_and_blocks_repatch() {
    let dir = fresh_dir();
    let apk = make_test_apk(&dir);
    let _boot = make_stock_boot(&dir, "boot_a.img");
    let out = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--format",
            "json",
            "patch",
            "boot",
            "magisk",
            "boot_a.img",
            "--magisk-apk",
            apk.to_str().unwrap(),
            "--out",
            "boot_a.magisk.img",
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.contains("\"ok\":true"), "{s}");
    assert!(s.contains("\"part\":\"boot_a\""), "{s}");
    assert!(s.contains("\"entries\":8"), "{s}");

    let inspect = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "patch",
            "boot",
            "inspect",
            "boot_a.magisk.img",
        ],
    );
    assert!(inspect.status.success(), "{}", text(&inspect));
    assert!(stdout(&inspect).contains("AlreadyMagiskPatched"));

    let again = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "patch",
            "boot",
            "magisk",
            "boot_a.magisk.img",
            "--magisk-apk",
            apk.to_str().unwrap(),
            "--out",
            "again.img",
        ],
    );
    assert!(!again.status.success());
    assert!(text(&again).contains("already Magisk-patched"));
}

#[test]
fn patch_boot_magisk_injects_adb_and_user_script_extras() {
    let dir = fresh_dir();
    let apk = make_test_apk(&dir);
    let _boot = make_stock_boot(&dir, "boot_a.img");
    std::fs::write(dir.join("boot.sh"), "echo boot-script-ok\n").unwrap();

    let out = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--format",
            "json",
            "patch",
            "boot",
            "magisk",
            "boot_a.img",
            "--magisk-apk",
            apk.to_str().unwrap(),
            "--adb",
            "--adb-port",
            "5556",
            "--adb-insecure",
            "--adb-su",
            "--script",
            "boot.sh",
            "--out",
            "boot_a.adb.img",
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let s = stdout(&out);
    assert!(s.contains("\"entries\":10"), "{s}");
    assert!(
        s.contains("\"adb\":true,\"adb_port\":5556,\"user_script\":true"),
        "{s}"
    );

    let inspect = run_clean_in(
        &dir,
        &["--no_elevate", "patch", "boot", "inspect", "boot_a.adb.img"],
    );
    assert!(inspect.status.success(), "{}", text(&inspect));
    assert!(stdout(&inspect).contains("AlreadyMagiskPatched"));

    let bad = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "patch",
            "boot",
            "magisk",
            "boot_a.img",
            "--magisk-apk",
            apk.to_str().unwrap(),
            "--adb-port",
            "0",
            "--out",
            "bad.img",
        ],
    );
    assert!(!bad.status.success());
}

#[test]
fn zpd_profiles_match_lk_and_report_in_patch() {
    let dir = fresh_dir();
    let list = run_clean_in(&dir, &["--no_elevate", "zpd", "list"]);
    assert!(list.status.success(), "{}", text(&list));
    assert!(stdout(&list).contains("ZPD1203"));
    assert!(stdout(&list).contains("ZPD1202"));

    let show = run_clean_in(&dir, &["--no_elevate", "zpd", "show", "P30"]);
    assert!(show.status.success(), "{}", text(&show));
    let so = stdout(&show);
    assert!(so.contains("k69v1_64_k419"), "{so}");
    assert!(so.contains("lk_b"), "{so}");
    assert!(so.contains("0x4C400000"), "{so}");
    assert!(so.contains("7CD161EB265D5447"), "{so}");

    let cid = run_clean_in(
        &dir,
        &["--no_elevate", "zpd", "show", "cid:EC29004133344D38"],
    );
    assert!(cid.status.success(), "{}", text(&cid));
    assert!(stdout(&cid).contains("ZPD1203"));

    // MTK LK image matching ZPD1203 geometry: base 0x4C400000, size 0xF3634.
    let mut img = vec![0u8; 512 + 0xF3634];
    img[0..4].copy_from_slice(&0x5888_1688u32.to_le_bytes());
    img[4..8].copy_from_slice(&0xF3634u32.to_le_bytes());
    img[8..10].copy_from_slice(b"lk");
    img[40..44].copy_from_slice(&0x4C40_0000u32.to_le_bytes());
    img[512 + 32..512 + 40].copy_from_slice(&[0x2d, 0xe9, 0xf0, 0x4f, 0xad, 0xf5, 0xac, 0x5d]);
    let lk_path = dir.join("ZPD1203_lk_b.img");
    std::fs::write(&lk_path, &img).unwrap();

    let m = run_clean_in(&dir, &["--no_elevate", "zpd", "match", "ZPD1203_lk_b.img"]);
    assert!(m.status.success(), "{}", text(&m));
    let mo = stdout(&m);
    assert!(mo.contains("ZPD1203"), "{mo}");
    assert!(mo.contains("load=0x4C400000"), "{mo}");
    assert!(mo.contains("lk_b"), "{mo}");

    let out = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--format",
            "json",
            "patch",
            "lk",
            "unlock",
            "ZPD1203_lk_b.img",
            "lk.unlocked.img",
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let jo = stdout(&out);
    assert!(jo.contains("\"zpd\":\"ZPD1203\""), "{jo}");
    assert!(jo.contains("\"applied\":1"), "{jo}");
}

#[test]
fn patch_boot_refuses_recovery_style_and_reports_zpd_profile() {
    let dir = fresh_dir();
    let apk = make_test_apk(&dir);
    let _ = make_boot_with_entries(
        &dir,
        "boot_a.img",
        &[(
            "system/etc/init/hw/init.rc",
            b"service recovery /system/bin/recovery\n    disabled\n",
            0o100644,
        )],
    );
    let refused = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "patch",
            "boot",
            "magisk",
            "boot_a.img",
            "--magisk-apk",
            apk.to_str().unwrap(),
            "--out",
            "boot_a.magisk.img",
        ],
    );
    assert!(!refused.status.success());
    let err = text(&refused);
    assert!(err.contains("recovery-as-boot"), "{err}");
    assert!(err.contains("vendor_boot"), "{err}");

    // Explicit override still patches, and the ZPD1202 profile warning is surfaced.
    let forced = run_clean_in(
        &dir,
        &[
            "--no_elevate",
            "--format",
            "json",
            "patch",
            "boot",
            "magisk",
            "boot_a.img",
            "--magisk-apk",
            apk.to_str().unwrap(),
            "--zpd",
            "ZPD1202",
            "--allow-recovery-ramdisk",
            "--out",
            "boot_a.forced.img",
        ],
    );
    assert!(forced.status.success(), "{}", text(&forced));
    let jo = stdout(&forced);
    assert!(jo.contains("\"zpd\":\"ZPD1202\""), "{jo}");
    assert!(jo.contains("\"recovery_style\":true"), "{jo}");
}

#[test]
fn zpd_matches_boot_fingerprint_and_lists_preloader_fingerprints() {
    let dir = fresh_dir();
    let props = "ro.build.fingerprint=qti/zpd1202/zpd1202:12/SP1A.210812.016/85:user/release-keys\n\
                 ro.build.version.incremental=85\n\
                 ro.product.model=ZPD1202\n\
                 ro.product.device=tb8788p1_64_wifi_k419\n";
    let _ = make_boot_with_entries(
        &dir,
        "boot_fp.img",
        &[("system/etc/ramdisk/build.prop", props.as_bytes(), 0o100644)],
    );

    let inspect = run_clean_in(
        &dir,
        &["--no_elevate", "patch", "boot", "inspect", "boot_fp.img"],
    );
    assert!(inspect.status.success(), "{}", text(&inspect));
    let so = stdout(&inspect);
    assert!(
        so.contains("fingerprint  : qti/zpd1202/zpd1202:12/"),
        "{so}"
    );
    assert!(so.contains("build id     : 85"), "{so}");
    assert!(so.contains("product      : ZPD1202"), "{so}");
    assert!(so.contains("zpd profile  : ZPD1202"), "{so}");

    let m = run_clean_in(&dir, &["--no_elevate", "zpd", "match", "boot_fp.img"]);
    assert!(m.status.success(), "{}", text(&m));
    let mo = stdout(&m);
    assert!(
        mo.contains("fingerprint  : qti/zpd1202/zpd1202:12/"),
        "{mo}"
    );
    assert!(mo.contains("product      : ZPD1202"), "{mo}");
    assert!(mo.contains("zpd profile  : ZPD1202"), "{mo}");
    assert!(mo.contains("boot target  : vendor_boot"), "{mo}");

    let pre = run_clean_in(&dir, &["--no_elevate", "zpd", "preloaders"]);
    assert!(pre.status.success(), "{}", text(&pre));
    let po = stdout(&pre);
    assert!(po.contains("e5e8d56e23d891d6"), "{po}");
    assert!(po.contains("Hera_release"), "{po}");
    assert!(po.contains("ZPD1203"), "{po}");
}
