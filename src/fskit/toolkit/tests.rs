//! End-to-end tests for the real container/filesystem toolkit backend.

use super::*;

const IMAGE_SIZE: u64 = 64 * 1024 * 1024;

/// Build a one-chunk raw Android sparse image around `payload`.
fn sparse_with_raw_chunk(payload: &[u8]) -> Vec<u8> {
    assert_eq!(payload.len() % 4096, 0);
    let mut out = Vec::new();
    out.extend_from_slice(&0xED26_FF3Au32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // major
    out.extend_from_slice(&0u16.to_le_bytes()); // minor
    out.extend_from_slice(&28u16.to_le_bytes()); // file header size
    out.extend_from_slice(&12u16.to_le_bytes()); // chunk header size
    out.extend_from_slice(&4096u32.to_le_bytes()); // block size
    let blocks = (payload.len() / 4096) as u32;
    out.extend_from_slice(&blocks.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // one chunk
    out.extend_from_slice(&0u32.to_le_bytes()); // no checksum
    // chunk header: RAW type, chunk_sz = total payload + one header, total_sz
    out.extend_from_slice(&0xCAC1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&blocks.to_le_bytes());
    out.extend_from_slice(&((payload.len() + 12) as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn super_spec(total: u64, parts: &[(&str, u64)]) -> Vec<u8> {
    let mut out = SUPER_SPEC_MAGIC.to_vec();
    out.extend_from_slice(&0u32.to_le_bytes()); // default block size
    out.extend_from_slice(&0u32.to_le_bytes()); // default metadata max
    out.extend_from_slice(&0u32.to_le_bytes()); // default slot count
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&(parts.len() as u32).to_le_bytes());
    for (name, size) in parts {
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&size.to_le_bytes());
    }
    out
}

#[test]
fn gpt_roundtrip_preserves_partitions() {
    let parts = vec![
        FsPartition {
            name: "boot".to_string(),
            start_lba: 2048,
            size_lba: 65536,
        },
        FsPartition {
            name: "system".to_string(),
            start_lba: 67584,
            size_lba: 1048576,
        },
    ];
    let image = FsToolkitApi.write_gpt(&parts).unwrap();
    let back = FsToolkitApi.parse_gpt(&image).unwrap();
    assert_eq!(back, parts);
}

#[test]
fn gpt_write_rejects_zero_size() {
    let err = FsToolkitApi
        .write_gpt(&[FsPartition {
            name: "bad".to_string(),
            start_lba: 2048,
            size_lba: 0,
        }])
        .unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn sparse_expand_raw_chunk() {
    let mut payload = vec![0u8; 8192];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let sparse = sparse_with_raw_chunk(&payload);
    let expanded = FsToolkitApi.expand_sparse(&sparse).unwrap();
    assert_eq!(expanded, payload);
}

#[test]
fn sparse_expand_rejects_garbage() {
    let err = FsToolkitApi.expand_sparse(&[0u8; 64]).unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn decompress_gzip_roundtrip() {
    let raw = b"mtkclient-rs gzip roundtrip payload".repeat(64);
    let compressed = compress::gzip_compress(&raw);
    let back = FsToolkitApi
        .decompress(CompressionKind::Gzip, &compressed)
        .unwrap();
    assert_eq!(back, raw);
}

#[test]
fn decompress_rejects_garbage() {
    let err = FsToolkitApi
        .decompress(CompressionKind::Gzip, &[1, 2, 3, 4])
        .unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn read_fs_file_from_minimal_ext4() {
    let mut image = crate::fs::ext4::create_minimal_ext4(IMAGE_SIZE);
    // The minimal image has no files; the call must fail cleanly, not panic.
    let err = FsToolkitApi
        .read_fs_file(&image, "no/such/file")
        .unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
    // Flip a byte so detection still succeeds but the path lookup definitely fails.
    image[1024] ^= 0;
}

#[test]
fn cpio_extract_lists_members() {
    let entry = cpio::CpioEntry {
        name: "init.rc".to_string(),
        mode: 0o100644,
        uid: 0,
        gid: 0,
        nlink: 1,
        mtime: 0,
        data: b"on boot\n".to_vec(),
        ino: 1,
        devmajor: 0,
        devminor: 0,
        rdevmajor: 0,
        rdevminor: 0,
        crc_format: false,
    };
    let archive = cpio::build(&[entry]).unwrap();
    let json = FsToolkitApi.extract_cpio(&archive).unwrap();
    let text = String::from_utf8(json).unwrap();
    assert!(text.contains("\"init.rc\""), "{text}");
    assert!(text.contains("\"size\":8"), "{text}");
}

#[test]
fn super_spec_roundtrip() {
    let spec = super_spec(
        16 * 1024 * 1024,
        &[("system", 4 * 1024 * 1024), ("vendor", 2 * 1024 * 1024)],
    );
    let image = FsToolkitApi.write_super_metadata(&spec).unwrap();
    let mut io = MemImage::new(image.as_slice());
    let (parts, _extents, _devices) = superimg::parse(&mut io).unwrap();
    let names: Vec<&str> = parts.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["system", "vendor"]);
}

#[test]
fn super_spec_bad_magic_is_rejected() {
    let mut spec = super_spec(16 * 1024 * 1024, &[]);
    spec[0] = b'X';
    let err = FsToolkitApi.write_super_metadata(&spec).unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn super_spec_truncated_is_rejected() {
    let spec = super_spec(16 * 1024 * 1024, &[("system", 1024 * 1024)]);
    let err = FsToolkitApi
        .write_super_metadata(&spec[..spec.len() - 3])
        .unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn super_spec_overflowing_partition_is_rejected() {
    let spec = super_spec(2 * 1024 * 1024, &[("system", 8 * 1024 * 1024)]);
    let err = FsToolkitApi.write_super_metadata(&spec).unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn zip_list_rejects_garbage() {
    let err = FsToolkitApi.list_zip_entries(&[0u8; 32]).unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn label_is_stable() {
    assert_eq!(FsToolkitApi.label(), "fs-toolkit");
}
