//! End-to-end tests for the real `fs_toolkit` backend.
//!
//! Every case drives the public [`FsBackend`] surface against real image bytes
//! produced either by the in-repo minimal image builders or by the backend's own
//! write side, so the contract is verified without mocks.

use super::*;

/// Append one overlay node to a spec buffer.
fn push_node(out: &mut Vec<u8>, kind: u8, mode: u16, path: &str, data: &[u8]) {
    out.push(kind);
    out.extend_from_slice(&mode.to_le_bytes());
    out.extend_from_slice(&(path.len() as u32).to_le_bytes());
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

/// Build a complete `FSOV` spec.
fn spec(kind: u8, total: u64, nodes: &[(u8, u16, &str, &[u8])]) -> Vec<u8> {
    let mut out = SPEC_MAGIC.to_vec();
    out.push(kind);
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&(nodes.len() as u32).to_le_bytes());
    for &(k, mode, path, data) in nodes {
        push_node(&mut out, k, mode, path, data);
    }
    out
}

const IMAGE_SIZE: u64 = 64 * 1024 * 1024;

#[test]
fn detect_minimal_ext4_returns_ext4() {
    let img = fs_toolkit::fs::ext4::format_empty(IMAGE_SIZE).unwrap();
    assert_eq!(FsToolkitBackend.detect_fs_kind(&img).unwrap(), FsKind::Ext4);
}

#[test]
fn detect_minimal_f2fs_returns_f2fs() {
    let img = fs_toolkit::fs::f2fs::create_minimal_f2fs(IMAGE_SIZE);
    assert_eq!(FsToolkitBackend.detect_fs_kind(&img).unwrap(), FsKind::F2fs);
}

#[test]
fn detect_garbage_returns_unknown() {
    // 4 KiB of zeroes: everything readable, no magic anywhere.
    let img = vec![0u8; 4096];
    assert_eq!(
        FsToolkitBackend.detect_fs_kind(&img).unwrap(),
        FsKind::Unknown
    );
}

#[test]
fn detect_tiny_input_returns_unknown() {
    // Too small to hold a superblock: detection must not panic.
    assert_eq!(
        FsToolkitBackend.detect_fs_kind(&[0u8; 8]).unwrap(),
        FsKind::Unknown
    );
}

#[test]
fn format_ext4_then_walk_is_empty() {
    let img = FsToolkitBackend
        .format_fs_image(FsKind::Ext4, IMAGE_SIZE)
        .unwrap();
    assert_eq!(FsToolkitBackend.detect_fs_kind(&img).unwrap(), FsKind::Ext4);
    let entries = FsToolkitBackend.walk_tree(&img).unwrap();
    // A freshly formatted image has no children under the root.
    assert!(entries.is_empty(), "unexpected entries: {entries:?}");
}

#[test]
fn build_spec_ext4_reads_back() {
    let spec = spec(
        0,
        IMAGE_SIZE,
        &[
            (SPEC_NODE_DIR, 0o040755, "system", &[]),
            (
                SPEC_NODE_FILE,
                0o100644,
                "system/build.prop",
                b"ro.test=1\n",
            ),
        ],
    );
    let img = FsToolkitBackend
        .build_fs_image(FsKind::Ext4, &spec)
        .unwrap();
    assert_eq!(FsToolkitBackend.detect_fs_kind(&img).unwrap(), FsKind::Ext4);
    let data = FsToolkitBackend
        .read_file(&img, "system/build.prop")
        .unwrap();
    assert_eq!(data, b"ro.test=1\n");
    let st = FsToolkitBackend.stat_entry(&img, "system").unwrap();
    assert!(st.is_dir);
}

#[test]
fn build_spec_f2fs_reads_back() {
    let spec = spec(1, IMAGE_SIZE, &[(SPEC_NODE_FILE, 0o100644, "ro.x", b"abc")]);
    let img = FsToolkitBackend
        .build_fs_image(FsKind::F2fs, &spec)
        .unwrap();
    assert_eq!(FsToolkitBackend.detect_fs_kind(&img).unwrap(), FsKind::F2fs);
    assert_eq!(FsToolkitBackend.read_file(&img, "ro.x").unwrap(), b"abc");
}

#[test]
fn build_spec_kind_mismatch_is_rejected() {
    let spec = spec(0, IMAGE_SIZE, &[]);
    let err = FsToolkitBackend
        .build_fs_image(FsKind::F2fs, &spec)
        .unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn spec_bad_magic_is_rejected() {
    let mut bad = spec(0, IMAGE_SIZE, &[]);
    bad[0] = b'X';
    let err = FsToolkitBackend
        .build_fs_image(FsKind::Ext4, &bad)
        .unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn spec_truncated_is_rejected() {
    let full = spec(0, IMAGE_SIZE, &[(SPEC_NODE_FILE, 0o100644, "a", b"xyz")]);
    let truncated = &full[..full.len() - 2];
    let err = FsToolkitBackend
        .build_fs_image(FsKind::Ext4, truncated)
        .unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn format_sparse_is_rejected() {
    let err = FsToolkitBackend
        .format_fs_image(FsKind::Sparse, IMAGE_SIZE)
        .unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn sparse_image_is_not_parsed_as_filesystem() {
    // Android sparse magic, nothing else.
    let mut img = vec![0u8; 4096];
    img[0..4].copy_from_slice(&0xED26_FF3Au32.to_le_bytes());
    assert_eq!(
        FsToolkitBackend.detect_fs_kind(&img).unwrap(),
        FsKind::Sparse
    );
    let err = FsToolkitBackend.walk_tree(&img).unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn vendor_boot_garbage_is_rejected() {
    let img = vec![0u8; 2048];
    let err = FsToolkitBackend.parse_vendor_boot(&img).unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn signature_with_garbage_cert_is_rejected() {
    let err = FsToolkitBackend
        .verify_signature(b"payload", &[0u8; 256], &[0u8; 512])
        .unwrap_err();
    assert!(
        matches!(err, FsError::InvalidInput(_) | FsError::Io(_)),
        "{err:?}"
    );
}

#[test]
fn fs_uuid_matches_superblock_bytes() {
    let img = FsToolkitBackend
        .format_fs_image(FsKind::Ext4, IMAGE_SIZE)
        .unwrap();
    let uuid = FsToolkitBackend.fs_uuid(&img).unwrap();
    // ext4 superblock starts at byte 1024; s_uuid lives at offset 0x68 inside it.
    // The backend must report the on-disk bytes verbatim, whatever they are: the
    // writer does not synthesise a random UUID, so asserting "non-zero" would test
    // the writer instead of the reader.
    let raw = &img[1024 + 0x68..1024 + 0x68 + 16];
    assert_eq!(uuid.as_slice(), raw);
}
