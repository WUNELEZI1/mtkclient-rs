//! Regression guard: the vendored fs-toolkit zstd Huffman decoder must be the fixed version.
//!
//! This sample (skewed distribution, FSE-compressed Huffman weights, trailing implicit symbol) yields
//! data that is "correct in length but wrong in bytes" on the buggy version; the fix follows the
//! authoritative HUF_readStats_body + FSE_decompress tail semantics. This test locks the vendored copy against blind re-sync regressions.

use std::path::PathBuf;

fn fixture_path(name: &str) -> PathBuf {
    // Reuse the batch-0 regression fixture from the sibling fs_toolkit-rs workspace.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("fs_toolkit-rs/tests/fixtures/zstd")
        .join(name)
}

#[test]
fn vendored_zstd_huffman_fse_weights_decodes_exactly() {
    let compressed = std::fs::read(fixture_path("huff_fse_o60.zst")).expect("fixture zst");
    let expected = std::fs::read(fixture_path("huff_fse_o60.plain")).expect("fixture plain");

    let decoded = fs_toolkit::compress::zstd_decompress(&compressed)
        .expect("zstd decompression should succeed");
    assert_eq!(
        decoded.len(),
        expected.len(),
        "decompressed length mismatch"
    );
    assert_eq!(
        decoded, expected,
        "decompressed bytes differ from expected (Huffman weight decoding regression)"
    );
}
