//! 回归防护：vendored fs-toolkit 的 zstd Huffman 解码必须是修复版。
//!
//! 该样本（偏斜分布、FSE 压缩 Huffman 权重、含尾部隐含符号）在缺陷版会
//! 解出「长度正确但字节错误」的数据；修复按权威 HUF_readStats_body +
//! FSE_decompress tail 语义实现。此测试锁定 vendored 副本不被盲同步回退。

use std::path::PathBuf;

fn fixture_path(name: &str) -> PathBuf {
    // 复用工作区 fs_toolkit-rs 的第0批回归 fixture。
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

    let decoded = fs_toolkit::compress::zstd_decompress(&compressed).expect("zstd 解压应成功");
    assert_eq!(decoded.len(), expected.len(), "解压长度不符");
    assert_eq!(
        decoded, expected,
        "解压字节与期望不符（Huffman 权重解码缺陷回归）"
    );
}
