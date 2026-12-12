//! 自研压缩：lz4 block/legacy/frame、DEFLATE/gzip、bzip2、xz、zstd —— 全部零依赖。
//! lz4（block/legacy/frame）与 gzip 含**压缩写侧**；bzip2/xz/zstd 目前仅解压。
//! boot ramdisk 支持 gzip / lz4-legacy / lz4-frame / xz / 未压缩。

pub mod lz4;
pub mod deflate;
pub mod crc32c;
pub mod bzip2;
pub mod zstd;
pub(crate) mod lzma;
pub(crate) mod zstd_block;
pub(crate) mod xxhash;

pub use lz4::{
    compress_block as lz4_block_compress,
    compress_frame as lz4_frame_compress,
    compress_legacy as lz4_legacy_compress,
    decompress as lz4_decompress,
    decompress_legacy as lz4_legacy_decompress,
    decompress_frame as lz4_frame_decompress,
};
pub use deflate::{
    inflate as deflate_inflate, gzip_decompress, deflate_compress, gzip_compress,
};
pub use bzip2::decompress as bzip2_decompress;
pub use zstd::{compress as zstd_compress, decompress as zstd_decompress};
pub use xz::compress as xz_compress;

/// 按数据头 magic 自动识别并解压 boot ramdisk / erofs 内容。
pub fn decompress_auto(data: &[u8]) -> crate::error::Result<Vec<u8>> {
    if data.len() >= 2 && data[0] == 0x1F && data[1] == 0x8B {
        return gzip_decompress(data);
    }
    if data.len() >= 4 {
        let m = u32::from_le_bytes(data[0..4].try_into().unwrap());
        if m == 0x184C_2102 {
            return lz4_legacy_decompress(data);
        }
        if m == 0x184D_2204 {
            return lz4_frame_decompress(data);
        }
        if data[0..4] == [0xFD, 0x37, 0x7A, 0x58] {
            return crate::compress::xz::decompress(data);
        }
        // zstd frame magic 0xFD2FB528（LE 字节序 28 B5 2F FD）
        if data[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
            return zstd::decompress(data);
        }
    }
    // 未压缩：原样返回。
    Ok(data.to_vec())
}

pub mod xz;
