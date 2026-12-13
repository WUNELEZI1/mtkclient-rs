//! # FsToolkit-rs
//!
//! 零第三方依赖、全部自研的 Android 文件系统 / 镜像读写擦工具链。
//! 目标平台 Windows x86_64、nightly + edition 2024；亦可 host 侧跑回归测试。
//!
//! 定位：可被其他项目直接依赖的文件系统/镜像处理库。价值在公开 API，不在可执行文件。
//!
//! 分层：
//! - [`api`]：**高层统一入口**（探测/读取/提取/改写/写回），其他项目首选。
//! - [`error`] / [`io`] / [`traits`] / [`xattr`]：核心抽象（随机读 IO、统一读写擦 trait）。
//! - [`image`]：镜像层（sparse / gpt / super lp_metadata / bootimg / vendor_boot / payload）。
//! - [`fs`]：文件系统层（ext4 / f2fs / erofs）。
//! - [`compress`]：自研压缩（lz4 / DEFLATE / gzip / bzip2 / xz / zstd / xxhash；lz4 与 gzip 含压缩写侧）。
//! - [`archive`]：归档层（cpio newc，boot ramdisk 解析/改写；zip 读取）。

pub mod api;
pub mod error;
pub mod io;
pub mod traits;
pub mod xattr;

pub mod image;
pub mod fs;
pub mod compress;
pub mod archive;
pub mod crypto;

pub use error::{Error, Result};
pub use io::{FileImage, MemImage, RandomRead};
pub use traits::{Content, Entry, EntryKind, FsEraser, FsReader, FsWriter, Node};
pub use api::{AttrPatch, FsImage, FsKind, Overlay};
