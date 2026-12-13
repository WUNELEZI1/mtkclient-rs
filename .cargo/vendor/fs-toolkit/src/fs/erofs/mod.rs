//! erofs 文件系统（AOSP 新版 system 分区）：只读解析 + 从节点树构建。

pub mod reader;
pub mod writer;
pub use reader::ErofsReader;
pub use writer::ErofsWriter;
