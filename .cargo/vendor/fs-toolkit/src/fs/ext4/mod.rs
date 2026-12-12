//! ext4 文件系统：reader（只读遍历）+ writer（完整打包）。

pub mod reader;
pub mod writer;

pub use reader::Ext4Reader;
pub use writer::Ext4Writer;
