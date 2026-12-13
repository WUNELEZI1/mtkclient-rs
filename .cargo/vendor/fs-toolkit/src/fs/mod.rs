//! 文件系统层：ext4 / f2fs / erofs。

pub mod ext4;
pub mod erofs;
pub mod f2fs;

pub use ext4::{Ext4Reader, Ext4Writer};
pub use erofs::ErofsReader;
pub use f2fs::{create_minimal_f2fs, F2fsEraser, F2fsReader};
