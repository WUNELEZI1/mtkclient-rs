//! 归档层：cpio newc（boot ramdisk 解析/改写）与 zip 读取（OTA payload 提取）。
//!
//! 这两个模块最初被仓库根目录的 `archive/` 忽略规则误伤，未能随分支入库；
//! 这里补齐实现，保证 vendored crate 可独立编译。

pub mod cpio;
pub mod zip;
