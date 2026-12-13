//! 归档层：cpio newc（boot/recovery ramdisk）、ZIP（OTA payload 容器）。

pub mod cpio;
pub mod zip;

pub use cpio::{
    build as cpio_build, build_crc as cpio_build_crc, build_with as cpio_build_with,
    parse as cpio_parse, sum32 as cpio_sum32, CpioEntry, CpioFormat, BuildOptions, CRC_MAGIC,
    NEWC_MAGIC,
};

pub use zip::{ZipArchive, ZipEntry};
