//! 镜像层：sparse / gpt / super(lp_metadata) / bootimg。

pub mod sparse;
pub mod gpt;
pub mod superimg;
pub mod bootimg;
pub mod vboot;
pub mod sha256;
pub mod payload;

pub use sparse::{Crc32, SparseChunk, SparseError, SparseImage, SPARSE_MAGIC};
pub use gpt::{GptEntry, GptTable, GUID_EFI, GUID_LINUX_FS};
pub use superimg::{
    build_super, build_super_with_data, LpBlockDeviceSpec, LpExtent, LpGroupSpec, LpMetadataSpec,
    LpPartition, LpPartitionSpec, LpPlaced, LpTranslator, LP_ATTR_READONLY, LP_ATTR_SLOT_SUFFIXED,
    LP_HEADER_MAGIC,
};
pub use bootimg::{
    open as bootimg_open, unpack as bootimg_unpack, repack as bootimg_repack, BootHeader,
    Part as BootPart, Version as BootVersion, PART_NAMES as BOOT_PART_NAMES,
};
pub use vboot::{
    open as vboot_open, unpack as vboot_unpack, repack as vboot_repack, RamdiskEntry,
    RamdiskType, VendorBootHeader, PART_NAMES as VENDOR_BOOT_PART_NAMES,
};
pub use payload::{
    Extent as PayloadExtent, InstallOp as PayloadInstallOp, Manifest as PayloadManifest,
    PartitionUpdate as PayloadPartition, Payload,
};
