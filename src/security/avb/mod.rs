//! Android Verified Boot vbmeta image parsing / rewriting.
//!
//! All structural parsing, descriptor decoding, flag patching and stripping are
//! delegated to `fs_toolkit::image::avb`; this module preserves the project-facing
//! type names and human-readable report format.

use std::fmt::Write as _;

pub const AVB_MAGIC: &[u8; 4] = b"AVB0";
pub const AVB_HEADER_SIZE: usize = fs_toolkit::image::avb::AVB_HEADER_SIZE;
pub const FLAG_HASHTREE_DISABLED: u32 = 0x01;
pub const FLAG_VERIFICATION_DISABLED: u32 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorTag {
    Property,
    Hashtree,
    Hash,
    KernelCmdline,
    ChainPartition,
    Unknown(u64),
}

impl From<u64> for DescriptorTag {
    fn from(v: u64) -> Self {
        match v {
            0 => Self::Property,
            1 => Self::Hashtree,
            2 => Self::Hash,
            3 => Self::KernelCmdline,
            4 => Self::ChainPartition,
            other => Self::Unknown(other),
        }
    }
}

impl DescriptorTag {
    pub fn tag_debug_name(&self) -> &'static str {
        match self {
            Self::Property => "Property",
            Self::Hashtree => "Hashtree",
            Self::Hash => "Hash",
            Self::KernelCmdline => "KernelCmdline",
            Self::ChainPartition => "ChainPartition",
            Self::Unknown(_) => "Unknown",
        }
    }

    fn name(self) -> String {
        match self {
            Self::Property => "Property".into(),
            Self::Hashtree => "Hashtree".into(),
            Self::Hash => "Hash".into(),
            Self::KernelCmdline => "Kernel Cmdline".into(),
            Self::ChainPartition => "Chain Partition".into(),
            Self::Unknown(v) => format!("Unknown ({v})"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Descriptor {
    pub tag: DescriptorTag,
    pub partition_name: Option<String>,
}

impl Descriptor {
    pub fn tag_debug_name(&self) -> &'static str {
        self.tag.tag_debug_name()
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct VbmetaHeader {
    pub required_libavb_version_major: u32,
    pub required_libavb_version_minor: u32,
    pub authentication_data_block_size: u64,
    pub auxiliary_data_block_size: u64,
    pub algorithm_type: u32,
    pub hash_offset: u64,
    pub hash_size: u64,
    pub signature_offset: u64,
    pub signature_size: u64,
    pub public_key_offset: u64,
    pub public_key_size: u64,
    pub public_key_metadata_offset: u64,
    pub public_key_metadata_size: u64,
    pub descriptors_offset: u64,
    pub descriptors_size: u64,
    pub rollback_index: u64,
    pub flags: u32,
    pub rollback_index_location: u32,
    pub release_string: String,
}

#[derive(Debug, Clone)]
pub struct VbmetaImage {
    pub header: VbmetaHeader,
    pub descriptors: Vec<Descriptor>,
    #[allow(dead_code)]
    pub auth_block: Vec<u8>,
    #[allow(dead_code)]
    pub aux_block: Vec<u8>,
    raw: Vec<u8>,
}

#[derive(Debug)]
pub enum AvbError {
    TooSmall,
    BadMagic,
    BadDescriptor,
}

impl std::fmt::Display for AvbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooSmall => write!(f, "Image too small for a vbmeta header (256 bytes)"),
            Self::BadMagic => write!(f, "Not a vbmeta format (AVB0 magic missing)"),
            Self::BadDescriptor => {
                write!(f, "vbmeta descriptor/block structure is invalid")
            }
        }
    }
}

impl std::error::Error for AvbError {}

impl VbmetaImage {
    pub fn parse(data: &[u8]) -> Result<Self, AvbError> {
        if data.len() < AVB_HEADER_SIZE {
            return Err(AvbError::TooSmall);
        }
        if &data[0..4] != AVB_MAGIC {
            return Err(AvbError::BadMagic);
        }
        let tk = fs_toolkit::image::avb::parse_header(data).map_err(|_| AvbError::BadDescriptor)?;
        let descs = tk.descriptors(data).map_err(|_| AvbError::BadDescriptor)?;
        let mut descriptors = Vec::with_capacity(descs.len());
        for d in descs {
            let tag = DescriptorTag::from(d.tag);
            let partition_name = match &d.kind {
                fs_toolkit::image::avb::AvbDescriptorKind::Hash(h) => {
                    Some(String::from_utf8_lossy(h.partition_name).into_owned())
                }
                fs_toolkit::image::avb::AvbDescriptorKind::Hashtree(h) => {
                    Some(String::from_utf8_lossy(h.partition_name).into_owned())
                }
                fs_toolkit::image::avb::AvbDescriptorKind::ChainPartition(c) => {
                    Some(String::from_utf8_lossy(c.partition_name).into_owned())
                }
                _ => None,
            };
            descriptors.push(Descriptor {
                tag,
                partition_name,
            });
        }
        let auth = tk.auth_block_range();
        let aux = tk.aux_block_range();
        Ok(Self {
            header: VbmetaHeader {
                required_libavb_version_major: tk.required_libavb_version_major,
                required_libavb_version_minor: tk.required_libavb_version_minor,
                authentication_data_block_size: tk.auth_block_size,
                auxiliary_data_block_size: tk.aux_block_size,
                algorithm_type: tk.algorithm_type,
                hash_offset: tk.hash_offset,
                hash_size: tk.hash_size,
                signature_offset: tk.signature_offset,
                signature_size: tk.signature_size,
                public_key_offset: tk.public_key_offset,
                public_key_size: tk.public_key_size,
                public_key_metadata_offset: tk.public_key_metadata_offset,
                public_key_metadata_size: tk.public_key_metadata_size,
                descriptors_offset: tk.descriptors_offset,
                descriptors_size: tk.descriptors_size,
                rollback_index: tk.rollback_index,
                flags: tk.flags,
                rollback_index_location: tk.rollback_index_location,
                release_string: String::from_utf8_lossy(&tk.release_string)
                    .trim_end_matches('\0')
                    .to_string(),
            },
            descriptors,
            auth_block: data[auth].to_vec(),
            aux_block: data[aux].to_vec(),
            raw: data.to_vec(),
        })
    }

    pub fn info(&self) -> String {
        let h = &self.header;
        let mut s = String::new();
        let _ = writeln!(
            s,
            "Minimum libavb version: {}.{}",
            h.required_libavb_version_major, h.required_libavb_version_minor
        );
        let _ = writeln!(s, "Header Size: {AVB_HEADER_SIZE} bytes");
        let _ = writeln!(s, "Release String: '{}'", h.release_string);
        let _ = writeln!(s, "Descriptors:");
        for d in &self.descriptors {
            match d.partition_name.as_deref() {
                Some(name) => {
                    let _ = writeln!(s, "  {}: {}", d.tag.name(), name);
                }
                None => {
                    let _ = writeln!(s, "  {}:", d.tag.name());
                }
            }
        }
        let _ = writeln!(s, "Algorithm Type: {}", h.algorithm_type);
        let _ = writeln!(s, "Rollback Index: {}", h.rollback_index);
        let _ = writeln!(s, "Rollback Index Location: {}", h.rollback_index_location);
        let _ = writeln!(s, "Flags: {}", h.flags);
        let _ = writeln!(
            s,
            "Hashtree disabled: {}",
            h.flags & FLAG_HASHTREE_DISABLED != 0
        );
        let _ = writeln!(
            s,
            "Verification disabled: {}",
            h.flags & FLAG_VERIFICATION_DISABLED != 0
        );
        s
    }

    pub fn disable_verification(&self, flags: u32) -> Vec<u8> {
        let mut out = self.raw.clone();
        let _ = fs_toolkit::image::avb::disable_verification(&mut out, flags);
        out
    }

    #[cfg(test)]
    pub fn strip_descriptors(&self, flags: u32) -> Vec<u8> {
        let mut out = self.raw.clone();
        let _ = fs_toolkit::image::avb::disable_verification(&mut out, flags);
        match fs_toolkit::image::avb::strip_hash_descriptors_len(&mut out) {
            Ok(len) => {
                out.truncate(len);
                out
            }
            Err(_) => out,
        }
    }
}

#[allow(dead_code)]
pub fn synthetic_vbmeta(flags: u32, partition_names: &[&str]) -> Vec<u8> {
    fs_toolkit::image::avb::synthetic_vbmeta(flags, partition_names).unwrap_or_default()
}

#[cfg(test)]
mod tests;
