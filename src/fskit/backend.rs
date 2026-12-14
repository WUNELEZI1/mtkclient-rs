//! Real [`FsBackend`] implementation backed by the vendored `fs_toolkit` crate.
//!
//! Division of labour stays exactly as the contract declares it: `fs_toolkit`
//! owns every low-level filesystem operation (detect / list / walk / stat /
//! xattr / by-inode raw reads / write-side rebuild / format / vendor_boot /
//! RSA verification). This module is only the adaptation layer — guard checks,
//! type mapping, error normalisation — so callers keep one stable interface
//! whether the stub or the real backend is wired.
//!
//! Invariants inherited from the stub and kept here:
//! - Guards run before any parsing, so a hostile declared size aborts before a
//!   large allocation happens.
//! - `sparse` is a container, not a filesystem: it is rejected with an explicit
//!   message instead of being parsed as one.
//! - An unrecognised image returns [`FsKind::Unknown`] rather than an error, so
//!   callers can layer their own diagnostics (contract item P1-3).

use fs_toolkit::api::{FsImage, FsKind as ToolkitKind, detect};
use fs_toolkit::crypto::rsa;
use fs_toolkit::fs::erofs::ErofsReader;
use fs_toolkit::fs::ext4::Ext4Reader;
use fs_toolkit::fs::f2fs::F2fsReader;
use fs_toolkit::image::vboot;
use fs_toolkit::io::MemImage;
use fs_toolkit::traits::{Content, Entry, EntryKind, FsReader, FsWriter, Node};
use fs_toolkit::{Error as ToolkitError, RandomRead, Result as ToolkitResult};

use super::fs_backend::FsBackend;
use super::guard;
use super::types::{DataUnit, FsEntry, FsKind};
use crate::error::FsError;

/// Magic of the overlay spec consumed by [`FsToolkitBackend::build_fs_image`].
///
/// Layout (little endian):
/// `"FSOV" | kind(u8) | total_size(u64) | node_count(u32) | node*`
/// where each node is `kind(u8) | mode(u16) | path_len(u32) | path | data_len(u32) | data`.
const SPEC_MAGIC: &[u8; 4] = b"FSOV";

/// Node kinds accepted by the overlay spec.
const SPEC_NODE_FILE: u8 = 0;
const SPEC_NODE_DIR: u8 = 1;
const SPEC_NODE_SYMLINK: u8 = 2;

/// Real backend. Zero-sized: all state lives in the image bytes.
#[derive(Debug, Clone, Copy, Default)]
pub struct FsToolkitBackend;

impl FsToolkitBackend {
    /// Normalise a toolkit error into [`FsError`].
    ///
    /// `fs_toolkit` exposes only a message (+ optional OS code) by design, so the
    /// structural classification stops at "invalid input" vs "I/O"; callers that
    /// need finer granularity match on the message tokens listed in
    /// `docs/FS_TOOLKIT_RS_BACKEND_REQUIREMENTS.md` (P1-1).
    fn map_err(err: ToolkitError) -> FsError {
        match err.os_code() {
            Some(_) => FsError::Io(err.message().to_string()),
            None => FsError::InvalidInput(err.message().to_string()),
        }
    }

    /// Run `f` on a detected [`FsImage`] sharing one memory reader.
    fn with_image<T>(
        image: &[u8],
        f: impl FnOnce(&FsImage, &mut dyn RandomRead) -> ToolkitResult<T>,
    ) -> Result<T, FsError> {
        guard::check_image_size("fs image", image.len() as u64)?;
        let mut io = MemImage::new(image);
        let img = FsImage::detect(&mut io).map_err(Self::map_err)?;
        f(&img, &mut io).map_err(Self::map_err)
    }

    /// Run `f` on the concrete reader for the detected filesystem.
    ///
    /// Needed for the by-inode API: those methods are not reachable through
    /// [`FsImage`], which only exposes path-based operations.
    fn with_reader<T>(
        image: &[u8],
        f: impl FnOnce(&mut dyn FsReader) -> ToolkitResult<T>,
    ) -> Result<T, FsError> {
        guard::check_image_size("fs image", image.len() as u64)?;
        let mut io = MemImage::new(image);
        let kind = detect(&mut io).map_err(Self::map_err)?;
        match kind {
            ToolkitKind::Ext4 => {
                let mut r = Ext4Reader::open(&mut io).map_err(Self::map_err)?;
                f(&mut r).map_err(Self::map_err)
            }
            ToolkitKind::F2fs => {
                let mut r = F2fsReader::open(&mut io).map_err(Self::map_err)?;
                f(&mut r).map_err(Self::map_err)
            }
            ToolkitKind::Erofs => {
                let mut r = ErofsReader::open(&mut io).map_err(Self::map_err)?;
                f(&mut r).map_err(Self::map_err)
            }
            ToolkitKind::Sparse => Err(Self::sparse_is_container()),
            // Upstream added an explicit Unknown arm; nothing can be parsed.
                        ToolkitKind::Unknown => Err(FsError::InvalidInput("unrecognized image type".to_string())),
        }
    }

    fn sparse_is_container() -> FsError {
                FsError::InvalidInput("sparse is a container; expand to a linear image before parsing the filesystem".to_string())
    }

    /// Rebuild an image from a node tree via the matching write-side backend.
    fn rebuild(kind: FsKind, nodes: &[Node], total_size: u64) -> Result<Vec<u8>, FsError> {
        let mut out = Vec::new();
        match kind {
            FsKind::Ext4 => fs_toolkit::fs::ext4::Ext4Writer
                .build(nodes, total_size, &mut out)
                .map_err(Self::map_err)?,
            FsKind::F2fs => fs_toolkit::fs::f2fs::F2fsWriter::new()
                .build(nodes, total_size, &mut out)
                .map_err(Self::map_err)?,
            FsKind::Erofs => fs_toolkit::fs::erofs::ErofsWriter::new()
                .build(nodes, total_size, &mut out)
                .map_err(Self::map_err)?,
            FsKind::Sparse => return Err(Self::sparse_is_container()),
            FsKind::Unknown => {
                return Err(FsError::InvalidInput(
                                        "cannot determine the target filesystem type".to_string(),
                ));
            }
        }
        Ok(out)
    }
}

impl FsBackend for FsToolkitBackend {
    fn label(&self) -> &'static str {
        "fs-toolkit"
    }

    fn detect_fs_kind(&self, image: &[u8]) -> Result<FsKind, FsError> {
        guard::check_image_size("fs image", image.len() as u64)?;
        let mut io = MemImage::new(image);
        match detect(&mut io) {
            Ok(kind) => Ok(map_kind(kind)),
            Err(_) => Ok(FsKind::Unknown),
        }
    }

    fn list_dir(&self, image: &[u8], path: &str) -> Result<Vec<FsEntry>, FsError> {
        let entries = Self::with_image(image, |img, io| img.list(io, path))?;
        guard::check_entry_count("dir entries", entries.len() as u64)?;
        Ok(entries.into_iter().map(map_entry).collect())
    }

    fn walk_tree(&self, image: &[u8]) -> Result<Vec<FsEntry>, FsError> {
        let entries = Self::with_image(image, |img, io| img.walk(io))?;
        guard::check_entry_count("walk entries", entries.len() as u64)?;
        Ok(entries.into_iter().map(map_entry).collect())
    }

    fn stat_entry(&self, image: &[u8], path: &str) -> Result<FsEntry, FsError> {
        let entry = Self::with_image(image, |img, io| img.stat(io, path))?;
        Ok(map_entry(entry))
    }

    fn read_file(&self, image: &[u8], path: &str) -> Result<Vec<u8>, FsError> {
        let data = Self::with_image(image, |img, io| img.read(io, path))?;
        guard::check_image_size("file content", data.len() as u64)?;
        Ok(data)
    }

    fn read_xattr(&self, image: &[u8], path: &str, name: &str) -> Result<Option<Vec<u8>>, FsError> {
        Self::with_image(image, |img, io| img.xattr(io, path, name))
    }

    fn raw_name_by_inode(&self, image: &[u8], inode: u64) -> Result<Vec<u8>, FsError> {
        Self::with_reader(image, |r| r.raw_name(inode))
    }

    fn xattr_by_inode(
        &self,
        image: &[u8],
        inode: u64,
        name: &str,
    ) -> Result<Option<Vec<u8>>, FsError> {
        Self::with_reader(image, |r| r.xattr_by_inode(inode, name))
    }

    fn read_by_inode(&self, image: &[u8], inode: u64) -> Result<Vec<u8>, FsError> {
        let data = Self::with_reader(image, |r| r.read_by_inode(inode))?;
        guard::check_image_size("inode content", data.len() as u64)?;
        Ok(data)
    }

    fn fscrypt_context_by_inode(&self, image: &[u8], inode: u64) -> Result<Vec<u8>, FsError> {
        let ctx = Self::with_reader(image, |r| r.fscrypt_context_by_inode(inode))?;
                ctx.ok_or_else(|| FsError::InvalidInput(format!("inode {inode} has no fscrypt policy context")))
    }

    fn fs_uuid(&self, image: &[u8]) -> Result<[u8; 16], FsError> {
        Self::with_reader(image, |r| r.fs_uuid())
    }

    fn read_inode_data_units(&self, image: &[u8], inode: u64) -> Result<Vec<DataUnit>, FsError> {
        let units = Self::with_reader(image, |r| r.read_inode_data_units(inode))?;
        guard::check_entry_count("data units", units.len() as u64)?;
        Ok(units)
    }

    fn build_fs_image(&self, kind: FsKind, spec: &[u8]) -> Result<Vec<u8>, FsError> {
        guard::check_image_size("overlay spec", spec.len() as u64)?;
        let parsed = parse_overlay_spec(spec)?;
        if parsed.kind != kind {
            return Err(FsError::InvalidInput(format!(
                                "filesystem {} declared by the spec does not match the target {}",
                parsed.kind.as_str(),
                kind.as_str()
            )));
        }
        guard::check_entry_count("overlay nodes", parsed.nodes.len() as u64)?;
        Self::rebuild(kind, &parsed.nodes, parsed.total_size)
    }

    fn format_fs_image(&self, kind: FsKind, total_size: u64) -> Result<Vec<u8>, FsError> {
        guard::check_image_size("format size", total_size)?;
        // The writer synthesises the root directory, so an empty node list is a
        // valid freshly formatted filesystem.
        Self::rebuild(kind, &[], total_size)
    }

    fn parse_vendor_boot(&self, image: &[u8]) -> Result<Vec<u8>, FsError> {
        guard::check_image_size("vendor_boot image", image.len() as u64)?;
        let hdr = vboot::parse_header(image).map_err(Self::map_err)?;
        Ok(vendor_boot_json(&hdr).into_bytes())
    }

    fn verify_signature(&self, data: &[u8], sig: &[u8], cert: &[u8]) -> Result<(), FsError> {
        guard::check_image_size("signed data", data.len() as u64)?;
        guard::check_image_size("signature", sig.len() as u64)?;
        guard::check_image_size("certificate", cert.len() as u64)?;
        let spki = rsa::extract_spki_from_cert(cert).map_err(Self::map_err)?;
        let (modulus, exponent) = rsa::parse_rsa_public_key_der(&spki).map_err(Self::map_err)?;
        rsa::verify_pkcs1_sha256(data, sig, &modulus, &exponent).map_err(Self::map_err)
    }
}

/// Map the toolkit filesystem enum into the contract enum.
fn map_kind(kind: ToolkitKind) -> FsKind {
    match kind {
        ToolkitKind::Ext4 => FsKind::Ext4,
        ToolkitKind::F2fs => FsKind::F2fs,
        ToolkitKind::Erofs => FsKind::Erofs,
        ToolkitKind::Sparse => FsKind::Sparse,
        ToolkitKind::Unknown => FsKind::Unknown,
    }
}

/// Map one toolkit entry into the contract entry (field-by-field, no invention).
fn map_entry(entry: Entry) -> FsEntry {
    FsEntry {
        name: entry.name,
        name_raw: entry.name_raw,
        path: entry.path,
        inode: entry.inode,
        is_dir: entry.kind == EntryKind::Dir,
        size: entry.size,
        mode: entry.mode,
    }
}

/// Parsed overlay spec.
struct OverlaySpec {
    kind: FsKind,
    total_size: u64,
    nodes: Vec<Node>,
}

/// Cursor over the spec bytes with bounds-checked reads.
struct SpecReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SpecReader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], FsError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.data.len())
                        .ok_or_else(|| FsError::InvalidInput("overlay spec truncated".to_string()))?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, FsError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, FsError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, FsError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, FsError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
}

/// Parse the `FSOV` overlay spec into a node tree.
fn parse_overlay_spec(spec: &[u8]) -> Result<OverlaySpec, FsError> {
    let mut r = SpecReader { data: spec, pos: 0 };
    if r.take(4)? != SPEC_MAGIC {
        return Err(FsError::InvalidInput(
                        "overlay spec bad magic (expected FSOV)".to_string(),
        ));
    }
    let kind = match r.u8()? {
        0 => FsKind::Ext4,
        1 => FsKind::F2fs,
        2 => FsKind::Erofs,
        other => {
            return Err(FsError::InvalidInput(format!(
                                "overlay spec invalid filesystem type: {other}"
            )));
        }
    };
    let total_size = r.u64()?;
    let count = r.u32()?;
    let mut nodes = Vec::with_capacity(count.min(4096) as usize);
    for _ in 0..count {
        let node_kind = r.u8()?;
        let mode = r.u16()?;
        let path_len = r.u32()? as usize;
        let path = String::from_utf8(r.take(path_len)?.to_vec())
                        .map_err(|_| FsError::InvalidInput("overlay path is not valid UTF-8".to_string()))?;
        let data_len = r.u32()? as usize;
        let data = r.take(data_len)?.to_vec();

        let (entry_kind, content, symlink_target) = match node_kind {
            SPEC_NODE_FILE => (EntryKind::File, Content::Inline(data), None),
            SPEC_NODE_DIR => (EntryKind::Dir, Content::None, None),
            SPEC_NODE_SYMLINK => (
                EntryKind::Symlink,
                Content::None,
                Some(String::from_utf8_lossy(&data).into_owned()),
            ),
            other => {
                return Err(FsError::InvalidInput(format!(
                                        "overlay invalid node type: {other}"
                )));
            }
        };
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        nodes.push(Node {
            entry: Entry {
                name,
                name_raw: path.as_bytes().to_vec(),
                path,
                kind: entry_kind,
                size: 0,
                mode,
                uid: 0,
                gid: 0,
                mtime: 0,
                inode: 0,
                symlink_target,
                xattrs: Default::default(),
            },
            content,
        });
    }
    Ok(OverlaySpec {
        kind,
        total_size,
        nodes,
    })
}

/// Serialise a vendor_boot header as a compact JSON object (bytes contract).
fn vendor_boot_json(hdr: &vboot::VendorBootHeader) -> String {
    format!(
        concat!(
            "{{\"version\":{},\"page_size\":{},\"header_size\":{},",
            "\"kernel_addr\":{},\"ramdisk_addr\":{},\"tags_addr\":{},\"dtb_addr\":{},",
            "\"name\":\"{}\",\"cmdline\":\"{}\",",
            "\"vendor_ramdisk\":{{\"offset\":{},\"size\":{}}},",
            "\"dtb\":{{\"offset\":{},\"size\":{}}},",
            "\"table\":{{\"offset\":{},\"size\":{}}},",
            "\"bootconfig\":{{\"offset\":{},\"size\":{}}},",
            "\"table_entry_num\":{},\"table_entry_size\":{}}}"
        ),
        hdr.version,
        hdr.page_size,
        hdr.header_size,
        hdr.kernel_addr,
        hdr.ramdisk_addr,
        hdr.tags_addr,
        hdr.dtb_addr,
        json_escape(&hdr.name),
        json_escape(&hdr.cmdline),
        hdr.vendor_ramdisk.offset,
        hdr.vendor_ramdisk.size,
        hdr.dtb.offset,
        hdr.dtb.size,
        hdr.table.offset,
        hdr.table.size,
        hdr.bootconfig.offset,
        hdr.bootconfig.size,
        hdr.table_entry_num,
        hdr.table_entry_size
    )
}

#[cfg(test)]
#[path = "backend/tests.rs"]
mod tests;

/// Escape the JSON-significant characters of a free-form string field.
fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out
}
