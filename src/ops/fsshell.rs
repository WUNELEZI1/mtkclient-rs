//! `fs_shell`: read-only browsing of file systems inside images (capability-driven).
//!
//! Declares `StorageRead` (performs no writes) and delegates "read partition" to `Session`,
//! so real devices and simulation share the same parsing logic.
//!
//! Usage (non-interactive):
//! - `fs_shell boot ls [path]`   — list boot ramdisk (cpio) entries
//! - `fs_shell boot cat <path>`  — print a file inside the ramdisk
//! - `fs_shell boot info`        — boot header info
//! - `fs_shell proinfo show`     — parse proinfo NV data
//!
//! The interactive shell (`fs_shell boot` with no arguments) is still provided by `cmd::io::cmd_imgshell`.

use log::info;

use super::{Op, OpCtx, OpOutcome};
use crate::core::capability::{Capability, CapabilitySet};
use crate::format::boot::{decompress, parse as parse_boot, parse_cpio};

mod browse;
mod repl;
mod verify;

#[cfg(test)]
#[path = "fsshell/tests.rs"]
mod tests;
#[cfg(test)]
mod tests_m7;

pub use browse::DEFAULT_DM_SECTOR_SIZE;
pub use repl::cmd_fs_shell_decrypt;
// Helpers shared by the sibling submodules and by the tests (`use super::*`).
pub(crate) use browse::{browse_decrypted_userdata, browse_decrypted_userdata_ex, read_image_at};
pub(crate) use verify::{verify_key_layers, verify_structure};
// Path/CRC helpers are only referenced from the unit tests.
#[cfg(test)]
pub(crate) use repl::{
    ENV_FBE_KEY, ENV_METADATA_KEY, join_path, key64_from, normalize_path, resolve_key_hex,
};
#[cfg(test)]
pub(crate) use verify::{crc32c, detect_content_magic};

/// Browse target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsTarget {
    Boot,
    Proinfo,
    /// Raw userdata partition: superblock / encryption triage only (no decrypt).
    Userdata,
}

/// Bytes of userdata needed for superblock + fscrypt feature triage.
/// We never load the whole (multi-GB) partition into memory.
const USERDATA_SAMPLE_LEN: u64 = 16 * 1024;

/// Read-only browse action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsAction {
    Info,
    List(String),
    Cat(String),
    Show,
}

pub struct FsShellOp {
    pub target: FsTarget,
    /// Direct image file (offline); when None, read from the device partition
    pub file: Option<String>,
    pub action: FsAction,
    /// Optional 64-byte dm-default-key metadata key (hex-decoded by the CLI).
    /// When present on a `Userdata` target, the physical read is wrapped with
    /// an AES-256-XTS decrypting adapter (gate 1) before ext4 parsing, so the
    /// explorer sees the plaintext filesystem structure. `None` keeps the
    /// legacy superblock-only triage.
    pub metadata_key: Option<[u8; 64]>,
}

impl FsShellOp {
    fn load(&self, ctx: &mut OpCtx<'_>) -> Result<Vec<u8>, String> {
        if let Some(f) = &self.file {
            if self.target == FsTarget::Userdata {
                // Read only the superblock sample from a potentially huge image.
                use std::io::Read as _;
                let mut file =
                    std::fs::File::open(f).map_err(|e| format!("Failed to open {}: {}", f, e))?;
                let mut buf = vec![0u8; USERDATA_SAMPLE_LEN as usize];
                let n = file
                    .read(&mut buf)
                    .map_err(|e| format!("Failed to read {}: {}", f, e))?;
                buf.truncate(n);
                return Ok(buf);
            }
            return std::fs::read(f).map_err(|e| format!("Failed to read {}: {}", f, e));
        }
        let part = match self.target {
            FsTarget::Boot => "boot",
            FsTarget::Proinfo => "proinfo",
            FsTarget::Userdata => "userdata",
        };
        let span = ctx.session.find_partition(part)?;
        // userdata is multi-GB: only fetch the sample needed for triage.
        let want = if self.target == FsTarget::Userdata {
            USERDATA_SAMPLE_LEN.min(span.size)
        } else {
            span.size
        };
        info!(
            "Reading partition {}: 0x{:X} (got {} / {} bytes)",
            part, span.addr, want, span.size
        );
        // Block reads start at partition offset 0
        ctx.session.read_flash(span.addr, want)
    }
}
impl Op for FsShellOp {
    fn name(&self) -> &'static str {
        "fs_shell"
    }

    fn required_caps(&self) -> CapabilitySet {
        CapabilitySet::EMPTY
            .with(Capability::StorageRead)
            .with(Capability::GptParsed)
    }

    fn run(&self, ctx: &mut OpCtx<'_>) -> Result<OpOutcome, String> {
        // Gate-1 decrypted browsing: only for an offline image with a supplied
        // metadata key. Positioned reads are needed, so a live-device source
        // (file = None) intentionally stays on the triage path.
        if self.target == FsTarget::Userdata
            && let (Some(key), Some(file)) = (&self.metadata_key, &self.file)
        {
            return browse_decrypted_userdata(file, key, &self.action);
        }
        let data = self.load(ctx)?;
        match self.target {
            FsTarget::Boot => {
                let bi =
                    parse_boot(&data).map_err(|e| format!("boot header parse failed: {}", e))?;
                let start = bi.ramdisk_off as usize;
                let end = start + bi.ramdisk_size as usize;
                let ramdisk = data
                    .get(start..end)
                    .ok_or_else(|| "ramdisk range exceeds image length".to_string())?;
                let raw = if bi.ramdisk_size == 0 {
                    Vec::new()
                } else {
                    decompress(ramdisk).unwrap_or_else(|_| ramdisk.to_vec())
                };
                let entries = parse_cpio(&raw).map_err(|e| format!("cpio parse failed: {}", e))?;

                match &self.action {
                    FsAction::Info => {
                        println!("  boot version: {:?}", bi.version);
                        println!("  page size  : {}", bi.page_size);
                        println!(
                            "  kernel  : off=0x{:X} size={}",
                            bi.kernel_off, bi.kernel_size
                        );
                        println!(
                            "  ramdisk : off=0x{:X} size={}",
                            bi.ramdisk_off, bi.ramdisk_size
                        );
                        println!("  cmdline : {}", bi.cmdline);
                        Ok(OpOutcome {
                            summary: format!(
                                "boot header parsed ({} ramdisk entries)",
                                entries.len()
                            ),
                            artifacts: Vec::new(),
                            facts: vec![("entries".into(), entries.len().to_string())],
                        })
                    }
                    FsAction::List(path) => {
                        let prefix = path.trim_matches('/');
                        let mut n = 0;
                        for e in &entries {
                            let name = e.name.trim_start_matches('/');
                            if prefix.is_empty() || name.starts_with(prefix) {
                                println!("{:>10}  {}", e.data.len(), e.name);
                                n += 1;
                            }
                        }
                        Ok(OpOutcome {
                            summary: format!("Listed {} entries (filter: '{}')", n, prefix),
                            artifacts: Vec::new(),
                            facts: vec![("listed".into(), n.to_string())],
                        })
                    }
                    FsAction::Cat(path) => {
                        let want = path.trim_start_matches('/');
                        let e = entries
                            .iter()
                            .find(|e| e.name.trim_start_matches('/') == want)
                            .ok_or_else(|| format!("not present in ramdisk: {}", path))?;
                        print!("{}", String::from_utf8_lossy(&e.data));
                        Ok(OpOutcome {
                            summary: format!("Output {} ({} bytes)", e.name, e.data.len()),
                            artifacts: Vec::new(),
                            facts: vec![("bytes".into(), e.data.len().to_string())],
                        })
                    }
                    FsAction::Show => Err("boot target does not support show".to_string()),
                }
            }
            FsTarget::Proinfo => {
                if !matches!(self.action, FsAction::Show | FsAction::Info) {
                    return Err("proinfo target only supports show".to_string());
                }
                let pi = crate::format::proinfo::parse(&data).map_err(|e| e.to_string())?;
                if let Some(m) = &pi.magic {
                    println!("  magic  : {}", m);
                }
                if let Some(v) = pi.version {
                    println!("  version: {}", v);
                }
                for b in pi.blocks.iter().chain(pi.scan.iter()) {
                    println!(
                        "    {:<20} offset=0x{:X} length={}",
                        b.name, b.offset, b.length
                    );
                }
                let n = pi.blocks.len() + pi.scan.len();
                Ok(OpOutcome {
                    summary: format!("proinfo parsed ({} entries)", n),
                    artifacts: Vec::new(),
                    facts: vec![("entries".into(), n.to_string())],
                })
            }
            FsTarget::Userdata => {
                let info = crate::crypto::layout::inspect_userdata(&data)
                    .map_err(|e| format!("userdata layout parse failed: {e:?}"))?;
                println!("  superblock : {:?}", info.kind);
                println!("  magic      : 0x{:08X}", info.magic);
                println!("  fscrypt    : {}", info.fscrypt_feature);
                println!("  description : {}", info.note);
                println!(
                    "  -- Note -- if fscrypt=true or magic is unrecognized, this image is ciphertext;"
                );
                println!(
                    "            This command only triages; it does not decrypt (a KeyProvider must supply keys)."
                );
                Ok(OpOutcome {
                    summary: format!(
                        "userdata layout: {:?}, fscrypt={}",
                        info.kind, info.fscrypt_feature
                    ),
                    artifacts: Vec::new(),
                    facts: vec![
                        ("kind".into(), format!("{:?}", info.kind)),
                        ("fscrypt".into(), info.fscrypt_feature.to_string()),
                    ],
                })
            }
        }
    }
}
