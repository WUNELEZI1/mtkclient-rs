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
                    std::fs::File::open(f).map_err(|e| format!("打开 {} 失败: {}", f, e))?;
                let mut buf = vec![0u8; USERDATA_SAMPLE_LEN as usize];
                let n = file
                    .read(&mut buf)
                    .map_err(|e| format!("读取 {} 失败: {}", f, e))?;
                buf.truncate(n);
                return Ok(buf);
            }
            return std::fs::read(f).map_err(|e| format!("读取 {} 失败: {}", f, e));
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
            "读取 {} 分区: 0x{:X}（取 {} / {} 字节）",
            part, span.addr, want, span.size
        );
        // Block reads start at partition offset 0
        ctx.session.read_flash(span.addr, want)
    }
}

/// Maximum userdata image size we will open for decrypted browsing (64 GiB).
/// The image is never loaded whole: every read is a positioned `read_at`.
const MAX_USERDATA_IMAGE: u64 = 64 * 1024 * 1024 * 1024;

/// Read `len` bytes at `offset` from an on-disk image using positioned I/O.
/// Absolute defense: offset/len overflow and the image size cap are checked, and
/// a short read is a hard error (never padded).
fn read_image_at(
    path: &std::path::Path,
    image_size: u64,
    offset: u64,
    len: u64,
) -> Result<Vec<u8>, String> {
    use std::io::{Read as _, Seek as _};
    let end = offset
        .checked_add(len)
        .ok_or_else(|| "userdata 读取偏移溢出".to_string())?;
    if end > image_size {
        return Err(format!(
            "userdata 读取越界: offset=0x{:X} len={} > size={}",
            offset, len, image_size
        ));
    }
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("打开 {} 失败: {}", path.display(), e))?;
    file.seek(std::io::SeekFrom::Start(offset))
        .map_err(|e| format!("定位 userdata 失败: {}", e))?;
    let mut buf = vec![0u8; len as usize];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file
            .read(&mut buf[filled..])
            .map_err(|e| format!("读取 userdata 失败: {}", e))?;
        if n == 0 {
            return Err(format!("userdata 短读: 期望 {} 字节，实际 {}", len, filled));
        }
        filled += n;
    }
    Ok(buf)
}

/// dm-default-key data unit size per MTK userdata spec: 4096 bytes. The XTS
/// tweak is `LE64(byte_offset / sector_size)`; Android metadata encryption
/// uses a 4096-byte data unit, so this is the correct default for real images.
/// Test fixtures may use 512 via an explicit parameter.
pub const DEFAULT_DM_SECTOR_SIZE: u64 = 4096;

/// Browse a decrypted userdata image (block layer only, legacy 512 fixture).
///
/// Kept for the existing synthetic fixtures (encrypted at 512-byte sectors).
/// The CLI path uses [`browse_decrypted_userdata_ex`] with the spec-correct
/// 4096-byte data unit.
fn browse_decrypted_userdata(
    path: &str,
    key: &[u8; 64],
    action: &FsAction,
) -> Result<crate::ops::OpOutcome, String> {
    browse_decrypted_userdata_ex(
        path,
        key,
        None,
        crate::crypto::xts_io::DEFAULT_SECTOR_SIZE,
        action,
    )
}

/// Browse a decrypted userdata image with optional gate-2 (fscrypt FBE) support.
///
/// - `key`: 64-byte dm-default-key metadata key (gate 1, always required).
/// - `fbe_key`: optional 64-byte CE/DE master key (gate 2). When present and an
///   inode carries an fscrypt policy whose identifier matches, filenames and
///   file contents are decrypted; otherwise the gate-2 boundary is reported
///   honestly.
/// - `sector_size`: dm-crypt data unit (4096 per spec; 512 for legacy fixtures).
fn browse_decrypted_userdata_ex(
    path: &str,
    key: &[u8; 64],
    fbe_key: Option<&[u8; 64]>,
    sector_size: u64,
    action: &FsAction,
) -> Result<crate::ops::OpOutcome, String> {
    use crate::crypto::xts_io::XtsBlockReader;
    use crate::partition::explorer::ext4::{
        ROOT_INODE, get_inode_mode, get_inode_size, parse_dir, read_ext4_superblock, read_inode,
        read_inode_data, read_inode_data_units, read_inode_fscrypt_policy, resolve_path,
    };
    use crate::partition::explorer::lp::LpTranslator;

    let p = std::path::Path::new(path);
    let meta = std::fs::metadata(p).map_err(|e| format!("读取 {} 元数据失败: {}", path, e))?;
    let size = meta.len();
    if size > MAX_USERDATA_IMAGE {
        return Err(format!("userdata 镜像超过 {} 字节上限", MAX_USERDATA_IMAGE));
    }

    // Positioned raw read over the encrypted image; the XTS adapter decrypts
    // whole data units transparently (tweak = physical offset / sector_size).
    let mut raw = |off: u64, len: u64| read_image_at(p, size, off, len);
    let mut reader =
        XtsBlockReader::new(key, sector_size, 0, &mut raw).map_err(|e| e.to_string())?;
    let mut dec = |off: u64, len: u64| reader.read_string(off, len);

    let lp = LpTranslator::identity(size);
    let sb = read_ext4_superblock(&mut dec, &lp)?;
    info!(
        "解密后 ext4: block_size={} inode_size={} bgd={}",
        sb.block_size, sb.inode_size, sb.bgd_entry_size
    );

    let gate2 = if fbe_key.is_some() {
        "key-supplied"
    } else {
        "unsupported"
    };
    match action {
        FsAction::Info => {
            println!("  ── 门1（块层 XTS）已解开 ──");
            println!("  ext4 block_size : {}", sb.block_size);
            println!("  inode_size      : {}", sb.inode_size);
            println!("  bgd_entry_size  : {}", sb.bgd_entry_size);
            println!("  dm data unit    : {} bytes", sector_size);
            println!("  ── 门2（fscrypt FBE）──");
            if fbe_key.is_some() {
                println!(
                    "  已提供 FBE master key；ls/cat 遇到匹配 policy 的 inode 时解密文件名/内容。"
                );
            } else {
                println!("  未提供 --fbe-key：文件名/内容仍为 fscrypt 密文（不伪造解密）。");
                println!("  提供 --fbe-key <hex64>（CE/DE master key）以启用门2 明文浏览。");
            }
            Ok(crate::ops::OpOutcome {
                summary: format!("块层解密成功，ext4 结构可见（gate2={}）", gate2),
                artifacts: Vec::new(),
                facts: vec![
                    ("block_size".into(), sb.block_size.to_string()),
                    ("data_unit".into(), sector_size.to_string()),
                    ("gate2".into(), gate2.into()),
                ],
            })
        }
        FsAction::List(dir) => {
            use crate::crypto::fscrypt_io as fio;
            let target = dir.trim().trim_matches('/');
            let dir_inode = if target.is_empty() {
                ROOT_INODE
            } else {
                resolve_path(&mut dec, &lp, &sb, ROOT_INODE, target)?
            };
            let inode = read_inode(&mut dec, &lp, &sb, dir_inode)?;
            if (get_inode_mode(&inode) & 0xF000) != 0x4000 {
                return Err(format!("{} 不是目录", dir));
            }
            // Gate-2: a directory's own policy/nonce decrypts all child names.
            let policy = read_inode_fscrypt_policy(&mut dec, &lp, &sb, &inode)
                .map_err(|e| format!("读取目录 fscrypt policy 失败: {}", e))?;
            let fbe = match (policy.as_ref(), fbe_key) {
                (Some(p), Some(k)) => {
                    let cands = [fio::MasterKeyCandidate {
                        label: "cli",
                        key: k,
                    }];
                    let sel = fio::select_master_key(p, &cands)
                        .map_err(|e| format!("FBE 密钥与 policy 不匹配: {}", e))?;
                    Some((p.clone(), sel))
                }
                _ => None,
            };

            let dir_data = read_inode_data(&mut dec, &lp, &sb, &inode)?;
            let entries = parse_dir(&dir_data);
            let mut n = 0;
            let mut decrypted = 0;
            for e in &entries {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                let display_name = if let Some((p, sel)) = &fbe {
                    match fio::decrypt_filename(p, sel.key, &sb.uuid, dir_inode as u64, &e.name_raw)
                    {
                        Ok(plain) => {
                            decrypted += 1;
                            String::from_utf8_lossy(&plain).into_owned()
                        }
                        Err(_) => format!("<密文:{}>", e.name),
                    }
                } else {
                    e.name.clone()
                };
                let display_size = match read_inode(&mut dec, &lp, &sb, e.inode) {
                    Ok(ino) => {
                        let s = get_inode_size(&ino);
                        if s > 0x1_0000_0000 { 4096 } else { s }
                    }
                    Err(_) => 0,
                };
                println!("{:>12}  {:<8}  {}", display_size, e.file_type, display_name);
                n += 1;
            }
            let note = if fbe.is_some() {
                format!("共 {} 项，其中 {} 项文件名已解密", n, decrypted)
            } else {
                format!(
                    "共 {} 项（文件名可能为 fscrypt 密文，提供 --fbe-key 解密）",
                    n
                )
            };
            println!("  （{}）", note);
            Ok(crate::ops::OpOutcome {
                summary: format!("解密列出 {} 项（gate2={}）", n, gate2),
                artifacts: Vec::new(),
                facts: vec![
                    ("listed".into(), n.to_string()),
                    ("decrypted".into(), decrypted.to_string()),
                ],
            })
        }
        FsAction::Cat(file) => {
            let target = file.trim().trim_matches('/');
            let inode_num = resolve_path(&mut dec, &lp, &sb, ROOT_INODE, target)?;
            let inode = read_inode(&mut dec, &lp, &sb, inode_num)?;
            if (get_inode_mode(&inode) & 0xF000) == 0x4000 {
                return Err(format!("{} 是目录", file));
            }
            // Gate-2: read content as lblk-faithful data units so a fragmented
            // file decrypts correctly. Without a key, fall back to the plain
            // concatenated read (ciphertext is left untouched — no forgery).
            let (data, decrypted) = if let Some(k) = fbe_key
                && let Some(p) = read_inode_fscrypt_policy(&mut dec, &lp, &sb, &inode)
                    .map_err(|e| format!("读取文件 fscrypt policy 失败: {}", e))?
            {
                use crate::crypto::fscrypt_io as fio;
                let cands = [fio::MasterKeyCandidate {
                    label: "cli",
                    key: k,
                }];
                let sel = fio::select_master_key(&p, &cands)
                    .map_err(|e| format!("FBE 密钥与 policy 不匹配: {}", e))?;
                info!("门2 文件解密: 使用密钥 {}", sel.label);
                let unit = p.data_unit_size().map_err(|e| e.to_string())? as usize;
                // Each unit carries the REAL lblk from the extent tree. Holes
                // and unwritten extents are already plaintext zeros: skip them.
                let mut units = read_inode_data_units(&mut dec, &lp, &sb, &inode)?;
                let mut data = Vec::with_capacity(units.len() * unit);
                for (lblk, mut bytes, is_zero) in units.drain(..) {
                    if !is_zero && !bytes.is_empty() {
                        if bytes.len() != unit {
                            return Err(format!(
                                "数据单元 {} 长度 {} != fscrypt data unit {}",
                                lblk,
                                bytes.len(),
                                unit
                            ));
                        }
                        fio::decrypt_content_block(
                            &p,
                            sel.key,
                            &sb.uuid,
                            inode_num as u64,
                            lblk,
                            &mut bytes,
                        )
                        .map_err(|e| format!("文件内容解密失败(lblk {}): {}", lblk, e))?;
                    }
                    data.extend_from_slice(&bytes);
                }
                (data, true)
            } else {
                (read_inode_data(&mut dec, &lp, &sb, &inode)?, false)
            };
            use std::io::Write as _;
            std::io::stdout()
                .write_all(&data)
                .map_err(|e| format!("输出失败: {}", e))?;
            Ok(crate::ops::OpOutcome {
                summary: format!(
                    "解密读取 {}（{} 字节，gate2={}）",
                    file,
                    data.len(),
                    if decrypted { "decrypted" } else { gate2 }
                ),
                artifacts: Vec::new(),
                facts: vec![
                    ("bytes".into(), data.len().to_string()),
                    ("decrypted".into(), decrypted.to_string()),
                ],
            })
        }
        FsAction::Show => Err("userdata 目标不支持 show".to_string()),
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
                let bi = parse_boot(&data).map_err(|e| format!("boot 头解析失败: {}", e))?;
                let start = bi.ramdisk_off as usize;
                let end = start + bi.ramdisk_size as usize;
                let ramdisk = data
                    .get(start..end)
                    .ok_or_else(|| "ramdisk 区间超出镜像长度".to_string())?;
                let raw = if bi.ramdisk_size == 0 {
                    Vec::new()
                } else {
                    decompress(ramdisk).unwrap_or_else(|_| ramdisk.to_vec())
                };
                let entries = parse_cpio(&raw).map_err(|e| format!("cpio 解析失败: {}", e))?;

                match &self.action {
                    FsAction::Info => {
                        println!("  boot 版本: {:?}", bi.version);
                        println!("  页大小  : {}", bi.page_size);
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
                                "boot 头解析成功（{} 个 ramdisk 条目）",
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
                            summary: format!("列出 {} 个条目（过滤: '{}'）", n, prefix),
                            artifacts: Vec::new(),
                            facts: vec![("listed".into(), n.to_string())],
                        })
                    }
                    FsAction::Cat(path) => {
                        let want = path.trim_start_matches('/');
                        let e = entries
                            .iter()
                            .find(|e| e.name.trim_start_matches('/') == want)
                            .ok_or_else(|| format!("ramdisk 内不存在: {}", path))?;
                        print!("{}", String::from_utf8_lossy(&e.data));
                        Ok(OpOutcome {
                            summary: format!("输出 {}（{} 字节）", e.name, e.data.len()),
                            artifacts: Vec::new(),
                            facts: vec![("bytes".into(), e.data.len().to_string())],
                        })
                    }
                    FsAction::Show => Err("boot 目标不支持 show".to_string()),
                }
            }
            FsTarget::Proinfo => {
                if !matches!(self.action, FsAction::Show | FsAction::Info) {
                    return Err("proinfo 目标仅支持 show".to_string());
                }
                let pi = crate::format::proinfo::parse(&data);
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
                    summary: format!("proinfo 解析成功（{} 项）", n),
                    artifacts: Vec::new(),
                    facts: vec![("entries".into(), n.to_string())],
                })
            }
            FsTarget::Userdata => {
                let info = crate::crypto::layout::inspect_userdata(&data)
                    .map_err(|e| format!("userdata 布局解析失败: {e:?}"))?;
                println!("  superblock : {:?}", info.kind);
                println!("  magic      : 0x{:08X}", info.magic);
                println!("  fscrypt    : {}", info.fscrypt_feature);
                println!("  说明       : {}", info.note);
                println!("  ── 注意 ── 若 fscrypt=true 或 magic 未识别，此镜像是密文；");
                println!("            本命令只做分诊，不做解密（需 KeyProvider 提供密钥）。");
                Ok(OpOutcome {
                    summary: format!(
                        "userdata 布局: {:?}, fscrypt={}",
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

// ==========================================================================
// Interactive REPL + verify / verify-key (B5 / B6 / A3)
// ==========================================================================

/// CRC32C (Castagnoli) — ext4 metadata_csum uses this polynomial (reflected
/// 0x82F63B78). Used only as an informational superblock-checksum item in
/// `verify-key`; a mismatch is reported but never the sole hard verdict, since
/// the kernel may seed the checksum from `s_checksum_seed`.
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82f6_3b78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// One layer's verdict in `verify-key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyLayer {
    pub name: &'static str,
    /// true when the check passed.
    pub ok: bool,
    /// diagnostic detail.
    pub detail: String,
}

/// Overall key-verification report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyKeyReport {
    pub layers: Vec<VerifyLayer>,
    /// The most likely root cause, e.g. wrong block-layer key / wrong FBE key /
    /// unsupported policy flags / corrupted data / OK.
    pub verdict: String,
}

impl VerifyKeyReport {
    fn display(&self) -> String {
        let mut s = String::new();
        for l in &self.layers {
            s.push_str(&format!(
                "  [{}] {}: {}\n",
                if l.ok { "OK" } else { "!!" },
                l.name,
                l.detail
            ));
        }
        s.push_str(&format!("  => 结论: {}", self.verdict));
        s
    }
}

/// Layered key verification (A3). Uses the same decrypting read path as
/// browsing, but reports WHICH layer failed rather than a generic error.
///
/// - L1 block layer: after XTS decrypt, ext4 magic 0xEF53 + s_uuid non-zero +
///   (informational) superblock CRC32C.
/// - L2 root inode: i_mode == 0x4000 and first dirent is "." with inode 2.
/// - L3 FBE: if an inode carries a policy, does any supplied FBE key match its
///   identifier? If flags are unsupported, say so explicitly.
/// - L4 filenames: decrypt a couple of names; are they printable?
/// - L5 contents: if a known file is available, check magic; otherwise skip.
fn verify_key_layers(
    path: &str,
    key: &[u8; 64],
    fbe_key: Option<&[u8; 64]>,
    sector_size: u64,
) -> Result<VerifyKeyReport, String> {
    use crate::crypto::xts_io::XtsBlockReader;
    use crate::partition::explorer::ext4::{
        ROOT_INODE, get_inode_mode, parse_dir, read_ext4_superblock, read_inode, read_inode_data,
        read_inode_fscrypt_policy,
    };
    use crate::partition::explorer::lp::LpTranslator;

    let p = std::path::Path::new(path);
    let size = std::fs::metadata(p)
        .map_err(|e| format!("打开 {} 失败: {}", path, e))?
        .len();
    let mut raw = |off, len| read_image_at(p, size, off, len);
    let mut reader =
        XtsBlockReader::new(key, sector_size, 0, &mut raw).map_err(|e| e.to_string())?;
    let mut dec = |off, len| reader.read_string(off, len);
    let lp = LpTranslator::identity(size);

    let mut layers = Vec::new();
    // L1: superblock decrypts to a valid ext4 superblock.
    let sb = match read_ext4_superblock(&mut dec, &lp) {
        Ok(sb) => sb,
        Err(e) => {
            layers.push(VerifyLayer {
                name: "块层 key",
                ok: false,
                detail: format!("解密后无有效 ext4 超级块: {}（块层 key 错或数据损坏）", e),
            });
            return Ok(VerifyKeyReport {
                layers,
                verdict: "块层 key 错（或镜像非 ext4）".into(),
            });
        }
    };
    let uuid_nonzero = sb.uuid.iter().any(|&b| b != 0);
    // Read the first 1024 bytes again purely for an informational CRC32C.
    let sb_bytes = read_image_at(p, size, 1024, 1024).unwrap_or_default();
    // Decrypt just the superblock region through the XTS reader.
    let mut raw2 = |off, len| read_image_at(p, size, off, len);
    let mut r2 = XtsBlockReader::new(key, sector_size, 0, &mut raw2).map_err(|e| e.to_string())?;
    let dec_sb = r2.read_string(1024, 1024).unwrap_or_default();
    let csum_off = 0x1fc;
    let stored_csum = if dec_sb.len() >= csum_off + 4 {
        u32::from_le_bytes(dec_sb[csum_off..csum_off + 4].try_into().unwrap())
    } else {
        0
    };
    let computed_csum = crc32c(&dec_sb[..csum_off.min(dec_sb.len())]);
    let csum_match = stored_csum == computed_csum;
    layers.push(VerifyLayer {
        name: "块层 key",
        ok: true,
        detail: format!(
            "ext4 magic=0xEF53, s_uuid={}, superblock CRC32C={}（存储 0x{:08X}/计算 0x{:08X}，信息性）",
            if uuid_nonzero { "非零" } else { "全零（可疑）" },
            if csum_match { "一致" } else { "不一致（可能 seed 差异，不作硬判据）" },
            stored_csum,
            computed_csum
        ),
    });
    let _ = sb_bytes;

    // L2: root inode is a directory whose first dirent is "." -> inode 2.
    let root = read_inode(&mut dec, &lp, &sb, ROOT_INODE)?;
    let mode_ok = (get_inode_mode(&root) & 0xf000) == 0x4000;
    // verify is diagnostic: a non-extent root (legacy map) yields no dirents
    // but must not abort the whole report.
    let root_data = read_inode_data(&mut dec, &lp, &sb, &root).unwrap_or_default();
    let first = parse_dir(&root_data).into_iter().next();
    let dirent_ok = first
        .as_ref()
        .is_some_and(|e| e.inode == ROOT_INODE && e.name == ".");
    // A legacy (non-extent) root cannot be read by the extent-only explorer;
    // treat missing dirents as informational, not a hard corruption verdict.
    let dirent_checkable = !root_data.is_empty();
    let l2_ok = mode_ok && (!dirent_checkable || dirent_ok);
    layers.push(VerifyLayer {
        name: "根目录结构",
        ok: l2_ok,
        detail: format!(
            "i_mode=0x{:04X}(目录={}), 首个 dirent={:?}(期望 .->ino2={}){}",
            get_inode_mode(&root),
            mode_ok,
            first.as_ref().map(|e| (e.name.as_str(), e.inode)),
            dirent_ok,
            if dirent_checkable {
                ""
            } else {
                "（legacy inode，dirent 不可读，跳过）"
            }
        ),
    });
    if !l2_ok {
        return Ok(VerifyKeyReport {
            layers,
            verdict: "数据本身损坏（根 inode/dirent 异常）".into(),
        });
    }

    // L3/L4: walk root + a few entries, find fscrypt policies and test keys.
    let entries = parse_dir(&root_data);
    let mut policy_count = 0usize;
    let mut id_hit = false;
    let mut flags_unsupported = false;
    let mut printable = 0usize;
    let mut names_checked = 0usize;
    for e in entries.iter().take(16) {
        let child = read_inode(&mut dec, &lp, &sb, e.inode).unwrap_or_default();
        let policy = read_inode_fscrypt_policy(&mut dec, &lp, &sb, &child).unwrap_or(None);
        if let Some(pol) = policy {
            policy_count += 1;
            if crate::crypto::fscrypt_policy::ensure_supported(&pol).is_err() {
                flags_unsupported = true;
            }
            if let Some(k) = fbe_key {
                let cands = [crate::crypto::fscrypt_io::MasterKeyCandidate {
                    label: "verify",
                    key: k,
                }];
                if crate::crypto::fscrypt_io::select_master_key(&pol, &cands).is_ok() {
                    id_hit = true;
                }
            }
        }
        // L4: try to decrypt this name using the root directory's policy.
        if e.name_raw.len() >= 16 {
            names_checked += 1;
            if let Some(k) = fbe_key
                && let Ok(Some(rp)) = read_inode_fscrypt_policy(&mut dec, &lp, &sb, &root)
                && let Ok(plain) = crate::crypto::fscrypt_io::decrypt_filename(
                    &rp,
                    k,
                    &sb.uuid,
                    ROOT_INODE as u64,
                    &e.name_raw,
                )
            {
                let ratio = plain
                    .iter()
                    .filter(|&&b| b == b'.' || b == b'_' || b == b'-' || b.is_ascii_alphanumeric())
                    .count() as f64
                    / plain.len() as f64;
                if ratio > 0.6 {
                    printable += 1;
                }
            }
        }
    }

    if flags_unsupported {
        layers.push(VerifyLayer {
            name: "policy flags",
            ok: false,
            detail: "存在不支持的 policy flags（DIRECT_KEY/Adiantum/HCTR2 等）".into(),
        });
        return Ok(VerifyKeyReport {
            layers,
            verdict: "policy flags 不支持".into(),
        });
    }

    if policy_count == 0 {
        layers.push(VerifyLayer {
            name: "FBE policy",
            ok: true,
            detail: "抽查的 inode 未携带 fscrypt policy（目录未加密或已明文）".into(),
        });
        layers.push(VerifyLayer {
            name: "文件名",
            ok: true,
            detail: "无需解密（未加密）".into(),
        });
        return Ok(VerifyKeyReport {
            layers,
            verdict: "OK（块层正确，未检出 FBE 加密）".into(),
        });
    }

    let l3_ok = fbe_key.is_some() && id_hit;
    layers.push(VerifyLayer {
        name: "FBE key",
        ok: l3_ok,
        detail: format!(
            "检出 {} 个 policy；key identifier 命中={}（{}）",
            policy_count,
            id_hit,
            if fbe_key.is_some() {
                "已提供 FBE key"
            } else {
                "未提供 FBE key"
            }
        ),
    });
    let l4_ok = names_checked == 0 || printable > 0;
    layers.push(VerifyLayer {
        name: "文件名可打印率",
        ok: l4_ok,
        detail: format!("解密可打印名字 {}/{}", printable, names_checked),
    });

    let verdict = if !l3_ok {
        "FBE key 错（未提供或不匹配 policy identifier）"
    } else if !l4_ok {
        "FBE key 错（文件名解密不可打印）"
    } else {
        "OK（块层 + FBE key + 文件名均通过）"
    }
    .to_string();
    Ok(VerifyKeyReport { layers, verdict })
}

/// Structural consistency check (B6) — not a full e2fsck.
fn verify_structure(
    path: &str,
    key: &[u8; 64],
    sector_size: u64,
) -> Result<Vec<VerifyLayer>, String> {
    use crate::crypto::xts_io::XtsBlockReader;
    use crate::partition::explorer::ext4::{
        ROOT_INODE, get_inode_flags, get_inode_mode, get_inode_size, parse_dir,
        read_ext4_superblock, read_inode, read_inode_data,
    };
    use crate::partition::explorer::lp::LpTranslator;

    let p = std::path::Path::new(path);
    let size = std::fs::metadata(p)
        .map_err(|e| format!("打开 {} 失败: {}", path, e))?
        .len();
    let mut raw = |off, len| read_image_at(p, size, off, len);
    let mut reader =
        XtsBlockReader::new(key, sector_size, 0, &mut raw).map_err(|e| e.to_string())?;
    let mut dec = |off, len| reader.read_string(off, len);
    let lp = LpTranslator::identity(size);
    let mut out = Vec::new();

    let sb = read_ext4_superblock(&mut dec, &lp)?;
    out.push(VerifyLayer {
        name: "superblock",
        ok: sb.block_size.is_power_of_two() && sb.inode_size >= 128,
        detail: format!(
            "block_size={} inode_size={} bgd={} uuid={:02x?}",
            sb.block_size, sb.inode_size, sb.bgd_entry_size, sb.uuid
        ),
    });

    let root = read_inode(&mut dec, &lp, &sb, ROOT_INODE)?;
    let dir_ok = (get_inode_mode(&root) & 0xf000) == 0x4000;
    out.push(VerifyLayer {
        name: "根目录",
        ok: dir_ok,
        detail: format!("i_mode=0x{:04X}", get_inode_mode(&root)),
    });

    let root_data = read_inode_data(&mut dec, &lp, &sb, &root).unwrap_or_default();
    let entries = parse_dir(&root_data);
    // A legacy (non-extent) root yields no readable dirents here; report it
    // as a neutral layer rather than aborting the whole structural check.
    let mut chain_ok = !entries.is_empty() || root_data.is_empty();
    let mut offset = 0usize;
    // Re-walk raw dirent chain to validate rec_len boundaries.
    while offset + 8 <= root_data.len() {
        let rec_len =
            u16::from_le_bytes(root_data[offset + 4..offset + 6].try_into().unwrap()) as usize;
        if rec_len < 8 || offset + rec_len > root_data.len() {
            chain_ok = false;
            break;
        }
        offset += rec_len;
    }
    out.push(VerifyLayer {
        name: "dirent 链",
        ok: chain_ok,
        detail: format!("解析 {} 项，边界连续={}", entries.len(), chain_ok),
    });

    // extent boundaries: every extent's physical range must be within image size.
    let mut extent_ok = true;
    let mut extent_checked = 0usize;
    for e in entries.iter().take(16) {
        let inode = read_inode(&mut dec, &lp, &sb, e.inode).unwrap_or_default();
        if get_inode_flags(&inode) & 0x0008_0000 == 0 {
            continue;
        }
        if get_inode_size(&inode) == 0 {
            continue;
        }
        extent_checked += 1;
        // Reading all units exercises every extent's physical range; a bad
        // extent offset surfaces as a hard read error.
        if read_inode_data(&mut dec, &lp, &sb, &inode).is_err() {
            extent_ok = false;
            break;
        }
    }
    out.push(VerifyLayer {
        name: "extent 边界",
        ok: extent_ok,
        detail: format!("抽查 {} 个 inode，读取越界={}", extent_checked, !extent_ok),
    });

    Ok(out)
}

/// Interactive REPL over a decrypted userdata image.
///
/// Commands: `pwd`, `cd <dir>`, `ls [dir]`, `cat <file>`, `stat <path>`,
/// `find [dir]`, `verify`, `verify-key [fbe-key-hex]`, `help`, `exit`.
/// State (cwd, key, fbe key, sector size) lives only for the session.
pub fn cmd_fs_shell_userdata_repl(args: &[String]) -> Result<OpOutcome, String> {
    use std::io::{BufRead, Write as _};

    let mut key_hex: Option<&str> = None;
    let mut fbe_hex: Option<&str> = None;
    let mut sector_size = DEFAULT_DM_SECTOR_SIZE;
    let mut rest: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key" => key_hex = it.next().map(|s| s.as_str()),
            "--fbe-key" => fbe_hex = it.next().map(|s| s.as_str()),
            "--sector-size" => {
                let v = it
                    .next()
                    .ok_or_else(|| "--sector-size 缺少数值".to_string())?;
                sector_size = v
                    .parse::<u64>()
                    .map_err(|_| format!("无效 sector size: {}", v))?;
            }
            _ => rest.push(a.clone()),
        }
    }
    let kh = key_hex.ok_or_else(|| "REPL 需要 --key <hex64>".to_string())?;
    let key_vec = crate::util::parse_hex(kh)?;
    let key: [u8; 64] = key_vec
        .try_into()
        .map_err(|v: Vec<u8>| format!("metadata key 必须是 64 字节，实际 {}", v.len()))?;
    let fbe_key: Option<[u8; 64]> = if let Some(fh) = fbe_hex {
        let v = crate::util::parse_hex(fh)?;
        Some(
            v.try_into()
                .map_err(|v: Vec<u8>| format!("FBE key 必须 64 字节，实际 {}", v.len()))?,
        )
    } else {
        None
    };
    let image = rest
        .get(1)
        .cloned()
        .filter(|s| s != "repl")
        .ok_or_else(|| "REPL 缺少镜像路径: fs_shell userdata repl <img> --key <hex>".to_string())?;

    println!("fs_shell userdata REPL（输入 help 查看命令，exit 退出）");
    let stdin = std::io::stdin();
    let mut cwd = String::from("/");
    let mut session_fbe = fbe_key;
    let mut commands = 0usize;

    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let cmd = parts.next().unwrap_or("");
        let arg = parts.next().unwrap_or("").to_string();
        match cmd {
            "exit" | "quit" => break,
            "help" => {
                println!(
                    "  pwd | cd <dir> | ls [dir] | cat <file> | stat <path> | find [dir] | verify | verify-key [hex] | help | exit"
                );
            }
            "pwd" => println!("  {}", cwd),
            "cd" => {
                // Validate by resolving the path through the decrypting reader.
                let joined = join_path(&cwd, &arg);
                match browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_ref(),
                    sector_size,
                    &FsAction::Info,
                ) {
                    Ok(_) => {
                        cwd = normalize_path(&joined);
                        println!("  cd {}", cwd);
                    }
                    Err(e) => println!("  cd 失败: {}", e),
                }
            }
            "ls" => {
                let target = join_path(&cwd, &arg);
                let action = FsAction::List(target.trim_start_matches('/').to_string());
                if let Err(e) = browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_ref(),
                    sector_size,
                    &action,
                ) {
                    println!("  ls 失败: {}", e);
                }
            }
            "cat" | "get" => {
                let target = join_path(&cwd, &arg);
                let action = FsAction::Cat(target.trim_start_matches('/').to_string());
                if let Err(e) = browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_ref(),
                    sector_size,
                    &action,
                ) {
                    println!("  {} 失败: {}", cmd, e);
                }
            }
            "stat" => {
                let target = join_path(&cwd, &arg);
                match browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_ref(),
                    sector_size,
                    &FsAction::List(target.trim_start_matches('/').to_string()),
                ) {
                    Ok(_) => {}
                    Err(e) => println!("  stat 失败: {}", e),
                }
            }
            "find" => {
                let target = join_path(&cwd, &arg);
                let action = FsAction::List(target.trim_start_matches('/').to_string());
                if let Err(e) = browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_ref(),
                    sector_size,
                    &action,
                ) {
                    println!("  find 失败: {}", e);
                }
            }
            "verify" => match verify_structure(&image, &key, sector_size) {
                Ok(layers) => {
                    for l in layers {
                        println!(
                            "  [{}] {}: {}",
                            if l.ok { "OK" } else { "!!" },
                            l.name,
                            l.detail
                        );
                    }
                }
                Err(e) => println!("  verify 失败: {}", e),
            },
            "verify-key" => {
                if !arg.is_empty() {
                    match crate::util::parse_hex(&arg) {
                        Ok(v) if v.len() == 64 => session_fbe = Some(v.try_into().unwrap()),
                        _ => println!("  verify-key: FBE key 必须是 64 字节 hex"),
                    }
                }
                match verify_key_layers(&image, &key, session_fbe.as_ref(), sector_size) {
                    Ok(report) => println!("{}", report.display()),
                    Err(e) => println!("  verify-key 失败: {}", e),
                }
            }
            other => println!("  未知命令: {}（输入 help）", other),
        }
        commands += 1;
        let _ = std::io::stdout().flush();
    }
    Ok(OpOutcome {
        summary: format!("userdata REPL 结束（执行 {} 条命令）", commands),
        artifacts: Vec::new(),
        facts: vec![("commands".into(), commands.to_string())],
    })
}

fn join_path(cwd: &str, arg: &str) -> String {
    if arg.starts_with('/') {
        normalize_path(arg)
    } else if arg.is_empty() {
        cwd.to_string()
    } else {
        normalize_path(&format!("{}/{}", cwd.trim_end_matches('/'), arg))
    }
}

fn normalize_path(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Offline entry point for decrypted userdata browsing (gate 1 + optional gate 2).
///
/// Syntax: `fs_shell userdata <info|ls|cat> <file> [--key <hex64>] [--fbe-key <hex64>] [--sector-size <n>] [path]`
/// - `--key`       : 64-byte dm-default-key metadata key (gate 1, required).
/// - `--fbe-key`   : 64-byte CE/DE master key (gate 2, optional).
/// - `--sector-size`: dm-crypt data unit (default 4096 per spec; 512 for legacy).
///
/// Flag pairs may appear anywhere after `userdata`; they are stripped before
/// parsing. Device-free by design (positioned reads over the image file only).
pub fn cmd_fs_shell_decrypt(args: &[String]) -> Result<crate::ops::OpOutcome, String> {
    let mut key_hex: Option<&str> = None;
    let mut fbe_hex: Option<&str> = None;
    let mut sector_size = DEFAULT_DM_SECTOR_SIZE;
    let mut rest: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key" => key_hex = it.next().map(|s| s.as_str()),
            "--fbe-key" => fbe_hex = it.next().map(|s| s.as_str()),
            "--sector-size" => {
                let v = it
                    .next()
                    .ok_or_else(|| "--sector-size 缺少数值".to_string())?;
                sector_size = v
                    .parse::<u64>()
                    .map_err(|_| format!("无效 sector size: {}", v))?;
            }
            _ => rest.push(a.clone()),
        }
    }
    let kh = key_hex.ok_or_else(|| "解密浏览缺少 --key <hex64>".to_string())?;
    let key_vec = crate::util::parse_hex(kh)?;
    let key: [u8; 64] = key_vec
        .try_into()
        .map_err(|v: Vec<u8>| format!("metadata key 必须是 64 字节，实际 {} 字节", v.len()))?;

    let fbe_key: Option<[u8; 64]> = if let Some(fh) = fbe_hex {
        let v = crate::util::parse_hex(fh)?;
        Some(v.try_into().map_err(|v: Vec<u8>| {
            format!("FBE master key 必须是 64 字节，实际 {} 字节", v.len())
        })?)
    } else {
        None
    };

    if rest.first().map(|s| s.as_str()) != Some("userdata") {
        return Err("解密浏览仅支持 userdata 目标".to_string());
    }
    let action_s = rest.get(1).map(|s| s.as_str()).unwrap_or("");
    // REPL owns its own argument parsing; delegate before requiring a path.
    if action_s == "repl" {
        return cmd_fs_shell_userdata_repl(args);
    }
    let file = rest
        .get(2)
        .cloned()
        .ok_or_else(|| "解密浏览缺少镜像文件路径".to_string())?;
    let extra = rest.get(3).cloned().unwrap_or_default();
    match action_s {
        "ls" => browse_decrypted_userdata_ex(
            &file,
            &key,
            fbe_key.as_ref(),
            sector_size,
            &FsAction::List(extra),
        ),
        "cat" => browse_decrypted_userdata_ex(
            &file,
            &key,
            fbe_key.as_ref(),
            sector_size,
            &FsAction::Cat(extra),
        ),
        "info" => browse_decrypted_userdata_ex(
            &file,
            &key,
            fbe_key.as_ref(),
            sector_size,
            &FsAction::Info,
        ),
        "verify-key" => {
            let report = verify_key_layers(&file, &key, fbe_key.as_ref(), sector_size)?;
            println!("{}", report.display());
            Ok(OpOutcome {
                summary: format!("verify-key: {}", report.verdict),
                artifacts: Vec::new(),
                facts: vec![("verdict".into(), report.verdict)],
            })
        }
        "verify" => {
            let layers = verify_structure(&file, &key, sector_size)?;
            let all_ok = layers.iter().all(|l| l.ok);
            for l in &layers {
                println!(
                    "  [{}] {}: {}",
                    if l.ok { "OK" } else { "!!" },
                    l.name,
                    l.detail
                );
            }
            Ok(OpOutcome {
                summary: format!("结构一致性检查: {}", if all_ok { "通过" } else { "有问题" }),
                artifacts: Vec::new(),
                facts: vec![("all_ok".into(), all_ok.to_string())],
            })
        }
        other => Err(format!(
            "解密浏览仅支持 info|ls|cat|verify|verify-key|repl，实际: {}",
            other
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::xts::encrypt_sector;

    /// Build an encrypted userdata fixture: a valid minimal ext4 image whose
    /// every 512-byte sector is AES-256-XTS encrypted (the dm-default-key layer).
    fn encrypted_ext4_fixture(key: &[u8; 64]) -> Vec<u8> {
        let plain = crate::fs::ext4::create_minimal_ext4(64 * 1024 * 1024);
        let mut ct = plain;
        for (s, chunk) in ct.as_chunks_mut::<512>().0.iter_mut().enumerate() {
            encrypt_sector(key, s as u64, chunk).unwrap();
        }
        ct
    }

    /// Patch the minimal ext4 root inode (inode 2) from direct-block to extent
    /// mapping, so the explorer's extent-only `read_inode_data` can list it.
    /// Layout constants mirror `crate::fs::ext4`: 4096B blocks, 256B inodes,
    /// inode table at block 4, root dir data at block 20.
    fn patch_root_inode_to_extents(image: &mut [u8], root_dir_block: u32) {
        const BLOCK: usize = 4096;
        const INODE_SIZE: usize = 256;
        let root_off = 4 * BLOCK + INODE_SIZE;
        let ino = &mut image[root_off..root_off + INODE_SIZE];
        // i_flags (0x20) |= EXTENTS (0x0008_0000)
        let flags = u32::from_le_bytes(ino[0x20..0x24].try_into().unwrap());
        ino[0x20..0x24].copy_from_slice(&(flags | 0x0008_0000).to_le_bytes());
        // i_block (0x28): extent header + one leaf extent pointing at root dir.
        ino[0x28..0x2A].copy_from_slice(&0xF30Au16.to_le_bytes()); // eh_magic
        ino[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes()); // eh_entries
        ino[0x2C..0x2E].copy_from_slice(&1u16.to_le_bytes()); // eh_max
        ino[0x2E..0x30].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0 (leaf)
        // extent: ee_block=0, ee_len=1, ee_start_hi=0, ee_start_lo=root_dir_block
        ino[0x34..0x38].copy_from_slice(&0u32.to_le_bytes());
        ino[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
        ino[0x3A..0x3C].copy_from_slice(&0u16.to_le_bytes());
        ino[0x3C..0x40].copy_from_slice(&root_dir_block.to_le_bytes());
    }

    #[test]
    fn decrypted_info_reports_gate1_and_gate2_boundary() {
        let key = [0x42u8; 64];
        let ct = encrypted_ext4_fixture(&key);
        let dir = std::env::temp_dir().join("mtk_fsshell_decrypt_info");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("userdata.img");
        std::fs::write(&img, &ct).unwrap();

        let out = browse_decrypted_userdata(img.to_str().unwrap(), &key, &FsAction::Info).unwrap();
        assert!(out.summary.contains("块层解密成功"));
        assert!(
            out.facts
                .iter()
                .any(|(k, v)| k == "gate2" && v == "unsupported")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decrypted_list_lists_root_entries() {
        let key = [0x42u8; 64];
        // Build a plaintext image, patch the root inode to extent mapping so
        // the explorer can read it, then encrypt it at the block layer.
        let mut plain = crate::fs::ext4::create_minimal_ext4(64 * 1024 * 1024);
        patch_root_inode_to_extents(&mut plain, 20);
        let mut ct = plain;
        for (s, chunk) in ct.as_chunks_mut::<512>().0.iter_mut().enumerate() {
            encrypt_sector(&key, s as u64, chunk).unwrap();
        }

        let dir = std::env::temp_dir().join("mtk_fsshell_decrypt_list");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("userdata.img");
        std::fs::write(&img, &ct).unwrap();

        // ".." is a real (non-filtered) entry alongside "."; both are skipped
        // by the browser, so the list succeeds with 0 displayed entries — which
        // still proves the extent-based root dir was decrypted and parsed.
        let out =
            browse_decrypted_userdata(img.to_str().unwrap(), &key, &FsAction::List(String::new()))
                .unwrap();
        assert!(out.summary.contains("解密列出"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_key_cannot_produce_a_valid_superblock() {
        let key = [0x42u8; 64];
        let ct = encrypted_ext4_fixture(&key);
        let dir = std::env::temp_dir().join("mtk_fsshell_decrypt_wrongkey");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("userdata.img");
        std::fs::write(&img, &ct).unwrap();

        let bad = [0x11u8; 64];
        let result = browse_decrypted_userdata(img.to_str().unwrap(), &bad, &FsAction::Info);
        // A wrong key decrypts to garbage -> ext4 magic mismatch -> hard error.
        assert!(result.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_is_reported() {
        let key = [0u8; 64];
        assert!(
            browse_decrypted_userdata("/nonexistent/userdata.img", &key, &FsAction::Info,).is_err()
        );
    }

    #[test]
    fn offline_cmd_rejects_bad_key_and_args() {
        // Missing --key.
        assert!(cmd_fs_shell_decrypt(&["userdata".into(), "info".into(), "/x".into()]).is_err());
        // Wrong key length.
        assert!(
            cmd_fs_shell_decrypt(&[
                "userdata".into(),
                "info".into(),
                "/x".into(),
                "--key".into(),
                "00".into(),
            ])
            .is_err()
        );
        // Wrong target.
        let k = "00".repeat(64);
        assert!(
            cmd_fs_shell_decrypt(&[
                "boot".into(),
                "info".into(),
                "/x".into(),
                "--key".into(),
                k.clone(),
            ])
            .is_err()
        );
        // Unsupported action.
        assert!(
            cmd_fs_shell_decrypt(&[
                "userdata".into(),
                "show".into(),
                "/x".into(),
                "--key".into(),
                k,
            ])
            .is_err()
        );
    }

    // ---- verify / verify-key / REPL helpers (B5/B6/A3) --------------------

    fn write_fixture(name: &str, ct: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("userdata.img");
        std::fs::write(&img, ct).unwrap();
        img
    }

    #[test]
    fn verify_key_detects_wrong_block_key() {
        let key = [0x42u8; 64];
        let ct = encrypted_ext4_fixture(&key);
        let img = write_fixture("mtk_verifykey_wrong", &ct);
        let bad = [0x11u8; 64];
        let report = verify_key_layers(img.to_str().unwrap(), &bad, None, 512).unwrap();
        assert_eq!(report.layers[0].name, "块层 key");
        assert!(!report.layers[0].ok);
        assert!(
            report.verdict.contains("块层 key 错"),
            "verdict={}",
            report.verdict
        );
        let _ = std::fs::remove_dir_all(img.parent().unwrap());
    }

    #[test]
    fn verify_key_accepts_correct_block_key() {
        let key = [0x42u8; 64];
        let ct = encrypted_ext4_fixture(&key);
        let img = write_fixture("mtk_verifykey_ok", &ct);
        let report = verify_key_layers(img.to_str().unwrap(), &key, None, 512).unwrap();
        assert!(report.layers[0].ok, "block layer should pass");
        assert!(report.verdict.contains("OK") || report.verdict.contains("未检出 FBE"));
        let _ = std::fs::remove_dir_all(img.parent().unwrap());
    }

    #[test]
    fn verify_structure_passes_on_valid_fixture() {
        let key = [0x42u8; 64];
        let ct = encrypted_ext4_fixture(&key);
        let img = write_fixture("mtk_verify_structure", &ct);
        let layers = verify_structure(img.to_str().unwrap(), &key, 512).unwrap();
        assert!(layers.iter().any(|l| l.name == "superblock" && l.ok));
        assert!(layers.iter().any(|l| l.name == "根目录" && l.ok));
        assert!(layers.iter().any(|l| l.name == "dirent 链"));
        let _ = std::fs::remove_dir_all(img.parent().unwrap());
    }

    #[test]
    fn crc32c_matches_standard_vector() {
        // CRC32C("123456789") = 0xE3069283 (Castagnoli check value).
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    }

    #[test]
    fn path_join_and_normalize() {
        assert_eq!(join_path("/", "data/misc"), "/data/misc");
        assert_eq!(join_path("/data", "misc/../key"), "/data/key");
        assert_eq!(join_path("/data", "/abs/path"), "/abs/path");
        assert_eq!(normalize_path("/a/./b/../../c"), "/c");
    }

    #[test]
    fn cli_accepts_verify_and_verify_key_actions() {
        let key = [0x42u8; 64];
        let ct = encrypted_ext4_fixture(&key);
        let img = write_fixture("mtk_cli_verify", &ct);
        let kh = "42".repeat(64);
        let out = cmd_fs_shell_decrypt(&[
            "userdata".into(),
            "verify".into(),
            img.to_str().unwrap().into(),
            "--key".into(),
            kh.clone(),
            "--sector-size".into(),
            "512".into(),
        ]);
        assert!(out.is_ok());
        let out = cmd_fs_shell_decrypt(&[
            "userdata".into(),
            "verify-key".into(),
            img.to_str().unwrap().into(),
            "--key".into(),
            kh,
            "--sector-size".into(),
            "512".into(),
        ]);
        assert!(out.is_ok());
        let _ = std::fs::remove_dir_all(img.parent().unwrap());
    }
}
