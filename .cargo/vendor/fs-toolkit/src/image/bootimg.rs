//! Android boot / recovery 镜像解析、解包与打包（v0~v4），零外部依赖。
//!
//! 参考 AOSP `system/tools/mkbootimg/include/bootimg/bootimg.h` 与 `mkbootimg.py`。
//! 解析只读头与分区切片偏移，不整包驻留；ramdisk 解压走
//! [`crate::compress::decompress_auto`]，cpio 解析走 [`crate::archive::cpio`]。
//!
//! 布局要点：
//! - v0~v2：头 1632/1648/1660 字节，补齐到 `page_size`；kernel / ramdisk / second
//!   / recovery_dtbo / dtb 依次按页对齐。
//! - v3/v4：头 1580/1584 字节，页大小固定 4096；kernel / ramdisk / signature
//!   依次按页对齐；无 second / dtb / dtbo（dtb 移入 vendor_boot）。
//! - v3/v4 的 `page_size` 不在头内，`header_version` 位于 40，cmdline 为 1536 字节。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::io::RandomRead;

const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
const BOOT_NAME_SIZE: usize = 16;
const BOOT_ARGS_SIZE: usize = 512;
const BOOT_EXTRA_ARGS_SIZE: usize = 1024;
const V3_CMDLINE_SIZE: usize = BOOT_ARGS_SIZE + BOOT_EXTRA_ARGS_SIZE; // 1536

const V0_HEADER_SIZE: u32 = 1632;
const V3_HEADER_SIZE: u32 = 1580;
const V4_HEADER_SIZE: u32 = 1584;
const V3_PAGE_SIZE: u32 = 4096;

/// header 版本。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V0,
    V1,
    V2,
    V3,
    V4,
}

impl Version {
    pub fn from_u32(v: u32) -> Result<Self> {
        Ok(match v {
            0 => Self::V0,
            1 => Self::V1,
            2 => Self::V2,
            3 => Self::V3,
            4 => Self::V4,
            _ => return Err(Error::msg(format!("未知 boot header 版本 {v}"))),
        })
    }

    pub fn as_u32(self) -> u32 {
        match self {
            Self::V0 => 0,
            Self::V1 => 1,
            Self::V2 => 2,
            Self::V3 => 3,
            Self::V4 => 4,
        }
    }

    fn is_legacy(self) -> bool {
        matches!(self, Self::V0 | Self::V1 | Self::V2)
    }

    fn default_header_size(self) -> u32 {
        match self {
            Self::V0 => V0_HEADER_SIZE,
            Self::V1 => 1648,
            Self::V2 => 1660,
            Self::V3 => V3_HEADER_SIZE,
            Self::V4 => V4_HEADER_SIZE,
        }
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::V0 => "v0",
                Self::V1 => "v1",
                Self::V2 => "v2",
                Self::V3 => "v3",
                Self::V4 => "v4",
            }
        )
    }
}

/// 一个分区在镜像内的位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Part {
    pub offset: u64,
    pub size: u64,
}

/// boot 镜像 header 解析结果。
#[derive(Debug, Clone)]
pub struct BootHeader {
    pub version: Version,
    pub page_size: u32,
    pub header_size: u32,
    pub kernel: Part,
    pub ramdisk: Part,
    pub second: Part,
    pub dtb: Part,
    pub dtbo: Part,
    /// v4 的 AVB signature 分区。
    pub signature: Part,
    pub name: String,
    pub cmdline: String,
    pub extra_cmdline: String,
    pub os_version: u32,
    pub kernel_addr: u32,
    pub ramdisk_addr: u32,
    pub second_addr: u32,
    pub tags_addr: u32,
    pub dtb_addr: u64,
    pub recovery_dtbo_offset: u64,
    /// v0~v2 的 8 个 u32 image id；v3/v4 为空。
    pub id: [u32; 8],
    /// v3/v4 的 reserved[4]。
    pub reserved: [u32; 4],
}

/// 按分区名取原始字节：kernel / ramdisk / second / dtb / dtbo / signature。
pub const PART_NAMES: [&str; 6] = ["kernel", "ramdisk", "second", "dtb", "dtbo", "signature"];

fn align_up(x: u64, a: u64) -> u64 {
    if a == 0 {
        return x;
    }
    x.div_ceil(a) * a
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

fn rd32(buf: &[u8], off: usize) -> Result<u32> {
    buf.get(off..off + 4)
        .map(|s| u32::from_le_bytes(s.try_into().expect("len=4")))
        .ok_or_else(|| Error::msg(format!("boot header 越界读取 @{off}")))
}

fn rd64(buf: &[u8], off: usize) -> Result<u64> {
    buf.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().expect("len=8")))
        .ok_or_else(|| Error::msg(format!("boot header 越界读取 @{off}")))
}

/// 从头 4096 字节解析 boot header（页大小、各分区偏移）。
pub fn parse_header(buf: &[u8]) -> Result<BootHeader> {
    if buf.len() < 48 {
        return Err(Error::msg("boot 镜像头小于 48 字节"));
    }
    if &buf[0..8] != BOOT_MAGIC {
        return Err(Error::msg(format!("boot magic 错误: {:02X?}", &buf[0..8])));
    }
    let version = Version::from_u32(rd32(buf, 40)?)?;
    if version.is_legacy() {
        parse_legacy(buf, version)
    } else {
        parse_modern(buf, version)
    }
}

fn parse_legacy(buf: &[u8], version: Version) -> Result<BootHeader> {
    let page_size = rd32(buf, 36)?;
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(Error::msg(format!("非法 page_size: {page_size}")));
    }
    let header_size = if version == Version::V0 {
        V0_HEADER_SIZE
    } else {
        rd32(buf, 1644)?
    };
    let ps = page_size as u64;
    let kernel_size = rd32(buf, 8)? as u64;
    let ramdisk_size = rd32(buf, 16)? as u64;
    let second_size = rd32(buf, 24)? as u64;

    let kernel_off = ps;
    let ramdisk_off = kernel_off + align_up(kernel_size, ps);
    let second_off = ramdisk_off + align_up(ramdisk_size, ps);
    let mut cur = second_off + align_up(second_size, ps);

    let (dtbo, dtb) = if version == Version::V0 {
        (Part::default(), Part::default())
    } else {
        let dtbo_size = rd32(buf, 1632)? as u64;
        let dtbo_offset_field = rd64(buf, 1636)?;
        let dtbo_off = if dtbo_size == 0 {
            0
        } else if dtbo_offset_field != 0 {
            // 优先采用头内偏移（mkbootimg 写入），否则按顺序布局。
            dtbo_offset_field
        } else {
            align_up(cur, ps)
        };
        if dtbo_size > 0 {
            cur = align_up(cur, ps) + align_up(dtbo_size, ps);
        }
        let dtb_size = if version == Version::V2 {
            rd32(buf, 1648)? as u64
        } else {
            0
        };
        let dtb_off = if dtb_size > 0 { align_up(cur, ps) } else { 0 };
        (
            Part { offset: dtbo_off, size: dtbo_size },
            Part { offset: dtb_off, size: dtb_size },
        )
    };

    let mut id = [0u32; 8];
    for (i, slot) in id.iter_mut().enumerate() {
        *slot = rd32(buf, 576 + i * 4)?;
    }

    Ok(BootHeader {
        version,
        page_size,
        header_size,
        kernel: Part { offset: kernel_off, size: kernel_size },
        ramdisk: Part { offset: ramdisk_off, size: ramdisk_size },
        second: Part { offset: second_off, size: second_size },
        dtb,
        dtbo,
        signature: Part::default(),
        name: cstr(&buf[48..64]),
        cmdline: cstr(&buf[64..64 + BOOT_ARGS_SIZE]),
        extra_cmdline: cstr(&buf[608..608 + BOOT_EXTRA_ARGS_SIZE]),
        os_version: rd32(buf, 44)?,
        kernel_addr: rd32(buf, 12)?,
        ramdisk_addr: rd32(buf, 20)?,
        second_addr: rd32(buf, 28)?,
        tags_addr: rd32(buf, 32)?,
        dtb_addr: if version == Version::V2 { rd64(buf, 1652)? } else { 0 },
        recovery_dtbo_offset: if version == Version::V0 { 0 } else { rd64(buf, 1636)? },
        id,
        reserved: [0; 4],
    })
}

fn parse_modern(buf: &[u8], version: Version) -> Result<BootHeader> {
    // v3/v4：页大小固定 4096，头内无 page_size 字段。
    let page_size = V3_PAGE_SIZE;
    let header_size = rd32(buf, 20)?;
    let ps = page_size as u64;
    let kernel_size = rd32(buf, 8)? as u64;
    let ramdisk_size = rd32(buf, 12)? as u64;

    let kernel_off = ps;
    let ramdisk_off = kernel_off + align_up(kernel_size, ps);
    let mut cur = ramdisk_off + align_up(ramdisk_size, ps);

    let signature_size = if version == Version::V4 {
        rd32(buf, 1580)?
    } else {
        0
    };
    let signature = if signature_size > 0 {
        let off = align_up(cur, ps);
        cur = off + align_up(signature_size as u64, ps);
        Part { offset: off, size: signature_size as u64 }
    } else {
        Part::default()
    };
    let _ = cur;

    let mut reserved = [0u32; 4];
    for (i, slot) in reserved.iter_mut().enumerate() {
        *slot = rd32(buf, 24 + i * 4)?;
    }

    Ok(BootHeader {
        version,
        page_size,
        header_size,
        kernel: Part { offset: kernel_off, size: kernel_size },
        ramdisk: Part { offset: ramdisk_off, size: ramdisk_size },
        second: Part::default(),
        dtb: Part::default(),
        dtbo: Part::default(),
        signature,
        name: String::new(),
        cmdline: cstr(&buf[44..44 + V3_CMDLINE_SIZE]),
        extra_cmdline: String::new(),
        os_version: rd32(buf, 16)?,
        kernel_addr: 0,
        ramdisk_addr: 0,
        second_addr: 0,
        tags_addr: 0,
        dtb_addr: 0,
        recovery_dtbo_offset: 0,
        id: [0; 8],
        reserved,
    })
}

/// 打开 boot 镜像：读取头 4096 字节解析。
pub fn open<R: RandomRead + ?Sized>(io: &mut R) -> Result<BootHeader> {
    let head = io.read_at(0, 4096)?;
    parse_header(&head)
}

fn part_of(h: &BootHeader, name: &str) -> Result<Part> {
    Ok(match name {
        "kernel" => h.kernel,
        "ramdisk" => h.ramdisk,
        "second" => h.second,
        "dtb" => h.dtb,
        "dtbo" => h.dtbo,
        "signature" => h.signature,
        _ => return Err(Error::msg(format!("未知 boot 分区: {name}"))),
    })
}

/// 按分区名取原始字节。
pub fn part<R: RandomRead + ?Sized>(io: &mut R, h: &BootHeader, name: &str) -> Result<Vec<u8>> {
    let p = part_of(h, name)?;
    if p.size == 0 {
        return Ok(Vec::new());
    }
    io.read_at(p.offset, p.size)
}

/// 解出 ramdisk 的 cpio 条目：读 ramdisk 分区 → 自动解压 → 解析 newc。
pub fn ramdisk_cpio<R: RandomRead + ?Sized>(
    io: &mut R,
    h: &BootHeader,
) -> Result<Vec<crate::archive::cpio::CpioEntry>> {
    let raw = part(io, h, "ramdisk")?;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let unpacked = crate::compress::decompress_auto(&raw)?;
    crate::archive::cpio::parse(&unpacked)
}

fn detect_format(raw: &[u8]) -> &'static str {
    if raw.len() >= 2 && raw[0] == 0x1F && raw[1] == 0x8B {
        return "gzip";
    }
    if raw.len() >= 4 {
        let m = u32::from_le_bytes(raw[0..4].try_into().expect("len=4"));
        if m == 0x184C_2102 {
            return "lz4-legacy";
        }
        if m == 0x184D_2204 {
            return "lz4-frame";
        }
        if raw[0..4] == [0xFD, 0x37, 0x7A, 0x58] {
            return "xz";
        }
        // zstd frame magic 0xFD2FB528（LE 字节序 28 B5 2F FD）
        if raw[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
            return "zstd";
        }
    }
    "raw"
}

/// 检测 ramdisk 压缩格式（读 ramdisk 头几字节）。
pub fn ramdisk_format<R: RandomRead + ?Sized>(io: &mut R, h: &BootHeader) -> Result<&'static str> {
    if h.ramdisk.size == 0 {
        return Ok("none");
    }
    let head = io.read_at(h.ramdisk.offset, 6)?;
    Ok(detect_format(&head))
}

/// 根据 cpio 条目判断 boot / recovery。
pub fn classify(entries: &[crate::archive::cpio::CpioEntry]) -> &'static str {
    for e in entries {
        let n = e.name.as_str();
        if n == "recovery.fstab"
            || n.ends_with("/recovery.fstab")
            || n == "etc/recovery.fstab"
            || n == "sbin/recovery"
            || n == "init.recovery.rc"
        {
            return "recovery";
        }
    }
    "boot"
}

// ---------------------------------------------------------------------------
// 解包 / 打包
// ---------------------------------------------------------------------------

const MANIFEST: &str = "boot.manifest";

/// 解包 boot 镜像到目录：
/// - `kernel` / `ramdisk` / `second` / `dtb` / `dtbo` / `signature`：原始字节（存在才写）
/// - `ramdisk.cpio`：ramdisk 解压后的 cpio（仅压缩格式时写）
/// - `boot.manifest`：头字段（repack 依据）
pub fn unpack<R: RandomRead + ?Sized>(io: &mut R, dir: &Path) -> Result<BootHeader> {
    let h = open(io)?;
    fs::create_dir_all(dir)?;

    for name in PART_NAMES {
        let p = part_of(&h, name)?;
        if p.size > 0 {
            let data = io.read_at(p.offset, p.size)?;
            fs::write(dir.join(name), data)?;
        }
    }

    let mut m = BTreeMap::new();
    m.insert("version".to_string(), h.version.as_u32().to_string());
    m.insert("page_size".to_string(), h.page_size.to_string());
    m.insert("header_size".to_string(), h.header_size.to_string());
    m.insert("name".to_string(), h.name.clone());
    m.insert("cmdline".to_string(), h.cmdline.clone());
    m.insert("extra_cmdline".to_string(), h.extra_cmdline.clone());
    m.insert("os_version".to_string(), h.os_version.to_string());
    m.insert("kernel_addr".to_string(), h.kernel_addr.to_string());
    m.insert("ramdisk_addr".to_string(), h.ramdisk_addr.to_string());
    m.insert("second_addr".to_string(), h.second_addr.to_string());
    m.insert("tags_addr".to_string(), h.tags_addr.to_string());
    m.insert("dtb_addr".to_string(), h.dtb_addr.to_string());
    m.insert("recovery_dtbo_offset".to_string(), h.recovery_dtbo_offset.to_string());
    m.insert(
        "id".to_string(),
        h.id.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(","),
    );
    m.insert(
        "reserved".to_string(),
        h.reserved.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(","),
    );

    if h.ramdisk.size > 0 {
        let raw = part(io, &h, "ramdisk")?;
        let fmt = detect_format(&raw);
        m.insert("ramdisk_format".to_string(), fmt.to_string());
        if fmt != "raw" {
            // 解压成功才写 cpio，避免污染目录。
            if let Ok(cpio) = crate::compress::decompress_auto(&raw) {
                fs::write(dir.join("ramdisk.cpio"), cpio)?;
            }
        }
    }

    let mut text = String::new();
    for (k, v) in &m {
        text.push_str(k);
        text.push('=');
        text.push_str(v);
        text.push('\n');
    }
    fs::write(dir.join(MANIFEST), text)?;
    Ok(h)
}

fn read_manifest(path: &Path) -> Result<BTreeMap<String, String>> {
    let text = fs::read_to_string(path)
        .map_err(|e| Error::msg(format!("读取 {}: {e}", path.display())))?;
    let mut m = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            m.insert(k.to_string(), v.to_string());
        }
    }
    Ok(m)
}

fn mget<T: std::str::FromStr>(m: &BTreeMap<String, String>, key: &str, default: T) -> Result<T> {
    match m.get(key) {
        Some(v) if !v.is_empty() => v
            .parse::<T>()
            .map_err(|_| Error::msg(format!("manifest 字段 {key} 非法: {v}"))),
        _ => Ok(default),
    }
}

fn read_opt(path: &PathBuf) -> Vec<u8> {
    fs::read(path).unwrap_or_default()
}

/// ramdisk 重新压缩。支持 gzip / lz4-frame / raw；其余格式在修改 cpio 后明确报错。
fn compress_ramdisk(cpio: &[u8], fmt: &str) -> Result<Vec<u8>> {
    match fmt {
        "gzip" => Ok(crate::compress::gzip_compress(cpio)),
        "lz4-frame" => Ok(crate::compress::lz4_frame_compress(cpio)),
        "lz4-legacy" => Ok(crate::compress::lz4_legacy_compress(cpio)),
        "xz" => crate::compress::xz_compress(cpio),
        "zstd" => crate::compress::zstd_compress(cpio),
        "raw" | "none" | "" => Ok(cpio.to_vec()),
        other => Err(Error::msg(format!(
            "ramdisk 原格式 {other} 暂不支持重新压缩；可保留原 ramdisk 文件，或改 manifest 的 ramdisk_format=gzip / lz4-frame"
        ))),
    }
}

/// 打包目录为 boot 镜像。规则：
/// - 若存在 `ramdisk.cpio` 且比 `ramdisk` 新（或 `ramdisk` 不存在），按 manifest 的
///   `ramdisk_format` 重新压缩 cpio；否则直接使用 `ramdisk` 原始字节。
/// - 其余分区文件存在即写入，缺失按空处理。
/// - 头字段来自 `boot.manifest`，缺失用版本默认值。
pub fn repack(dir: &Path, out_path: &Path) -> Result<()> {
    let m = read_manifest(&dir.join(MANIFEST))?;
    let version = Version::from_u32(mget::<u32>(&m, "version", 0)?)?;
    let page_size = mget::<u32>(&m, "page_size", if version.is_legacy() { 2048 } else { 4096 })?;
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(Error::msg(format!("非法 page_size: {page_size}")));
    }

    let kernel = read_opt(&dir.join("kernel"));
    let second = read_opt(&dir.join("second"));
    let dtb = read_opt(&dir.join("dtb"));
    let dtbo = read_opt(&dir.join("dtbo"));
    let signature = read_opt(&dir.join("signature"));

    let ramdisk_path = dir.join("ramdisk");
    let cpio_path = dir.join("ramdisk.cpio");
    let ramdisk = if cpio_path.exists() {
        let use_cpio = if ramdisk_path.exists() {
            let cpio_m = fs::metadata(&cpio_path).and_then(|x| x.modified()).ok();
            let raw_m = fs::metadata(&ramdisk_path).and_then(|x| x.modified()).ok();
            match (cpio_m, raw_m) {
                (Some(a), Some(b)) => a > b,
                (Some(_), None) => true,
                _ => false,
            }
        } else {
            true
        };
        if use_cpio {
            let fmt = m.get("ramdisk_format").map(String::as_str).unwrap_or("gzip");
            compress_ramdisk(&fs::read(&cpio_path)?, fmt)?
        } else {
            fs::read(&ramdisk_path)?
        }
    } else {
        read_opt(&ramdisk_path)
    };

    let mut hdr = BootHeader {
        version,
        page_size,
        header_size: mget::<u32>(&m, "header_size", version.default_header_size())?,
        kernel: Part::default(),
        ramdisk: Part::default(),
        second: Part::default(),
        dtb: Part::default(),
        dtbo: Part::default(),
        signature: Part::default(),
        name: m.get("name").cloned().unwrap_or_default(),
        cmdline: m.get("cmdline").cloned().unwrap_or_default(),
        extra_cmdline: m.get("extra_cmdline").cloned().unwrap_or_default(),
        os_version: mget::<u32>(&m, "os_version", 0)?,
        kernel_addr: mget::<u32>(&m, "kernel_addr", 0)?,
        ramdisk_addr: mget::<u32>(&m, "ramdisk_addr", 0)?,
        second_addr: mget::<u32>(&m, "second_addr", 0)?,
        tags_addr: mget::<u32>(&m, "tags_addr", 0)?,
        dtb_addr: mget::<u64>(&m, "dtb_addr", 0)?,
        recovery_dtbo_offset: mget::<u64>(&m, "recovery_dtbo_offset", 0)?,
        id: [0; 8],
        reserved: [0; 4],
    };
    if let Some(v) = m.get("id") {
        for (i, s) in v.split(',').take(8).enumerate() {
            hdr.id[i] = s.trim().parse::<u32>()?;
        }
    }
    if let Some(v) = m.get("reserved") {
        for (i, s) in v.split(',').take(4).enumerate() {
            hdr.reserved[i] = s.trim().parse::<u32>()?;
        }
    }

    let img = build_image(
        &hdr, &kernel, &ramdisk, &second, &dtbo, &dtb, &signature,
    )?;
    fs::write(out_path, &img)?;
    Ok(())
}

/// 按版本布局构建完整镜像字节。
pub fn build_image(
    h: &BootHeader,
    kernel: &[u8],
    ramdisk: &[u8],
    second: &[u8],
    dtbo: &[u8],
    dtb: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>> {
    let ps = h.page_size as u64;
    if ps == 0 || !h.page_size.is_power_of_two() {
        return Err(Error::msg(format!("非法 page_size: {}", h.page_size)));
    }
    let mut out: Vec<u8> = Vec::new();

    // 头（先按最大尺寸预留，再按版本截断/补齐）
    let mut hb = vec![0u8; h.version.default_header_size() as usize];
    hb[0..8].copy_from_slice(BOOT_MAGIC);
    if h.version.is_legacy() {
        put32(&mut hb, 8, kernel.len() as u32);
        put32(&mut hb, 12, h.kernel_addr);
        put32(&mut hb, 16, ramdisk.len() as u32);
        put32(&mut hb, 20, h.ramdisk_addr);
        put32(&mut hb, 24, second.len() as u32);
        put32(&mut hb, 28, h.second_addr);
        put32(&mut hb, 32, h.tags_addr);
        put32(&mut hb, 36, h.page_size);
        put32(&mut hb, 40, h.version.as_u32());
        put32(&mut hb, 44, h.os_version);
        put_cstr(&mut hb, 48, BOOT_NAME_SIZE, &h.name);
        put_cstr(&mut hb, 64, BOOT_ARGS_SIZE, &h.cmdline);
        for (i, v) in h.id.iter().enumerate() {
            put32(&mut hb, 576 + i * 4, *v);
        }
        put_cstr(&mut hb, 608, BOOT_EXTRA_ARGS_SIZE, &h.extra_cmdline);
        if !matches!(h.version, Version::V0) {
            put32(&mut hb, 1632, dtbo.len() as u32);
            put64(&mut hb, 1636, 0); // 偏移由布局决定，写 0 让解析端按顺序计算
            put32(&mut hb, 1644, h.header_size);
        }
        if h.version == Version::V2 {
            put32(&mut hb, 1648, dtb.len() as u32);
            put64(&mut hb, 1652, h.dtb_addr);
        }
    } else {
        put32(&mut hb, 8, kernel.len() as u32);
        put32(&mut hb, 12, ramdisk.len() as u32);
        put32(&mut hb, 16, h.os_version);
        put32(&mut hb, 20, h.header_size);
        for (i, v) in h.reserved.iter().enumerate() {
            put32(&mut hb, 24 + i * 4, *v);
        }
        put32(&mut hb, 40, h.version.as_u32());
        put_cstr(&mut hb, 44, V3_CMDLINE_SIZE, &h.cmdline);
        if h.version == Version::V4 {
            put32(&mut hb, 1580, signature.len() as u32);
        }
    }
    out.extend_from_slice(&hb);
    // 头本身必须先补齐到 page_size，kernel 才从第一页之后开始。
    let head_pad = align_up(out.len() as u64, ps) as usize - out.len();
    out.resize(out.len() + head_pad, 0);

    let push_padded = |out: &mut Vec<u8>, data: &[u8]| {
        out.extend_from_slice(data);
        let pad = align_up(out.len() as u64, ps) as usize - out.len();
        out.resize(out.len() + pad, 0);
    };
    push_padded(&mut out, kernel);
    push_padded(&mut out, ramdisk);
    if h.version.is_legacy() {
        push_padded(&mut out, second);
        if !matches!(h.version, Version::V0) {
            push_padded(&mut out, dtbo);
        }
        if h.version == Version::V2 {
            push_padded(&mut out, dtb);
        }
    } else if h.version == Version::V4 {
        push_padded(&mut out, signature);
    }
    Ok(out)
}

fn put32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn put_cstr(buf: &mut [u8], off: usize, size: usize, s: &str) {
    let b = s.as_bytes();
    let n = b.len().min(size.saturating_sub(1));
    buf[off..off + n].copy_from_slice(&b[..n]);
    // 其余保持 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::cpio::CpioEntry;
    use crate::io::MemImage;

    fn make_boot(ramdisk: &[u8]) -> Vec<u8> {
        let ps = 2048usize;
        let mut img = vec![0u8; ps * 32];
        img[0..8].copy_from_slice(BOOT_MAGIC);
        img[8..12].copy_from_slice(&(64u32).to_le_bytes()); // kernel_size
        img[16..20].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        img[20..24].copy_from_slice(&(ps as u32).to_le_bytes()); // header_size
        img[24..28].copy_from_slice(&0u32.to_le_bytes()); // second_size
        img[36..40].copy_from_slice(&(ps as u32).to_le_bytes());
        img[40..44].copy_from_slice(&0u32.to_le_bytes()); // v0
        img[48..55].copy_from_slice(b"test\0\0\0");
        img[64..76].copy_from_slice(b"console=tty\0");
        img[ps..ps + 64].fill(0xAA); // kernel
        let roff = ps + ps; // ramdisk 从第二页开始
        img[roff..roff + ramdisk.len()].copy_from_slice(ramdisk);
        img
    }

    #[test]
    fn parse_v0_header_and_parts() {
        let cpio = crate::archive::cpio::build(&[CpioEntry::file("init", b"#!/bin/sh\n".to_vec())])
            .unwrap();
        let img = make_boot(&cpio);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(h.version, Version::V0);
        assert_eq!(h.page_size, 2048);
        assert_eq!(h.name, "test");
        assert_eq!(h.cmdline, "console=tty");
        let kernel = part(&mut io, &h, "kernel").unwrap();
        assert_eq!(kernel.len(), 64);
        assert!(kernel.iter().all(|&b| b == 0xAA));
        assert_eq!(ramdisk_format(&mut io, &h).unwrap(), "raw");
    }

    #[test]
    fn ramdisk_cpio_parse_and_classify() {
        let cpio = crate::archive::cpio::build(&[
            CpioEntry::file("init", b"x".to_vec()),
            CpioEntry::file("etc/recovery.fstab", b"y".to_vec()),
        ])
        .unwrap();
        let img = make_boot(&cpio);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        let entries = ramdisk_cpio(&mut io, &h).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(classify(&entries), "recovery");
    }

    #[test]
    fn gzip_ramdisk() {
        let cpio = crate::archive::cpio::build(&[CpioEntry::file("init", b"ok".to_vec())]).unwrap();
        let gz = crate::compress::gzip_compress(&cpio);
        let img = make_boot(&gz);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(ramdisk_format(&mut io, &h).unwrap(), "gzip");
        let entries = ramdisk_cpio(&mut io, &h).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "init");
    }

    #[test]
    fn lz4_frame_ramdisk() {
        let cpio = crate::archive::cpio::build(&[
            CpioEntry::file("init", b"ok".to_vec()),
            CpioEntry::file("fstab", b"/dev/root / ext4 ro\n".repeat(20)),
        ])
        .unwrap();
        let lz4 = crate::compress::lz4_frame_compress(&cpio);
        let img = make_boot(&lz4);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(ramdisk_format(&mut io, &h).unwrap(), "lz4-frame");
        let entries = ramdisk_cpio(&mut io, &h).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "init");
    }

    #[test]
    fn unpack_repack_roundtrip_lz4_frame() {
        let cpio = crate::archive::cpio::build(&[CpioEntry::file(
            "init",
            b"echo lz4 ramdisk\n".repeat(64),
        )])
        .unwrap();
        let img = make_boot(&crate::compress::lz4_frame_compress(&cpio));
        let mut io = MemImage::new(&img);
        let dir = std::env::temp_dir().join(format!("fstool-boot-lz4-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        unpack(&mut io, &dir).unwrap();
        // 删除原始 ramdisk → repack 必须从 ramdisk.cpio 按 manifest 格式重压
        fs::remove_file(dir.join("ramdisk")).unwrap();

        let out = dir.join("repacked.img");
        repack(&dir, &out).unwrap();
        let bytes = fs::read(&out).unwrap();
        let mut io2 = MemImage::new(bytes);
        let h2 = open(&mut io2).unwrap();
        assert_eq!(ramdisk_format(&mut io2, &h2).unwrap(), "lz4-frame");
        let entries = ramdisk_cpio(&mut io2, &h2).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "init");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_bad_magic() {
        let img = vec![0u8; 4096];
        let mut io = MemImage::new(&img);
        assert!(open(&mut io).is_err());
    }

    #[test]
    fn v3_header_uses_fixed_page_size_and_cmdline() {
        let mut buf = vec![0u8; 4096];
        buf[0..8].copy_from_slice(BOOT_MAGIC);
        buf[8..12].copy_from_slice(&4096u32.to_le_bytes()); // kernel_size
        buf[12..16].copy_from_slice(&2048u32.to_le_bytes()); // ramdisk_size
        buf[16..20].copy_from_slice(&(12u32 << 11 | 7u32 << 7 | 30u32).to_le_bytes()); // os_version
        buf[20..24].copy_from_slice(&1580u32.to_le_bytes()); // header_size
        buf[40..44].copy_from_slice(&3u32.to_le_bytes()); // v3
        let cmd = b"console=ttyMSM0 androidboot.hardware=qcom";
        buf[44..44 + cmd.len()].copy_from_slice(cmd);
        let h = parse_header(&buf).unwrap();
        assert_eq!(h.version, Version::V3);
        assert_eq!(h.page_size, 4096);
        assert_eq!(h.header_size, 1580);
        assert_eq!(h.cmdline, String::from_utf8_lossy(cmd));
        assert_eq!(h.kernel.offset, 4096);
        assert_eq!(h.ramdisk.offset, 4096 + 4096);
        assert_eq!(h.ramdisk.size, 2048);
        assert_eq!(h.signature.size, 0);
    }

    #[test]
    fn v4_signature_layout() {
        let mut buf = vec![0u8; 4096];
        buf[0..8].copy_from_slice(BOOT_MAGIC);
        buf[8..12].copy_from_slice(&4096u32.to_le_bytes());
        buf[12..16].copy_from_slice(&2048u32.to_le_bytes());
        buf[20..24].copy_from_slice(&1584u32.to_le_bytes());
        buf[40..44].copy_from_slice(&4u32.to_le_bytes());
        buf[1580..1584].copy_from_slice(&4096u32.to_le_bytes()); // signature_size
        let h = parse_header(&buf).unwrap();
        assert_eq!(h.version, Version::V4);
        assert_eq!(h.signature.size, 4096);
        // ramdisk 4096 起，占 1 页（2048→4096）；signature 再对齐一页
        assert_eq!(h.signature.offset, 4096 + 4096 + 4096);
    }

    #[test]
    fn unpack_repack_roundtrip_v0() {
        let cpio = crate::archive::cpio::build(&[CpioEntry::file("init", b"hello".to_vec())])
            .unwrap();
        let gz = crate::compress::gzip_compress(&cpio);
        let img = make_boot(&gz);
        let mut io = MemImage::new(&img);
        let dir = std::env::temp_dir().join(format!("fstool-boot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        unpack(&mut io, &dir).unwrap();
        assert!(dir.join("kernel").exists());
        assert!(dir.join("ramdisk").exists());
        assert!(dir.join("ramdisk.cpio").exists());
        assert!(dir.join(MANIFEST).exists());

        let out = dir.join("repacked.img");
        repack(&dir, &out).unwrap();
        let bytes = fs::read(&out).unwrap();
        let mut io2 = MemImage::new(bytes);
        let h2 = open(&mut io2).unwrap();
        assert_eq!(h2.version, Version::V0);
        assert_eq!(h2.cmdline, "console=tty");
        let kernel = part(&mut io2, &h2, "kernel").unwrap();
        assert!(kernel.iter().all(|&b| b == 0xAA));
        let entries = ramdisk_cpio(&mut io2, &h2).unwrap();
        assert_eq!(entries[0].name, "init");
        let _ = fs::remove_dir_all(&dir);
    }
}
