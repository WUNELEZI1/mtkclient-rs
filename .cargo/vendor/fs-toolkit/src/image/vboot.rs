//! Android vendor_boot 镜像解析、解包与打包（v3/v4），零外部依赖。
//!
//! 参考 AOSP `system/tools/mkbootimg/include/bootimg/bootimg.h`：
//! - magic `"VNDRBOOT"`，`header_version`@8、`page_size`@12、
//!   `vendor_ramdisk_size`@24、`cmdline`@28（2048 字节）、`tags_addr`@2076、
//!   `name`@2080、`header_size`@2096、`dtb_size`@2100、`dtb_addr`@2104。
//! - v4 追加 `vendor_ramdisk_table_size`@2112、`entry_num`@2116、
//!   `entry_size`@2120、`bootconfig_size`@2124。
//! - 布局：header（补齐 page_size）→ vendor_ramdisk → dtb →（v4）table →
//!   （v4）bootconfig，逐段按页对齐。
//!
//! vendor_ramdisk 表项（v4，108 字节）：size/offset/type/name[32]/board_id[16]。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::io::RandomRead;

pub const VENDOR_BOOT_MAGIC: &[u8; 8] = b"VNDRBOOT";
const ARGS_SIZE: usize = 2048;
const NAME_SIZE: usize = 16;
const V3_HEADER_SIZE: u32 = 2112;
const V4_HEADER_SIZE: u32 = 2128;
const TABLE_ENTRY_SIZE: u32 = 108;

/// vendor_ramdisk 表项类型（AOSP `vendor_ramdisk_table_entry_v4`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RamdiskType {
    None,
    Platform,
    Recovery,
    Dlkm,
    Unknown(u32),
}

impl RamdiskType {
    fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::None,
            1 => Self::Platform,
            2 => Self::Recovery,
            3 => Self::Dlkm,
            n => Self::Unknown(n),
        }
    }

    pub fn as_u32(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Platform => 1,
            Self::Recovery => 2,
            Self::Dlkm => 3,
            Self::Unknown(n) => n,
        }
    }

    pub fn name(self) -> String {
        match self {
            Self::None => "none".to_string(),
            Self::Platform => "platform".to_string(),
            Self::Recovery => "recovery".to_string(),
            Self::Dlkm => "dlkm".to_string(),
            Self::Unknown(n) => format!("unknown({n})"),
        }
    }
}

/// 一个 vendor_ramdisk 片段。
#[derive(Debug, Clone)]
pub struct RamdiskEntry {
    pub size: u32,
    pub offset: u32,
    pub ty: RamdiskType,
    pub name: String,
    pub board_id: [u32; 16],
}

impl RamdiskEntry {
    fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < TABLE_ENTRY_SIZE as usize {
            return Err(Error::msg("vendor_ramdisk_table_entry 短读"));
        }
        let rd32 = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().expect("len=4"));
        let mut board_id = [0u32; 16];
        for (i, v) in board_id.iter_mut().enumerate() {
            *v = rd32(44 + i * 4);
        }
        let name_end = buf[12..44].iter().position(|&c| c == 0).unwrap_or(32);
        Ok(Self {
            size: rd32(0),
            offset: rd32(4),
            ty: RamdiskType::from_u32(rd32(8)),
            name: String::from_utf8_lossy(&buf[12..12 + name_end]).into_owned(),
            board_id,
        })
    }

    pub fn write(&self, out: &mut [u8]) {
        out[0..4].copy_from_slice(&self.size.to_le_bytes());
        out[4..8].copy_from_slice(&self.offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.ty.as_u32().to_le_bytes());
        let nb = self.name.as_bytes();
        let n = nb.len().min(31);
        out[12..12 + n].copy_from_slice(&nb[..n]);
        for (i, v) in self.board_id.iter().enumerate() {
            out[44 + i * 4..48 + i * 4].copy_from_slice(&v.to_le_bytes());
        }
    }
}

/// 一个分区在镜像内的位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Part {
    pub offset: u64,
    pub size: u64,
}

/// vendor_boot header 解析结果。
#[derive(Debug, Clone)]
pub struct VendorBootHeader {
    pub version: u32,
    pub page_size: u32,
    pub header_size: u32,
    pub kernel_addr: u32,
    pub ramdisk_addr: u32,
    pub tags_addr: u32,
    pub dtb_addr: u64,
    pub name: String,
    pub cmdline: String,
    pub vendor_ramdisk: Part,
    pub dtb: Part,
    pub table: Part,
    pub bootconfig: Part,
    pub table_entry_num: u32,
    pub table_entry_size: u32,
}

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
        .ok_or_else(|| Error::msg(format!("vendor_boot header 越界 @{off}")))
}

fn rd64(buf: &[u8], off: usize) -> Result<u64> {
    buf.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().expect("len=8")))
        .ok_or_else(|| Error::msg(format!("vendor_boot header 越界 @{off}")))
}

/// 解析 vendor_boot 头（至少 2128 字节）。
pub fn parse_header(buf: &[u8]) -> Result<VendorBootHeader> {
    if buf.len() < V3_HEADER_SIZE as usize {
        return Err(Error::msg("vendor_boot 头小于 2112 字节"));
    }
    if &buf[0..8] != VENDOR_BOOT_MAGIC {
        return Err(Error::msg(format!(
            "vendor_boot magic 错误: {:02X?}",
            &buf[0..8]
        )));
    }
    let version = rd32(buf, 8)?;
    if !(3..=4).contains(&version) {
        return Err(Error::msg(format!("未知 vendor_boot 版本 {version}")));
    }
    let page_size = rd32(buf, 12)?;
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(Error::msg(format!("非法 page_size: {page_size}")));
    }
    let ps = page_size as u64;
    let vendor_ramdisk_size = rd32(buf, 24)? as u64;
    let header_size = rd32(buf, 2096)?;
    let dtb_size = rd32(buf, 2100)? as u64;

    let vendor_ramdisk_off = ps;
    let dtb_off = align_up(vendor_ramdisk_off + vendor_ramdisk_size, ps);
    let mut cur = align_up(dtb_off + dtb_size, ps);

    let (table, bootconfig, table_entry_num, table_entry_size) = if version == 4 {
        if buf.len() < V4_HEADER_SIZE as usize {
            return Err(Error::msg("vendor_boot v4 头小于 2128 字节"));
        }
        let table_size = rd32(buf, 2112)? as u64;
        let num = rd32(buf, 2116)?;
        let entry_size = rd32(buf, 2120)?;
        let bootconfig_size = rd32(buf, 2124)? as u64;
        let table_off = cur;
        cur = align_up(table_off + table_size, ps);
        let bootconfig_off = cur;
        (
            Part { offset: table_off, size: table_size },
            Part { offset: bootconfig_off, size: bootconfig_size },
            num,
            entry_size,
        )
    } else {
        (Part::default(), Part::default(), 0, 0)
    };

    Ok(VendorBootHeader {
        version,
        page_size,
        header_size,
        kernel_addr: rd32(buf, 16)?,
        ramdisk_addr: rd32(buf, 20)?,
        tags_addr: rd32(buf, 2076)?,
        dtb_addr: rd64(buf, 2104)?,
        name: cstr(&buf[2080..2080 + NAME_SIZE]),
        cmdline: cstr(&buf[28..28 + ARGS_SIZE]),
        vendor_ramdisk: Part { offset: vendor_ramdisk_off, size: vendor_ramdisk_size },
        dtb: Part { offset: dtb_off, size: dtb_size },
        table,
        bootconfig,
        table_entry_num,
        table_entry_size,
    })
}

/// 打开 vendor_boot 镜像。
pub fn open<R: RandomRead + ?Sized>(io: &mut R) -> Result<VendorBootHeader> {
    let head = io.read_at(0, 4096)?;
    parse_header(&head)
}

pub const PART_NAMES: [&str; 4] = ["vendor_ramdisk", "dtb", "vendor_ramdisk_table", "bootconfig"];

fn part_of(h: &VendorBootHeader, name: &str) -> Result<Part> {
    Ok(match name {
        "vendor_ramdisk" => h.vendor_ramdisk,
        "dtb" => h.dtb,
        "vendor_ramdisk_table" => h.table,
        "bootconfig" => h.bootconfig,
        _ => return Err(Error::msg(format!("未知 vendor_boot 分区: {name}"))),
    })
}

/// 按名取原始分区字节。
pub fn part<R: RandomRead + ?Sized>(
    io: &mut R,
    h: &VendorBootHeader,
    name: &str,
) -> Result<Vec<u8>> {
    let p = part_of(h, name)?;
    if p.size == 0 {
        return Ok(Vec::new());
    }
    io.read_at(p.offset, p.size)
}

/// 解析 v4 的 vendor_ramdisk 表。
pub fn ramdisk_table<R: RandomRead + ?Sized>(
    io: &mut R,
    h: &VendorBootHeader,
) -> Result<Vec<RamdiskEntry>> {
    if h.table.size == 0 || h.table_entry_num == 0 {
        return Ok(Vec::new());
    }
    let raw = io.read_at(h.table.offset, h.table.size)?;
    let esz = if h.table_entry_size == 0 { TABLE_ENTRY_SIZE } else { h.table_entry_size } as usize;
    let mut out = Vec::new();
    for i in 0..h.table_entry_num as usize {
        let start = i * esz;
        if start + esz > raw.len() {
            return Err(Error::msg("vendor_ramdisk 表项越界"));
        }
        out.push(RamdiskEntry::parse(&raw[start..start + esz])?);
    }
    Ok(out)
}

const MANIFEST: &str = "vendor_boot.manifest";

/// 解包 vendor_boot 到目录：各分区原始字节 + manifest；v4 另按表项拆出片段。
pub fn unpack<R: RandomRead + ?Sized>(io: &mut R, dir: &Path) -> Result<VendorBootHeader> {
    let h = open(io)?;
    fs::create_dir_all(dir)?;
    for name in PART_NAMES {
        let p = part_of(&h, name)?;
        if p.size > 0 {
            fs::write(dir.join(name), io.read_at(p.offset, p.size)?)?;
        }
    }
    if h.version == 4 && h.table.size > 0 {
        let table = ramdisk_table(io, &h)?;
        let vr = part(io, &h, "vendor_ramdisk")?;
        for (i, e) in table.iter().enumerate() {
            let start = e.offset as usize;
            let len = e.size as usize;
            if start + len > vr.len() {
                continue;
            }
            let label = if e.name.is_empty() { format!("{i}") } else { e.name.clone() };
            fs::write(dir.join(format!("ramdisk_{label}")), &vr[start..start + len])?;
        }
    }

    let mut m = BTreeMap::new();
    m.insert("magic", "VNDRBOOT".to_string());
    m.insert("version", h.version.to_string());
    m.insert("page_size", h.page_size.to_string());
    m.insert("header_size", h.header_size.to_string());
    m.insert("kernel_addr", h.kernel_addr.to_string());
    m.insert("ramdisk_addr", h.ramdisk_addr.to_string());
    m.insert("tags_addr", h.tags_addr.to_string());
    m.insert("dtb_addr", h.dtb_addr.to_string());
    m.insert("name", h.name.clone());
    m.insert("cmdline", h.cmdline.clone());
    m.insert("table_entry_num", h.table_entry_num.to_string());
    m.insert("table_entry_size", h.table_entry_size.to_string());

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

/// 从解包目录重新打包 vendor_boot。
pub fn repack(dir: &Path, out_path: &Path) -> Result<()> {
    let m = read_manifest(&dir.join(MANIFEST))?;
    let version = mget::<u32>(&m, "version", 4)?;
    if !(3..=4).contains(&version) {
        return Err(Error::msg(format!("不支持的 vendor_boot 版本 {version}")));
    }
    let page_size = mget::<u32>(&m, "page_size", 4096)?;
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(Error::msg(format!("非法 page_size: {page_size}")));
    }
    let vendor_ramdisk = read_opt(&dir.join("vendor_ramdisk"));
    let dtb = read_opt(&dir.join("dtb"));
    let table_raw = read_opt(&dir.join("vendor_ramdisk_table"));
    let bootconfig = read_opt(&dir.join("bootconfig"));

    let table_entry_num = if table_raw.is_empty() {
        0
    } else {
        mget::<u32>(&m, "table_entry_num", 0)?
    };
    let table_entry_size = mget::<u32>(
        &m,
        "table_entry_size",
        if table_raw.is_empty() { 0 } else { TABLE_ENTRY_SIZE },
    )?;

    let ps = page_size as u64;
    let mut hdr = vec![0u8; if version == 4 { V4_HEADER_SIZE as usize } else { V3_HEADER_SIZE as usize }];
    hdr[0..8].copy_from_slice(VENDOR_BOOT_MAGIC);
    hdr[8..12].copy_from_slice(&version.to_le_bytes());
    hdr[12..16].copy_from_slice(&page_size.to_le_bytes());
    hdr[16..20].copy_from_slice(&mget::<u32>(&m, "kernel_addr", 0)?.to_le_bytes());
    hdr[20..24].copy_from_slice(&mget::<u32>(&m, "ramdisk_addr", 0)?.to_le_bytes());
    hdr[24..28].copy_from_slice(&(vendor_ramdisk.len() as u32).to_le_bytes());
    let cmd = m.get("cmdline").cloned().unwrap_or_default();
    let cb = cmd.as_bytes();
    let cn = cb.len().min(ARGS_SIZE - 1);
    hdr[28..28 + cn].copy_from_slice(&cb[..cn]);
    hdr[2076..2080].copy_from_slice(&mget::<u32>(&m, "tags_addr", 0)?.to_le_bytes());
    let nm = m.get("name").cloned().unwrap_or_default();
    let nb = nm.as_bytes();
    let nn = nb.len().min(NAME_SIZE - 1);
    hdr[2080..2080 + nn].copy_from_slice(&nb[..nn]);
    hdr[2096..2100].copy_from_slice(&mget::<u32>(&m, "header_size", V3_HEADER_SIZE)?.to_le_bytes());
    hdr[2100..2104].copy_from_slice(&(dtb.len() as u32).to_le_bytes());
    hdr[2104..2112].copy_from_slice(&mget::<u64>(&m, "dtb_addr", 0)?.to_le_bytes());
    if version == 4 {
        hdr[2112..2116].copy_from_slice(&(table_raw.len() as u32).to_le_bytes());
        hdr[2116..2120].copy_from_slice(&table_entry_num.to_le_bytes());
        hdr[2120..2124].copy_from_slice(&table_entry_size.to_le_bytes());
        hdr[2124..2128].copy_from_slice(&(bootconfig.len() as u32).to_le_bytes());
    }

    let mut out = hdr;
    out.resize(align_up(out.len() as u64, ps) as usize, 0);
    let push_padded = |out: &mut Vec<u8>, data: &[u8]| {
        out.extend_from_slice(data);
        out.resize(align_up(out.len() as u64, ps) as usize, 0);
    };
    push_padded(&mut out, &vendor_ramdisk);
    push_padded(&mut out, &dtb);
    if version == 4 {
        push_padded(&mut out, &table_raw);
        push_padded(&mut out, &bootconfig);
    }
    fs::write(out_path, &out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::MemImage;

    fn make_vboot(version: u32, vr: &[u8], dtb: &[u8], table: &[u8], bootconfig: &[u8]) -> Vec<u8> {
        let ps = 4096usize;
        let mut hdr = vec![0u8; if version == 4 { 2128 } else { 2112 }];
        hdr[0..8].copy_from_slice(VENDOR_BOOT_MAGIC);
        hdr[8..12].copy_from_slice(&version.to_le_bytes());
        hdr[12..16].copy_from_slice(&(ps as u32).to_le_bytes());
        hdr[16..20].copy_from_slice(&0x8000u32.to_le_bytes());
        hdr[20..24].copy_from_slice(&0x1000000u32.to_le_bytes());
        hdr[24..28].copy_from_slice(&(vr.len() as u32).to_le_bytes());
        hdr[28..28 + 20].copy_from_slice(b"console=ttyMSM0\x00\x00\x00\x00\x00");
        hdr[2076..2080].copy_from_slice(&0x100u32.to_le_bytes());
        hdr[2080..2084].copy_from_slice(b"vndr");
        hdr[2096..2100].copy_from_slice(&if version == 4 { 2128u32 } else { 2112u32 }.to_le_bytes());
        hdr[2100..2104].copy_from_slice(&(dtb.len() as u32).to_le_bytes());
        hdr[2104..2112].copy_from_slice(&0x1F00000u64.to_le_bytes());
        if version == 4 {
            hdr[2112..2116].copy_from_slice(&(table.len() as u32).to_le_bytes());
            hdr[2116..2120].copy_from_slice(&1u32.to_le_bytes());
            hdr[2120..2124].copy_from_slice(&TABLE_ENTRY_SIZE.to_le_bytes());
            hdr[2124..2128].copy_from_slice(&(bootconfig.len() as u32).to_le_bytes());
        }
        let pad = |b: &[u8]| {
            let mut v = b.to_vec();
            v.resize(align_up(v.len() as u64, ps as u64) as usize, 0);
            v
        };
        let mut img = pad(&hdr);
        img.extend(pad(vr));
        img.extend(pad(dtb));
        if version == 4 {
            img.extend(pad(table));
            img.extend(pad(bootconfig));
        }
        img
    }

    #[test]
    fn parse_v3_and_parts() {
        let vr = vec![0xAA; 300];
        let dtb = vec![0xBB; 100];
        let img = make_vboot(3, &vr, &dtb, &[], &[]);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(h.version, 3);
        assert_eq!(h.page_size, 4096);
        assert_eq!(h.vendor_ramdisk.offset, 4096);
        assert_eq!(h.vendor_ramdisk.size, 300);
        assert_eq!(h.dtb.offset, 8192);
        assert_eq!(part(&mut io, &h, "vendor_ramdisk").unwrap(), vr);
        assert_eq!(part(&mut io, &h, "dtb").unwrap(), dtb);
        assert_eq!(h.cmdline, "console=ttyMSM0");
    }

    #[test]
    fn parse_v4_table_and_bootconfig() {
        let vr = vec![0x11; 512];
        let dtb = vec![0x22; 64];
        let mut table = vec![0u8; TABLE_ENTRY_SIZE as usize];
        let entry = RamdiskEntry {
            size: 128,
            offset: 0,
            ty: RamdiskType::Platform,
            name: "platform".to_string(),
            board_id: [0; 16],
        };
        entry.write(&mut table);
        let bc = b"androidboot.foo=1";
        let img = make_vboot(4, &vr, &dtb, &table, bc);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(h.version, 4);
        assert_eq!(h.table.size, TABLE_ENTRY_SIZE as u64);
        assert_eq!(h.bootconfig.size, bc.len() as u64);
        let entries = ramdisk_table(&mut io, &h).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "platform");
        assert_eq!(entries[0].ty, RamdiskType::Platform);
        assert_eq!(entries[0].size, 128);
        assert_eq!(part(&mut io, &h, "bootconfig").unwrap(), bc);
    }

    #[test]
    fn unpack_repack_roundtrip_v4() {
        let vr = vec![0x33; 700];
        let dtb = vec![0x44; 200];
        let mut table = vec![0u8; TABLE_ENTRY_SIZE as usize];
        RamdiskEntry {
            size: 700,
            offset: 0,
            ty: RamdiskType::Dlkm,
            name: "dlkm".to_string(),
            board_id: [7; 16],
        }
        .write(&mut table);
        let bc = b"androidboot.test=ok";
        let img = make_vboot(4, &vr, &dtb, &table, bc);
        let mut io = MemImage::new(&img);
        let dir = std::env::temp_dir().join(format!("fstool-vboot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        unpack(&mut io, &dir).unwrap();
        assert!(dir.join("vendor_ramdisk").exists());
        assert!(dir.join("dtb").exists());
        assert!(dir.join("vendor_ramdisk_table").exists());
        assert!(dir.join("bootconfig").exists());
        assert!(dir.join("ramdisk_dlkm").exists());

        let out = dir.join("repacked.img");
        repack(&dir, &out).unwrap();
        let bytes = fs::read(&out).unwrap();
        let mut io2 = MemImage::new(bytes);
        let h2 = open(&mut io2).unwrap();
        assert_eq!(h2.version, 4);
        assert_eq!(part(&mut io2, &h2, "vendor_ramdisk").unwrap(), vr);
        assert_eq!(part(&mut io2, &h2, "dtb").unwrap(), dtb);
        assert_eq!(part(&mut io2, &h2, "bootconfig").unwrap(), bc);
        let e2 = ramdisk_table(&mut io2, &h2).unwrap();
        assert_eq!(e2[0].name, "dlkm");
        assert_eq!(e2[0].board_id[15], 7);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_bad_magic() {
        let img = vec![0u8; 4096];
        let mut io = MemImage::new(&img);
        assert!(open(&mut io).is_err());
    }
}
