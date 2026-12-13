//! 纯 Rust cpio newc / crc（070701 / 070702）读写，零外部依赖。
//!
//! 用于 Android boot/recovery ramdisk 的解析与改写。newc 是 boot ramdisk 的事实标准。
//! 每个条目：110 字节 ASCII 十六进制头 + NUL 结尾文件名（4 字节对齐） + 数据（4 字节对齐）。
//! 以 `TRAILER!!!` 条目结束。
//!
//! ## 070702 的「CRC」是累加和，不是 CRC32
//!
//! cpio(5) 与 Linux `Documentation/early-userspace/buffer-format.txt` 均明确：
//! `c_chksum` 是文件数据所有字节的 **32 位无符号累加和**（逐字节 `u32::wrapping_add`），
//! cpio 把它称作 "crc" 属于历史误称。GNU cpio `src/copyout.c::read_for_checksum` 亦如此实现。
//! 因此这里按累加和校验；若误用 CRC32，所有真实 070702 归档都会校验失败。
//! 注意 GNU cpio 不对 symlink 计算/校验该字段（其数据为链接目标但 checksum 写 0），
//! 本实现遵循同一规则，避免把合法 symlink 误判为损坏。

use crate::error::{Error, Result};

pub const NEWC_MAGIC: &[u8; 6] = b"070701";
pub const CRC_MAGIC: &[u8; 6] = b"070702";
/// 旧名，保留兼容。
pub const CRNC_MAGIC: &[u8; 6] = CRC_MAGIC;

/// 归档格式。影响写出时使用的魔数与 checksum 字段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpioFormat {
    Newc,
    Crc,
}

impl CpioFormat {
    pub fn magic(self) -> &'static [u8; 6] {
        match self {
            Self::Newc => NEWC_MAGIC,
            Self::Crc => CRC_MAGIC,
        }
    }
}

/// 一个 cpio 条目。字段覆盖 newc 头部的全部元数据，确保读→改→写往返不丢信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioEntry {
    pub name: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mtime: u32,
    pub data: Vec<u8>,
    pub ino: u32,
    /// 宿主设备号（c_devmajor / c_devminor）。
    pub devmajor: u32,
    pub devminor: u32,
    /// 设备节点引用（c_rdevmajor / c_rdevminor），仅字符/块设备有意义。
    pub rdevmajor: u32,
    pub rdevminor: u32,
    /// 该条目在归档中是否为 070702（带累加和校验）。
    pub crc_format: bool,
}

impl CpioEntry {
    /// 构造一个普通文件条目（权限 0644）。
    pub fn file(name: impl Into<String>, data: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            mode: 0o100644,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            data,
            ino: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            crc_format: false,
        }
    }

    /// 构造目录条目。
    pub fn dir(name: impl Into<String>) -> Self {
        Self {
            mode: 0o040755,
            nlink: 2,
            ..Self::file(name, Vec::new())
        }
    }

    /// 构造符号链接条目（数据为链接目标，不带 NUL）。
    pub fn symlink(name: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            mode: 0o120777,
            data: target.into().into_bytes(),
            ..Self::file(name, Vec::new())
        }
    }

    /// 构造硬链接条目：与 `target` 共享 `(devmajor, devminor, ino)`，自身不带数据。
    pub fn hardlink(name: impl Into<String>, target: &CpioEntry) -> Self {
        Self {
            nlink: 2,
            ino: target.ino,
            devmajor: target.devmajor,
            devminor: target.devminor,
            crc_format: target.crc_format,
            ..Self::file(name, Vec::new())
        }
    }

    pub fn is_dir(&self) -> bool {
        self.mode & 0xF000 == 0x4000
    }

    pub fn is_symlink(&self) -> bool {
        self.mode & 0xF000 == 0xA000
    }
}

/// cpio 的「checksum」：数据区所有字节的 32 位无符号累加和（非 CRC32）。
pub fn sum32(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    for &b in data {
        sum = sum.wrapping_add(b as u32);
    }
    sum
}

/// 磁盘上一条目（含未回填的硬链接标记）。
#[derive(Debug)]
struct RawEntry {
    entry: CpioEntry,
}

/// 解析 newc / crc cpio 归档，返回全部条目（不含 TRAILER）。
///
/// - 070702 条目校验累加和；不符返回错误（不再静默接受损坏数据）。
/// - symlink 按 GNU cpio 规则跳过校验。
/// - 硬链接按 `(devmajor, devminor, ino)` 回填数据。
pub fn parse(buf: &[u8]) -> Result<Vec<CpioEntry>> {
    let mut raw = Vec::new();
    let mut pos = 0usize;

    loop {
        if pos + 110 > buf.len() {
            return Err(Error::msg(format!(
                "cpio: 头截断 @{}（剩余 {} 字节）",
                pos,
                buf.len().saturating_sub(pos)
            )));
        }

        let magic = &buf[pos..pos + 6];
        let crc_format = if magic == NEWC_MAGIC {
            false
        } else if magic == CRC_MAGIC {
            true
        } else {
            // 允许尾部全零填充。
            if buf[pos..].iter().all(|&b| b == 0) {
                break;
            }
            return Err(Error::msg(format!(
                "cpio: 非法魔数 @{}: {:02X?}",
                pos, magic
            )));
        };

        // 头字段：c_ino@6 c_mode@14 c_uid@22 c_gid@30 c_nlink@38 c_mtime@46
        //         c_filesize@54 c_devmajor@62 c_devminor@70 c_rdevmajor@78 c_rdevminor@86
        //         c_namesize@94 c_check@102 —— 各 8 位十六进制 ASCII。
        let hx = |off: usize| -> Result<u32> {
            let s = &buf[pos + off..pos + off + 8];
            let text = std::str::from_utf8(s).map_err(|_| Error::msg("cpio: 头字段非 ASCII"))?;
            u32::from_str_radix(text, 16)
                .map_err(|_| Error::msg("cpio: 头字段非法十六进制"))
        };

        let ino = hx(6)?;
        let mode = hx(14)?;
        let uid = hx(22)?;
        let gid = hx(30)?;
        let nlink = hx(38)?;
        let mtime = hx(46)?;
        let filesize = hx(54)? as usize;
        let devmajor = hx(62)?;
        let devminor = hx(70)?;
        let rdevmajor = hx(78)?;
        let rdevminor = hx(86)?;
        let namesize = hx(94)? as usize;
        let check = hx(102)?;

        if namesize == 0 || namesize > 4096 {
            return Err(Error::msg(format!("cpio: namesize 异常 {namesize} @{}", pos)));
        }
        let name_start = pos + 110;
        let name_end = name_start
            .checked_add(namesize)
            .ok_or_else(|| Error::msg("cpio: 名字长度溢出"))?;
        if name_end > buf.len() {
            return Err(Error::msg("cpio: 文件名越界"));
        }
        if buf[name_end - 1] != 0 {
            return Err(Error::msg(format!(
                "cpio: 文件名未以 NUL 结尾 @{}",
                name_start
            )));
        }
        // namesize 中的 NUL 只应出现在末尾；中途 NUL 说明头损坏。
        let name_bytes = &buf[name_start..name_end - 1];
        if name_bytes.contains(&0) {
            return Err(Error::msg(format!(
                "cpio: 文件名含内嵌 NUL @{}",
                name_start
            )));
        }
        let name = String::from_utf8_lossy(name_bytes).into_owned();

        // 数据区从名字字段 4 字节对齐后开始。
        let data_start = align4(name_end);
        let data_end = data_start
            .checked_add(filesize)
            .ok_or_else(|| Error::msg("cpio: 数据长度溢出"))?;
        let next = align4(data_end);

        if name == "TRAILER!!!" {
            // 归档结束标记不得携带数据（buffer-format.txt 明确要求）。
            if filesize != 0 {
                return Err(Error::msg(format!(
                    "cpio: TRAILER 携带数据 {filesize} 字节"
                )));
            }
            break;
        }
        if data_end > buf.len() {
            return Err(Error::msg(format!(
                "cpio: 数据越界（{} > {}）",
                data_end,
                buf.len()
            )));
        }
        let data = buf[data_start..data_end].to_vec();

        let entry = CpioEntry {
            name,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            data,
            ino,
            devmajor,
            devminor,
            rdevmajor,
            rdevminor,
            crc_format,
        };

        // 070702 校验：GNU cpio 对 symlink 不算 checksum，对其余条目按字节累加和。
        if crc_format && !entry.is_symlink() {
            let actual = sum32(&entry.data);
            if actual != check {
                return Err(Error::msg(format!(
                    "cpio: {} checksum 错误（实际 0x{actual:08X}，应为 0x{check:08X}）",
                    entry.name
                )));
            }
        }

        raw.push(RawEntry { entry });
        pos = next;
    }

    // 硬链接回填：按 (devmajor, devminor, ino) 索引首个带数据的条目。
    // 两遍处理，兼容「数据条目出现在链接条目之后」的归档。
    let mut sources: std::collections::HashMap<(u32, u32, u32), Vec<u8>> =
        std::collections::HashMap::new();
    for r in &raw {
        if !r.entry.data.is_empty() {
            let key = (r.entry.devmajor, r.entry.devminor, r.entry.ino);
            sources.entry(key).or_insert_with(|| r.entry.data.clone());
        }
    }
    for r in &mut raw {
        if r.entry.data.is_empty()
            && r.entry.nlink > 1
            && !r.entry.is_dir()
            && !r.entry.is_symlink()
        {
            let key = (r.entry.devmajor, r.entry.devminor, r.entry.ino);
            if let Some(data) = sources.get(&key) {
                r.entry.data = data.clone();
            }
        }
    }
    Ok(raw.into_iter().map(|r| r.entry).collect())
}

/// 打包选项。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildOptions {
    pub format: CpioFormat,
    /// 归档尾部对齐字节数，0 表示不填充。boot ramdisk 常用 512。
    pub block_pad: usize,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            format: CpioFormat::Newc,
            block_pad: 512,
        }
    }
}

/// 把条目列表打包成 newc cpio 归档（含 TRAILER!!! 与末尾填充到 512 字节）。
pub fn build(entries: &[CpioEntry]) -> Result<Vec<u8>> {
    build_with(entries, BuildOptions::default())
}

/// 按选项打包；`CpioFormat::Crc` 时写出 070702 并填写正确的累加和。
pub fn build_with(entries: &[CpioEntry], opts: BuildOptions) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut ino = 1u32;
    for e in entries {
        write_entry(&mut out, e, ino, opts.format);
        ino = ino.wrapping_add(1);
    }
    // TRAILER：name=TRAILER!!!, 其余 0；GNU cpio 要求 crc 格式 nlink=1。
    write_entry(
        &mut out,
        &CpioEntry {
            name: "TRAILER!!!".into(),
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            data: Vec::new(),
            ino: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            crc_format: opts.format == CpioFormat::Crc,
        },
        0,
        opts.format,
    );
    if opts.block_pad > 0 {
        let pad = (opts.block_pad - (out.len() % opts.block_pad)) % opts.block_pad;
        out.resize(out.len() + pad, 0);
    }
    Ok(out)
}

/// 打包成 070702（带累加和）归档。
pub fn build_crc(entries: &[CpioEntry]) -> Result<Vec<u8>> {
    build_with(
        entries,
        BuildOptions {
            format: CpioFormat::Crc,
            ..BuildOptions::default()
        },
    )
}

fn write_entry(out: &mut Vec<u8>, e: &CpioEntry, ino: u32, format: CpioFormat) {
    let name_bytes = e.name.as_bytes();
    let namesize = name_bytes.len() + 1; // 含结尾 NUL
    let check = if format == CpioFormat::Crc && !e.is_symlink() {
        sum32(&e.data)
    } else {
        0
    };
    let mut header = Vec::with_capacity(110);
    header.extend_from_slice(format.magic());
    push_hex(&mut header, ino);
    push_hex(&mut header, e.mode);
    push_hex(&mut header, e.uid);
    push_hex(&mut header, e.gid);
    push_hex(&mut header, e.nlink);
    push_hex(&mut header, e.mtime);
    push_hex(&mut header, e.data.len() as u32);
    push_hex(&mut header, e.devmajor);
    push_hex(&mut header, e.devminor);
    push_hex(&mut header, e.rdevmajor);
    push_hex(&mut header, e.rdevminor);
    push_hex(&mut header, namesize as u32);
    push_hex(&mut header, check);
    debug_assert_eq!(header.len(), 110);

    out.extend_from_slice(&header);
    out.extend_from_slice(name_bytes);
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(&e.data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn push_hex(out: &mut Vec<u8>, v: u32) {
    let s = format!("{v:08X}");
    out.extend_from_slice(s.as_bytes());
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 手工构造 newc/crc 条目（用于精确控制 checksum 与异常字段）。
    fn raw_entry(magic: &[u8; 6], name: &str, data: &[u8], check: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(magic);
        // ino mode uid gid nlink mtime filesize devmaj devmin rdevmaj rdevmin namesize check
        for x in [
            1u32,
            0x81A4,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
            check,
        ] {
            v.extend_from_slice(format!("{x:08X}").as_bytes());
        }
        v.extend_from_slice(name.as_bytes());
        v.push(0);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v.extend_from_slice(data);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    fn trailer() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(NEWC_MAGIC);
        for x in [0u32, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 11, 0] {
            v.extend_from_slice(format!("{x:08X}").as_bytes());
        }
        v.extend_from_slice(b"TRAILER!!!\0");
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    fn sum_hex(data: &[u8]) -> u32 {
        sum32(data)
    }

    #[test]
    fn parse_sample_newc() {
        let mut raw = raw_entry(NEWC_MAGIC, "a.txt", b"hi", 0);
        raw.extend_from_slice(&trailer());
        let entries = parse(&raw).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "a.txt");
        assert_eq!(entries[0].data, b"hi");
        assert_eq!(entries[0].mode, 0x81A4);
        assert!(!entries[0].crc_format);
    }

    #[test]
    fn build_then_parse_roundtrip() {
        let entries = vec![
            CpioEntry::dir("system"),
            CpioEntry::file("system/build.prop", b"ro.build=1\n".to_vec()),
            CpioEntry::file("init", vec![0xAB; 5000]),
        ];
        let raw = build(&entries).unwrap();
        assert_eq!(raw.len() % 512, 0);
        let got = parse(&raw).unwrap();
        assert_eq!(got.len(), entries.len());
        for (a, b) in entries.iter().zip(got.iter()) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.data, b.data);
            assert_eq!(a.mode, b.mode);
        }
    }

    #[test]
    fn reject_bad_magic() {
        let mut raw = vec![0u8; 120];
        raw[..6].copy_from_slice(b"BADMAG");
        assert!(parse(&raw).is_err());
    }

    #[test]
    fn crc_format_accepts_correct_sum() {
        let mut raw = raw_entry(CRC_MAGIC, "payload", b"hello", sum_hex(b"hello"));
        raw.extend_from_slice(&trailer());
        let entries = parse(&raw).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data, b"hello");
        assert!(entries[0].crc_format);
    }

    #[test]
    fn crc_format_rejects_corrupted_data() {
        // check 按 "hello" 算，但数据被改成 "hellx" —— 必须报错而非静默返回。
        let mut raw = raw_entry(CRC_MAGIC, "payload", b"hellx", sum_hex(b"hello"));
        raw.extend_from_slice(&trailer());
        let err = parse(&raw).unwrap_err().to_string();
        assert!(err.contains("checksum 错误"), "错误信息: {err}");
        assert!(err.contains("payload"), "错误信息应含条目名: {err}");
    }

    #[test]
    fn crc_format_symlink_zero_check_is_valid() {
        // GNU cpio 写侧对 symlink 不计算 checksum（写 0），读侧跳过校验。
        let mut e = CpioEntry::symlink("sh", "/bin/sh");
        e.nlink = 1;
        let raw = build_with(
            &[e],
            BuildOptions {
                format: CpioFormat::Crc,
                block_pad: 0,
            },
        )
        .unwrap();
        let got = parse(&raw).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data, b"/bin/sh");
        assert!(got[0].is_symlink());
    }

    #[test]
    fn build_crc_roundtrip() {
        let entries = vec![
            CpioEntry::file("a", vec![0xFF, 0x01, 0x02]),
            CpioEntry::file("b", b"x".repeat(300)),
        ];
        let raw = build_crc(&entries).unwrap();
        assert_eq!(&raw[..6], CRC_MAGIC);
        let got = parse(&raw).unwrap();
        assert_eq!(got.len(), entries.len());
        for (a, b) in entries.iter().zip(got.iter()) {
            assert_eq!(a.data, b.data);
            assert!(b.crc_format);
        }
    }

    #[test]
    fn hardlink_data_is_backfilled() {
        // GNU cpio：硬链接只有最后一个条目带数据，其余 filesize=0。
        let mut first = raw_entry(NEWC_MAGIC, "a", b"", 0);
        // 把 first 的 ino/nlink 改成 7/2（raw_entry 默认 ino=1 nlink=1）。
        first[6..14].copy_from_slice(b"00000007");
        first[38..46].copy_from_slice(b"00000002");
        let mut second = raw_entry(NEWC_MAGIC, "b", b"content", 0);
        second[6..14].copy_from_slice(b"00000007");
        second[38..46].copy_from_slice(b"00000002");
        let mut raw = first;
        raw.extend_from_slice(&second);
        raw.extend_from_slice(&trailer());

        let got = parse(&raw).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].data, b"content", "硬链接应回填数据");
        assert_eq!(got[1].data, b"content");
    }

    #[test]
    fn device_numbers_roundtrip() {
        let mut e = CpioEntry::file("dev/null", Vec::new());
        e.mode = 0o020666;
        e.rdevmajor = 1;
        e.rdevminor = 3;
        e.devmajor = 8;
        e.devminor = 2;
        let raw = build(&[e.clone()]).unwrap();
        let got = parse(&raw).unwrap();
        assert_eq!(got[0].rdevmajor, 1);
        assert_eq!(got[0].rdevminor, 3);
        assert_eq!(got[0].devmajor, 8);
        assert_eq!(got[0].devminor, 2);
    }

    #[test]
    fn reject_name_without_nul() {
        let mut raw = raw_entry(NEWC_MAGIC, "abc", b"x", 0);
        // 名字区 "abc\0" 的 NUL 位于第 14 字节偏移（110+3）。
        raw[113] = b'Z';
        raw.extend_from_slice(&trailer());
        assert!(parse(&raw).is_err());
    }

    #[test]
    fn reject_trailer_with_data() {
        let mut t = trailer();
        // TRAILER 的 filesize 字段 @54（相对该条目起点）。
        t[54..62].copy_from_slice(b"00000001");
        let mut raw = raw_entry(NEWC_MAGIC, "a", b"x", 0);
        raw.extend_from_slice(&t);
        assert!(parse(&raw).is_err());
    }
}
