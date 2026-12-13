//! cpio `newc`（ASCII 十六进制头，magic `070701`）解析与生成。
//!
//! 仅覆盖 boot ramdisk 实际会用到的能力：
//! - 解析目录/普通文件条目，保留 mode/ino/nlink/mtime 以便原样回写；
//! - 生成新的 `newc` 归档（4 字节对齐，末尾 `TRAILER!!!`）。

use crate::error::{Error, Result};

const MAGIC_NEWC: &[u8; 6] = b"070701";
const MAGIC_CRC: &[u8; 6] = b"070702";
const TRAILER: &str = "TRAILER!!!";
const HEADER_LEN: usize = 110;

/// cpio 中的单个条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioEntry {
    pub name: String,
    /// 完整 st_mode（含文件类型位，例如普通文件 `0o100644`）。
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mtime: u32,
    pub data: Vec<u8>,
    pub ino: u32,
    pub devmajor: u32,
    pub devminor: u32,
    pub rdevmajor: u32,
    pub rdevminor: u32,
    /// 头部 magic 是否为带校验和的 `070702`。
    pub crc_format: bool,
}

impl CpioEntry {
    /// 普通文件条目（0644，nlink=1）。
    pub fn file(name: impl Into<String>, data: Vec<u8>) -> Self {
        CpioEntry {
            name: name.into(),
            mode: 0o100_644,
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

    /// 目录条目（0755，nlink=2）。
    pub fn dir(name: impl Into<String>) -> Self {
        CpioEntry {
            name: name.into(),
            mode: 0o040_755,
            uid: 0,
            gid: 0,
            nlink: 2,
            mtime: 0,
            data: Vec::new(),
            ino: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            crc_format: false,
        }
    }

    /// 是否为目录。
    pub fn is_dir(&self) -> bool {
        self.mode & 0o170_000 == 0o040_000
    }

    /// 是否为普通文件。
    pub fn is_file(&self) -> bool {
        self.mode & 0o170_000 == 0o100_000
    }
}

/// 解析 `newc` 归档。遇到 `TRAILER!!!` 即停止，忽略其后可能的填充。
pub fn parse(data: &[u8]) -> Result<Vec<CpioEntry>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + HEADER_LEN <= data.len() {
        let header = &data[off..off + HEADER_LEN];
        let magic = &header[0..6];
        if magic != MAGIC_NEWC && magic != MAGIC_CRC {
            return Err(Error::msg(format!(
                "cpio 头 magic 错误 @0x{off:x}（期望 070701/070702）"
            )));
        }
        let field = |i: usize| -> Result<u32> {
            let start = 6 + i * 8;
            let s = std::str::from_utf8(&header[start..start + 8])
                .map_err(|_| Error::msg("cpio 头不是 ASCII"))?;
            u32::from_str_radix(s, 16)
                .map_err(|_| Error::msg(format!("cpio 头字段非法: {s:?}")))
        };
        let ino = field(0)?;
        let mode = field(1)?;
        let uid = field(2)?;
        let gid = field(3)?;
        let nlink = field(4)?;
        let mtime = field(5)?;
        let filesize = field(6)? as usize;
        let devmajor = field(7)?;
        let devminor = field(8)?;
        let rdevmajor = field(9)?;
        let rdevminor = field(10)?;
        let namesize = field(11)? as usize;
        if namesize == 0 || namesize > 1 << 16 {
            return Err(Error::msg(format!("cpio namesize 异常: {namesize}")));
        }
        let name_start = off + HEADER_LEN;
        let name_end = name_start
            .checked_add(namesize)
            .filter(|&e| e <= data.len())
            .ok_or_else(|| Error::msg("cpio 文件名越界"))?;
        let raw_name = &data[name_start..name_end];
        let name = std::str::from_utf8(raw_name.split(|&b| b == 0).next().unwrap_or(&[]))
            .map_err(|_| Error::msg("cpio 文件名不是 UTF-8"))?
            .to_string();

        // 头 + 文件名按 4 字节对齐，随后才是文件内容。
        let data_off = align4(name_end);
        let data_end = data_off
            .checked_add(filesize)
            .filter(|&e| e <= data.len())
            .ok_or_else(|| Error::msg("cpio 文件内容越界"))?;

        if name == TRAILER {
            break;
        }
        out.push(CpioEntry {
            name,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            data: data[data_off..data_end].to_vec(),
            ino,
            devmajor,
            devminor,
            rdevmajor,
            rdevminor,
            crc_format: magic == MAGIC_CRC,
        });
        off = align4(data_end);
    }
    Ok(out)
}

/// 生成 `newc` 归档。
pub fn build(entries: &[CpioEntry]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for (idx, e) in entries.iter().enumerate() {
        let ino = if e.ino == 0 { idx as u32 + 1 } else { e.ino };
        write_header(
            &mut out,
            e.crc_format,
            ino,
            e.mode,
            e.uid,
            e.gid,
            e.nlink.max(1),
            e.mtime,
            e.data.len(),
            e.devmajor,
            e.devminor,
            e.rdevmajor,
            e.rdevminor,
            &e.name,
        );
        out.extend_from_slice(&e.data);
        pad4(&mut out);
    }
    write_header(&mut out, false, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, TRAILER);
    pad4(&mut out);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn write_header(
    out: &mut Vec<u8>,
    crc_format: bool,
    ino: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    mtime: u32,
    filesize: usize,
    devmajor: u32,
    devminor: u32,
    rdevmajor: u32,
    rdevminor: u32,
    name: &str,
) {
    out.extend_from_slice(if crc_format { MAGIC_CRC } else { MAGIC_NEWC });
    let fields = [
        ino,
        mode,
        uid,
        gid,
        nlink,
        mtime,
        u32::try_from(filesize).unwrap_or(u32::MAX),
        devmajor,
        devminor,
        rdevmajor,
        rdevminor,
        u32::try_from(name.len() + 1).unwrap_or(u32::MAX),
        0, // check
    ];
    for f in fields {
        out.extend_from_slice(format!("{f:08X}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    pad4(out);
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn pad4(out: &mut Vec<u8>) {
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_parse_roundtrip() {
        let entries = vec![
            CpioEntry::dir("etc"),
            CpioEntry::file("etc/hosts", b"127.0.0.1 localhost\n".to_vec()),
            CpioEntry::file("init", vec![0u8; 9]),
        ];
        let blob = build(&entries).unwrap();
        assert_eq!(blob.len() % 4, 0);
        let parsed = parse(&blob).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "etc");
        assert!(parsed[0].is_dir());
        assert_eq!(parsed[1].name, "etc/hosts");
        assert!(parsed[1].is_file());
        assert_eq!(parsed[1].data, b"127.0.0.1 localhost\n");
        assert_eq!(parsed[2].data.len(), 9);
    }

    #[test]
    fn reject_bad_magic() {
        let mut blob = build(&[CpioEntry::file("a", vec![])]).unwrap();
        blob[0] = b'X';
        assert!(parse(&blob).is_err());
    }
}
