//! 最小可用的 ZIP 读取器（OTA `.zip` 内提取 `payload.bin`）。
//!
//! 支持 stored（method 0）与 DEFLATE（method 8）；数据源走 [`RandomRead`]，
//! 因此可直接在整包镜像上按偏移读取，无需先整体载入内存。

use crate::compress::deflate::inflate;
use crate::error::{Error, Result};
use crate::io::RandomRead;

const EOCD_SIG: u32 = 0x0605_4b50;
const CEN_SIG: u32 = 0x0201_4b50;
const LOC_SIG: u32 = 0x0403_4b50;
const EOCD_MIN: usize = 22;
/// EOCD 之后最多可能跟 65535 字节注释。
const MAX_COMMENT: u64 = 0xffff;

/// 中央目录中的一条记录。
#[derive(Debug, Clone)]
pub struct ZipEntry {
    pub name: String,
    pub method: u16,
    pub flags: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
}

/// 已解析中央目录的 ZIP 归档句柄。
#[derive(Debug, Clone, Default)]
pub struct ZipArchive {
    pub entries: Vec<ZipEntry>,
}

impl ZipArchive {
    /// 读取并解析中央目录。
    pub fn open(io: &mut dyn RandomRead) -> Result<Self> {
        let size = io.size();
        if size < EOCD_MIN as u64 {
            return Err(Error::msg("ZIP 过小，缺少 EOCD"));
        }
        // EOCD 位于文件尾部，注释长度不定，回扫最多 64KiB+22。
        let tail_len = (EOCD_MIN as u64 + MAX_COMMENT).min(size);
        let tail_start = size - tail_len;
        let tail = io.read_at(tail_start, tail_len)?;
        let mut eocd_off = None;
        if tail.len() >= EOCD_MIN {
            for i in (0..=tail.len() - EOCD_MIN).rev() {
                if u32::from_le_bytes(tail[i..i + 4].try_into().unwrap()) == EOCD_SIG {
                    eocd_off = Some(i);
                    break;
                }
            }
        }
        let eocd = eocd_off.ok_or_else(|| Error::msg("未找到 ZIP EOCD"))?;
        let e = &tail[eocd..];
        let total = u16::from_le_bytes([e[10], e[11]]) as usize;
        let cen_size = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as u64;
        let cen_off = u32::from_le_bytes([e[16], e[17], e[18], e[19]]) as u64;
        if cen_off.checked_add(cen_size).map_or(true, |end| end > size) {
            return Err(Error::msg("ZIP 中央目录越界"));
        }
        let cen = io.read_at(cen_off, cen_size)?;
        let mut entries = Vec::with_capacity(total.min(4096));
        let mut p = 0usize;
        while p + 46 <= cen.len() && entries.len() < total {
            if u32::from_le_bytes(cen[p..p + 4].try_into().unwrap()) != CEN_SIG {
                break;
            }
            let method = u16::from_le_bytes([cen[p + 10], cen[p + 11]]);
            let flags = u16::from_le_bytes([cen[p + 8], cen[p + 9]]);
            let crc32 = u32::from_le_bytes(cen[p + 16..p + 20].try_into().unwrap());
            let compressed_size = u32::from_le_bytes(cen[p + 20..p + 24].try_into().unwrap()) as u64;
            let uncompressed_size = u32::from_le_bytes(cen[p + 24..p + 28].try_into().unwrap()) as u64;
            let name_len = u16::from_le_bytes([cen[p + 28], cen[p + 29]]) as usize;
            let extra_len = u16::from_le_bytes([cen[p + 30], cen[p + 31]]) as usize;
            let comment_len = u16::from_le_bytes([cen[p + 32], cen[p + 33]]) as usize;
            let local_header_offset =
                u32::from_le_bytes(cen[p + 42..p + 46].try_into().unwrap()) as u64;
            let name_start = p + 46;
            let name_end = name_start
                .checked_add(name_len)
                .filter(|&x| x <= cen.len())
                .ok_or_else(|| Error::msg("ZIP 条目名越界"))?;
            let name = String::from_utf8_lossy(&cen[name_start..name_end]).into_owned();
            entries.push(ZipEntry {
                name,
                method,
                flags,
                crc32,
                compressed_size,
                uncompressed_size,
                local_header_offset,
            });
            p = name_end + extra_len + comment_len;
        }
        Ok(ZipArchive { entries })
    }

    /// 全部条目。
    pub fn entries(&self) -> &[ZipEntry] {
        &self.entries
    }

    /// 按名字精确查找。
    pub fn find(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// 读取指定条目的内容。
    ///
    /// `verify_crc` 为真时用标准 CRC32（IEEE 0xEDB88320）校验。
    pub fn read(&self, io: &mut dyn RandomRead, name: &str, verify_crc: bool) -> Result<Vec<u8>> {
        let entry = self
            .find(name)
            .ok_or_else(|| Error::msg(format!("ZIP 内无条目: {name}")))?
            .clone();
        if entry.flags & 0x1 != 0 {
            return Err(Error::msg(format!("ZIP 条目已加密，无法读取: {name}")));
        }
        let loc = io.read_at(entry.local_header_offset, 30)?;
        if u32::from_le_bytes(loc[0..4].try_into().unwrap()) != LOC_SIG {
            return Err(Error::msg(format!("ZIP 本地头 magic 错误: {name}")));
        }
        let name_len = u16::from_le_bytes([loc[26], loc[27]]) as u64;
        let extra_len = u16::from_le_bytes([loc[28], loc[29]]) as u64;
        let data_off = entry.local_header_offset + 30 + name_len + extra_len;
        let raw = io.read_at(data_off, entry.compressed_size)?;
        if raw.len() as u64 != entry.compressed_size {
            return Err(Error::msg(format!("ZIP 条目数据读取不足: {name}")));
        }
        let out = match entry.method {
            0 => raw,
            8 => inflate(&raw)?,
            m => return Err(Error::msg(format!("ZIP 不支持的压缩算法 {m}: {name}"))),
        };
        if out.len() as u64 != entry.uncompressed_size {
            return Err(Error::msg(format!(
                "ZIP 解压长度不符 {} != {name}: {}",
                out.len(),
                entry.uncompressed_size
            )));
        }
        if verify_crc {
            let got = crc32_ieee(&out);
            if got != entry.crc32 {
                return Err(Error::msg(format!(
                    "ZIP CRC 校验失败: {name}（{got:08x} != {:08x}）",
                    entry.crc32
                )));
            }
        }
        Ok(out)
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::MemImage;

    /// 构造一个 stored 条目的最小 zip。
    fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
        let mut z = Vec::new();
        let crc = crc32_ieee(data);
        let name_b = name.as_bytes();
        // local header
        z.extend_from_slice(&LOC_SIG.to_le_bytes());
        z.extend_from_slice(&[20, 0, 0, 0]); // version, flags
        z.extend_from_slice(&0u16.to_le_bytes()); // method stored
        z.extend_from_slice(&[0, 0, 0, 0]); // time/date
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(data.len() as u32).to_le_bytes());
        z.extend_from_slice(&(data.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(name_b);
        z.extend_from_slice(data);
        let cen_off = z.len() as u32;
        // central directory
        z.extend_from_slice(&CEN_SIG.to_le_bytes());
        z.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&[0, 0, 0, 0]);
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(data.len() as u32).to_le_bytes());
        z.extend_from_slice(&(data.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        z.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]); // extra/comment/disk/int attr
        z.extend_from_slice(&[0, 0, 0, 0]); // ext attr
        z.extend_from_slice(&0u32.to_le_bytes()); // local offset
        z.extend_from_slice(name_b);
        let cen_size = z.len() as u32 - cen_off;
        // EOCD
        z.extend_from_slice(&EOCD_SIG.to_le_bytes());
        z.extend_from_slice(&[0, 0, 0, 0]);
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&cen_size.to_le_bytes());
        z.extend_from_slice(&cen_off.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z
    }

    #[test]
    fn read_stored_entry() {
        let payload = b"CrAU payload body".to_vec();
        let blob = stored_zip("payload.bin", &payload);
        let mut io = MemImage::new(&blob);
        let z = ZipArchive::open(&mut io).unwrap();
        assert_eq!(z.entries().len(), 1);
        assert!(z.find("payload.bin").is_some());
        assert_eq!(z.read(&mut io, "payload.bin", true).unwrap(), payload);
    }
}
