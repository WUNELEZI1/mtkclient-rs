//! ZIP 归档解析（Central Directory），零第三方依赖。
//!
//! 目标：从真机 OTA `.zip` 内直接定位并读取 `payload.bin`，
//! 无需系统 `unzip`。复用自研 DEFLATE 与标准 CRC32。
//!
//! 支持：
//! - 经典 EOCD（`PK\x05\x06`）+ ZIP64 EOCD locator/record（字段溢出时）。
//! - Central Directory File Header（`PK\x01\x02`）解析：method/sizes/CRC/local offset。
//! - Local File Header（`PK\x03\x04`）：数据起点 = 头 30 + name_len + extra_len。
//! - method 0=stored、8=deflate；其他算法明确报错。
//! - CRC32 校验（可用 `read_verified` 显式触发）。
//!
//! 解析只加载 Central Directory（通常几十 KB），不整包驻留内存；
//! 单个条目按需从 `RandomRead` 偏移读取。

use crate::error::{Error, Result};
use crate::image::sparse::Crc32;
use crate::io::RandomRead;

const EOCD_SIG: u32 = 0x0605_4b50; // PK\x05\x06
const CD_SIG: u32 = 0x0201_4b50; // PK\x01\x02
const LFH_SIG: u32 = 0x0403_4b50; // PK\x03\x04
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50; // PK\x06\x06
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50; // PK\x06\x07

const EOCD_MIN: usize = 22;
const CD_HEADER_MIN: usize = 46;
const LFH_MIN: usize = 30;
const ZIP64_EOCD_MIN: usize = 56;

/// 一个 ZIP 条目（来自 Central Directory）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    pub name: String,
    /// 压缩方法：0=stored，8=deflate。
    pub method: u16,
    pub flags: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    /// Local File Header 偏移。
    pub local_offset: u64,
    /// 是否目录（name 以 / 结尾或 external attrs 标记）。
    pub is_dir: bool,
}

/// 解析后的 ZIP 归档。持有条目表，读数据时借用底层 IO。
#[derive(Debug, Clone)]
pub struct ZipArchive {
    pub entries: Vec<ZipEntry>,
}

impl ZipArchive {
    /// 从 `RandomRead` 解析 Central Directory。
    pub fn open(io: &mut dyn RandomRead) -> Result<Self> {
        let size = io.size();
        if size < EOCD_MIN as u64 {
            return Err(Error::msg("ZIP 太小，无 EOCD"));
        }
        let eocd_off = find_eocd(io)?;
        let eocd = io.read_at(eocd_off, EOCD_MIN as u64)?;

        let disk_no = u16::from_le_bytes([eocd[4], eocd[5]]);
        let cd_disk = u16::from_le_bytes([eocd[6], eocd[7]]);
        let mut entries_total = u16::from_le_bytes([eocd[10], eocd[11]]) as u64;
        let mut cd_size = u32::from_le_bytes(eocd[12..16].try_into().unwrap()) as u64;
        let mut cd_offset = u32::from_le_bytes(eocd[16..20].try_into().unwrap()) as u64;
        let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as u64;
        if eocd_off + EOCD_MIN as u64 + comment_len != size {
            // 有些 zip 尾部有垃圾字节，容忍；但注释长度明显越界则报错。
            if eocd_off + EOCD_MIN as u64 + comment_len > size {
                return Err(Error::msg("ZIP EOCD 注释长度越界"));
            }
        }
        if disk_no != 0 || cd_disk != 0 {
            return Err(Error::msg("多磁盘 ZIP 不支持"));
        }

        // ZIP64：字段为哨兵值时，从 locator 指向的 ZIP64 EOCD 读真实值。
        let need_zip64 = entries_total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF;
        if need_zip64 {
            if eocd_off < 20 {
                return Err(Error::msg("ZIP64 EOCD locator 缺失"));
            }
            let loc = io.read_at(eocd_off - 20, 20)?;
            if u32::from_le_bytes(loc[0..4].try_into().unwrap()) != ZIP64_LOCATOR_SIG {
                return Err(Error::msg("ZIP64 EOCD locator magic 错误"));
            }
            let z64_off = u64::from_le_bytes(loc[8..16].try_into().unwrap());
            let z64 = io.read_at(z64_off, ZIP64_EOCD_MIN as u64)?;
            if u32::from_le_bytes(z64[0..4].try_into().unwrap()) != ZIP64_EOCD_SIG {
                return Err(Error::msg("ZIP64 EOCD magic 错误"));
            }
            entries_total = u64::from_le_bytes(z64[32..40].try_into().unwrap());
            cd_size = u64::from_le_bytes(z64[40..48].try_into().unwrap());
            cd_offset = u64::from_le_bytes(z64[48..56].try_into().unwrap());
        }

        if cd_offset + cd_size > size {
            return Err(Error::msg("ZIP Central Directory 越界"));
        }
        if entries_total > 2_000_000 {
            return Err(Error::msg("ZIP 条目数异常，拒绝解析"));
        }

        let cd = io.read_at(cd_offset, cd_size)?;
        let mut entries = Vec::with_capacity(entries_total as usize);
        let mut p = 0usize;
        while p + CD_HEADER_MIN <= cd.len() {
            if u32::from_le_bytes(cd[p..p + 4].try_into().unwrap()) != CD_SIG {
                // 到 EOCD 前的签名不匹配：中止（有的 zip 在 CD 后有数字签名记录）。
                break;
            }
            let method = u16::from_le_bytes([cd[p + 10], cd[p + 11]]);
            let flags = u16::from_le_bytes([cd[p + 8], cd[p + 9]]);
            let crc32 = u32::from_le_bytes(cd[p + 16..p + 20].try_into().unwrap());
            let mut csize = u32::from_le_bytes(cd[p + 20..p + 24].try_into().unwrap()) as u64;
            let mut usize_ = u32::from_le_bytes(cd[p + 24..p + 28].try_into().unwrap()) as u64;
            let name_len = u16::from_le_bytes([cd[p + 28], cd[p + 29]]) as usize;
            let extra_len = u16::from_le_bytes([cd[p + 30], cd[p + 31]]) as usize;
            let comment_len = u16::from_le_bytes([cd[p + 32], cd[p + 33]]) as usize;
            let mut local_off = u32::from_le_bytes(cd[p + 42..p + 46].try_into().unwrap()) as u64;
            let total = CD_HEADER_MIN + name_len + extra_len + comment_len;
            if p + total > cd.len() {
                return Err(Error::msg("ZIP Central Directory 条目截断"));
            }
            let name_bytes = &cd[p + CD_HEADER_MIN..p + CD_HEADER_MIN + name_len];
            let name = decode_name(name_bytes, flags);
            let is_dir = name.ends_with('/');

            // ZIP64 extra field（0x0001）：按出现顺序覆盖哨兵字段。
            let extra = &cd[p + CD_HEADER_MIN + name_len..p + CD_HEADER_MIN + name_len + extra_len];
            if csize == 0xFFFF_FFFF || usize_ == 0xFFFF_FFFF || local_off == 0xFFFF_FFFF {
                let mut ep = 0usize;
                let mut found = false;
                while ep + 4 <= extra.len() {
                    let id = u16::from_le_bytes([extra[ep], extra[ep + 1]]);
                    let sz = u16::from_le_bytes([extra[ep + 2], extra[ep + 3]]) as usize;
                    ep += 4;
                    if ep + sz > extra.len() {
                        break;
                    }
                    if id == 0x0001 {
                        let mut q = ep;
                        if usize_ == 0xFFFF_FFFF && q + 8 <= ep + sz {
                            usize_ = u64::from_le_bytes(extra[q..q + 8].try_into().unwrap());
                            q += 8;
                        }
                        if csize == 0xFFFF_FFFF && q + 8 <= ep + sz {
                            csize = u64::from_le_bytes(extra[q..q + 8].try_into().unwrap());
                            q += 8;
                        }
                        if local_off == 0xFFFF_FFFF && q + 8 <= ep + sz {
                            local_off = u64::from_le_bytes(extra[q..q + 8].try_into().unwrap());
                        }
                        found = true;
                        break;
                    }
                    ep += sz;
                }
                if !found {
                    return Err(Error::msg("ZIP64 条目缺少 extra field 0x0001"));
                }
            }

            entries.push(ZipEntry {
                name,
                method,
                flags,
                crc32,
                compressed_size: csize,
                uncompressed_size: usize_,
                local_offset: local_off,
                is_dir,
            });
            p += total;
        }
        if entries.is_empty() && entries_total > 0 {
            return Err(Error::msg("ZIP Central Directory 未解析出任何条目"));
        }
        Ok(Self { entries })
    }

    /// 按名称查找条目（精确匹配）。
    pub fn find(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// 列出所有文件名。
    pub fn names(&self) -> Vec<&str> {
        self.entries.iter().map(|e| e.name.as_str()).collect()
    }

    /// 读取条目内容（解压后），可选 CRC32 校验。
    pub fn read(&self, io: &mut dyn RandomRead, name: &str, verify_crc: bool) -> Result<Vec<u8>> {
        let e = self.find(name).ok_or_else(|| Error::msg(format!("ZIP 无条目 {name}")))?;
        self.read_entry(io, e, verify_crc)
    }

    /// 读取指定条目。
    pub fn read_entry(&self, io: &mut dyn RandomRead, e: &ZipEntry, verify_crc: bool) -> Result<Vec<u8>> {
        if e.is_dir {
            return Ok(Vec::new());
        }
        let data_off = local_data_offset(io, e)?;
        let csize = usize::try_from(e.compressed_size)
            .map_err(|_| Error::msg("ZIP 条目压缩大小溢出 usize"))?;
        let raw = io.read_at(data_off, e.compressed_size)?;
        if raw.len() != csize {
            return Err(Error::msg(format!("ZIP 条目 {}: 数据读取不足", e.name)));
        }
        let out = match e.method {
            0 => raw,
            8 => crate::compress::deflate::inflate(&raw)
                .map_err(|err| Error::msg(format!("ZIP 条目 {} deflate 失败: {err}", e.name)))?,
            m => return Err(Error::msg(format!("ZIP 条目 {} 压缩方法 {m} 不支持", e.name))),
        };
        if out.len() as u64 != e.uncompressed_size {
            return Err(Error::msg(format!(
                "ZIP 条目 {}: 解压大小 {} != central 声明 {}",
                e.name,
                out.len(),
                e.uncompressed_size
            )));
        }
        if verify_crc {
            let mut c = Crc32::new();
            c.feed(&out);
            let got = c.finalize();
            if got != e.crc32 {
                return Err(Error::msg(format!(
                    "ZIP 条目 {}: CRC32 校验失败 got={got:08X} exp={:08X}",
                    e.name, e.crc32
                )));
            }
        }
        Ok(out)
    }
}

/// 从尾部回扫 EOCD 签名（`PK\x05\x06`），返回其偏移。
fn find_eocd(io: &mut dyn RandomRead) -> Result<u64> {
    let size = io.size();
    // EOCD 最小 22 字节 + 最多 65535 字节注释。
    let max_back = size.min(EOCD_MIN as u64 + 65535);
    let start = size - max_back;
    let buf = io.read_at(start, max_back)?;
    // 从尾向前找，第一个符合注释长度的是真 EOCD。
    if buf.len() < EOCD_MIN {
        return Err(Error::msg("ZIP EOCD 搜索区过小"));
    }
    for i in (0..=buf.len() - EOCD_MIN).rev() {
        if u32::from_le_bytes(buf[i..i + 4].try_into().unwrap()) == EOCD_SIG {
            let comment_len = u16::from_le_bytes([buf[i + 20], buf[i + 21]]) as u64;
            if start + i as u64 + EOCD_MIN as u64 + comment_len <= size {
                return Ok(start + i as u64);
            }
        }
    }
    Err(Error::msg("未找到 ZIP EOCD（可能不是 zip 或已损坏）"))
}

/// 读取 Local File Header，返回压缩数据的绝对偏移。
fn local_data_offset(io: &mut dyn RandomRead, e: &ZipEntry) -> Result<u64> {
    let h = io.read_at(e.local_offset, LFH_MIN as u64)?;
    if u32::from_le_bytes(h[0..4].try_into().unwrap()) != LFH_SIG {
        return Err(Error::msg(format!("ZIP 条目 {}: Local Header magic 错误", e.name)));
    }
    let name_len = u16::from_le_bytes([h[26], h[27]]) as u64;
    let extra_len = u16::from_le_bytes([h[28], h[29]]) as u64;
    Ok(e.local_offset + LFH_MIN as u64 + name_len + extra_len)
}

/// 文件名解码：bit11 置位为 UTF-8，否则按 CP437 近似处理（仅 ASCII 安全）。
fn decode_name(b: &[u8], _flags: u16) -> String {
    // bit11 置位为 UTF-8；否则 OEM(CP437)。OTA 内条目名均为 ASCII，
    // 统一用 lossy UTF-8 即可正确解码；完整 CP437 映射对固件路径无必要。
    String::from_utf8_lossy(b).into_owned()
}

// ---- 单测 -----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::MemImage;

    /// 构造一个最小 zip：两个 stored 条目 + 一个 deflate 条目。
    fn make_zip() -> Vec<u8> {
        // 用 std 的 deflate? 无。我们手写一个 stored + 一个"假 deflate"（实际用 stored raw）。
        // 这里只验证结构解析与 stored 读取；deflate 读取在外部真机 zip fixture 验证。
        fn le16(v: u16) -> [u8; 2] { v.to_le_bytes() }
        fn le32(v: u32) -> [u8; 4] { v.to_le_bytes() }
        let name1 = b"payload.bin";
        let data1 = b"HELLO-PAYLOAD";
        let name2 = b"other.txt";
        let data2 = b"world";

        let mut out = Vec::new();
        let off1 = 0u32;
        // local header 1
        out.extend(le32(LFH_SIG));
        out.extend(le16(20)); out.extend(le16(0)); out.extend(le16(0)); // ver, flags, method=stored
        out.extend(le16(0)); out.extend(le16(0)); // time, date
        let mut c = Crc32::new(); c.feed(data1);
        out.extend(le32(c.finalize()));
        out.extend(le32(data1.len() as u32)); out.extend(le32(data1.len() as u32));
        out.extend(le16(name1.len() as u16)); out.extend(le16(0));
        out.extend(name1); out.extend(data1);
        let off2 = out.len() as u32;
        // local header 2
        out.extend(le32(LFH_SIG));
        out.extend(le16(20)); out.extend(le16(0)); out.extend(le16(0));
        out.extend(le16(0)); out.extend(le16(0));
        let mut c = Crc32::new(); c.feed(data2);
        out.extend(le32(c.finalize()));
        out.extend(le32(data2.len() as u32)); out.extend(le32(data2.len() as u32));
        out.extend(le16(name2.len() as u16)); out.extend(le16(0));
        out.extend(name2); out.extend(data2);

        let cd_off = out.len() as u32;
        // central 1
        out.extend(le32(CD_SIG));
        out.extend(le16(20)); out.extend(le16(20)); // made, needed
        out.extend(le16(0)); out.extend(le16(0)); // flags, method
        out.extend(le16(0)); out.extend(le16(0)); // time, date
        let mut c = Crc32::new(); c.feed(data1);
        out.extend(le32(c.finalize()));
        out.extend(le32(data1.len() as u32)); out.extend(le32(data1.len() as u32));
        out.extend(le16(name1.len() as u16)); out.extend(le16(0)); out.extend(le16(0));
        out.extend(le16(0)); out.extend(le16(0)); out.extend(le32(0));
        out.extend(le32(off1));
        out.extend(name1);
        // central 2
        out.extend(le32(CD_SIG));
        out.extend(le16(20)); out.extend(le16(20));
        out.extend(le16(0)); out.extend(le16(0));
        out.extend(le16(0)); out.extend(le16(0));
        let mut c = Crc32::new(); c.feed(data2);
        out.extend(le32(c.finalize()));
        out.extend(le32(data2.len() as u32)); out.extend(le32(data2.len() as u32));
        out.extend(le16(name2.len() as u16)); out.extend(le16(0)); out.extend(le16(0));
        out.extend(le16(0)); out.extend(le16(0)); out.extend(le32(0));
        out.extend(le32(off2));
        out.extend(name2);
        let cd_size = out.len() as u32 - cd_off;
        // EOCD
        out.extend(le32(EOCD_SIG));
        out.extend(le16(0)); out.extend(le16(0));
        out.extend(le16(2)); out.extend(le16(2));
        out.extend(le32(cd_size)); out.extend(le32(cd_off));
        out.extend(le16(0));
        out
    }

    #[test]
    fn parse_central_directory_and_read_stored() {
        let img = make_zip();
        let mut io = MemImage::new(img);
        let z = ZipArchive::open(&mut io).unwrap();
        assert_eq!(z.names(), vec!["payload.bin", "other.txt"]);
        let p = z.read(&mut io, "payload.bin", true).unwrap();
        assert_eq!(p, b"HELLO-PAYLOAD");
        let o = z.read(&mut io, "other.txt", true).unwrap();
        assert_eq!(o, b"world");
    }

    #[test]
    fn crc_corruption_detected() {
        let mut img = make_zip();
        // 篡改 data1 的第一个字节（在 local header 30+11 之后）。
        img[30 + 11] ^= 0xFF;
        let mut io = MemImage::new(img);
        let z = ZipArchive::open(&mut io).unwrap();
        assert!(z.read(&mut io, "payload.bin", true).is_err());
        // 不校验 CRC 则可读取（captures 解析能力）。
        assert!(z.read(&mut io, "payload.bin", false).is_ok());
    }

    #[test]
    fn missing_entry_errors() {
        let img = make_zip();
        let mut io = MemImage::new(img);
        let z = ZipArchive::open(&mut io).unwrap();
        assert!(z.read(&mut io, "nope", true).is_err());
    }
}
