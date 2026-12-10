//! boot / recovery image parsing and ramdisk unpacking (pure parsers).
//!
//! Pure Rust, no external binary dependencies. Compression formats auto-detected:
//!   gzip (1f 8b) / lz4 legacy (02 21 4c 18) / lz4 frame (04 22 4d 18) /
//!   xz (fd 37 7a 58 5a 00) / uncompressed (pipe)
//!
//! Field layout follows AOSP bootable/recovery/bootimg.h (supports v0~v4 headers).
//! This module performs no device I/O and prints nothing; the command layer owns
//! all user-facing output.

const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V0,
    V1,
    V2,
    V3,
    V4,
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[derive(Debug)]
pub struct BootImage {
    pub version: Version,
    pub page_size: u32,
    pub kernel_size: u32,
    pub kernel_load: u32,
    pub ramdisk_size: u32,
    pub ramdisk_load: u32,
    pub second_size: u32,
    pub tags_load: u32,
    pub name: String,
    pub cmdline: String,
    pub recovery_dtbo_size: u32,
    pub recovery_dtbo_offset: u64,
    pub dtb_size: u32,
    pub dtb_offset: u64,
    pub kernel_off: u64,
    pub ramdisk_off: u64,
    pub second_off: u64,
}

fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn rd_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}
fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}
fn align_up(x: u64, a: u64) -> u64 {
    (x + a - 1) & !(a - 1)
}
pub fn slice(buf: &[u8], off: u64, size: u32) -> Result<&[u8], String> {
    let end = off + size as u64;
    if end > buf.len() as u64 {
        return Err(format!(
            "Out of bounds: off={} size={} > buflen={}",
            off,
            size,
            buf.len()
        ));
    }
    Ok(&buf[off as usize..end as usize])
}

pub fn parse(buf: &[u8]) -> Result<BootImage, String> {
    if buf.len() < 512 {
        return Err("File too small to be a boot image".into());
    }
    if &buf[0..8] != BOOT_MAGIC {
        return Err(format!(
            "Magic error: expected ANDROID!, got {:?}",
            &buf[0..8.min(buf.len())]
        ));
    }
    let page_size = rd_u32(buf, 36);
    if page_size == 0 || (page_size & (page_size - 1)) != 0 {
        return Err(format!("invalid page_size: {}", page_size));
    }
    let hv = rd_u32(buf, 40);
    let version = match hv {
        0 => Version::V0,
        1 => Version::V1,
        2 => Version::V2,
        3 => Version::V3,
        4 => Version::V4,
        _ => return Err(format!("Unknown header_version: {}", hv)),
    };
    // The fixed header fields must all be present before any indexed read.
    // V1 adds recovery_dtbo fields at 1632..1644, V2 adds dtb_size at 1648..1652.
    let required_len = match version {
        Version::V1 => 1644,
        Version::V2 => 1652,
        _ => 576,
    };
    if buf.len() < required_len {
        return Err(format!(
            "boot header too short: version {:?} needs {} bytes, got {} bytes",
            version,
            required_len,
            buf.len()
        ));
    }
    let ps = page_size as u64;
    let mut bi = BootImage {
        version,
        page_size,
        kernel_size: rd_u32(buf, 8),
        kernel_load: rd_u32(buf, 12),
        ramdisk_size: rd_u32(buf, 16),
        ramdisk_load: rd_u32(buf, 20),
        second_size: rd_u32(buf, 24),
        tags_load: rd_u32(buf, 32),
        name: cstr(&buf[48..64]),
        cmdline: cstr(&buf[64..576]),
        recovery_dtbo_size: if matches!(version, Version::V1 | Version::V2) {
            rd_u32(buf, 1632)
        } else {
            0
        },
        recovery_dtbo_offset: if matches!(version, Version::V1 | Version::V2) {
            rd_u64(buf, 1636)
        } else {
            0
        },
        dtb_size: if version == Version::V2 {
            rd_u32(buf, 1648)
        } else {
            0
        },
        // dtb_addr at header offset 1652 is a "load address", not a file offset;
        // in v2 the dtb is appended sequentially after the other segments (page-aligned), so set it to 0 here and compute the order below.
        dtb_offset: 0,
        kernel_off: ps,
        ramdisk_off: 0,
        second_off: 0,
    };
    bi.ramdisk_off = ps + align_up(bi.kernel_size as u64, ps);
    bi.second_off = bi.ramdisk_off + align_up(bi.ramdisk_size as u64, ps);
    // v2 dtb file offset: after recovery_dtbo (or right after second/ramdisk if absent), appended page-aligned in order
    bi.dtb_offset = if bi.dtb_size > 0 {
        let base = if bi.recovery_dtbo_size > 0 {
            bi.recovery_dtbo_offset + bi.recovery_dtbo_size as u64
        } else {
            bi.second_off
        };
        align_up(base, ps)
    } else {
        0
    };
    Ok(bi)
}

// ── Decompression ──

pub fn decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        return gzip_decompress(data);
    }
    if data.len() >= 4 && &data[0..4] == b"\x02\x21\x4c\x18" {
        return lz4_legacy_decompress(data);
    }
    if data.len() >= 4 && &data[0..4] == b"\x04\x22\x4d\x18" {
        return lz4_frame_decompress(data);
    }
    if data.len() >= 6 && &data[0..6] == b"\xfd\x37\x7a\x58\x5a\x00" {
        return xz_decompress(data);
    }
    Ok(data.to_vec())
}

fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    // Zero-dependency DEFLATE/gzip from src/compress (ported from fs_toolkit-rs).
    crate::compress::gzip_decompress(data).map_err(|e| format!("gzip decompression failed: {e}"))
}

fn xz_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    // Zero-dependency XZ/LZMA2 from src/compress (ported from fs_toolkit-rs).
    crate::compress::xz_decompress(data).map_err(|e| format!("xz decompression failed: {e}"))
}

fn lz4_legacy_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 4;
    let mut out = Vec::new();
    while pos + 4 <= data.len() {
        let csize =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if csize == 0 {
            break;
        }
        if pos + csize > data.len() {
            return Err("lz4 legacy: block length out of bounds".into());
        }
        let block = &data[pos..pos + csize];
        pos += csize;
        out.extend_from_slice(&lz4_block_decompress(block)?);
    }
    Ok(out)
}

fn lz4_frame_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 4;
    let flg = *data.get(pos).ok_or("lz4 frame: truncated")?;
    pos += 1;
    let _bd = *data.get(pos).ok_or("lz4 frame: truncated")?; // BD: maximum block size
    pos += 1;
    let content_size = (flg & 0x08) != 0;
    let dict_id = (flg & 0x01) != 0;
    let block_chksum = (flg & 0x10) != 0;
    if content_size {
        pos += 8; // 8-byte content_size field
    }
    if dict_id {
        pos += 4; // 4-byte dictID field
    }
    pos += 1; // HC: 1-byte Header Checksum (mandatory in a standard frame; covers FLG/BD/optional fields;
    // skipping this byte previously shifted all following block lengths)
    let mut out = Vec::new();
    loop {
        if pos + 4 > data.len() {
            break;
        }
        let raw = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;
        if raw == 0 {
            break;
        }
        let uncompressed = (raw & 0x8000_0000) != 0;
        let size = (raw & 0x7FFF_FFFF) as usize;
        if pos + size > data.len() {
            return Err("lz4 frame: block length out of bounds".into());
        }
        let block = &data[pos..pos + size];
        pos += size;
        if block_chksum {
            pos += 4;
        }
        if uncompressed {
            out.extend_from_slice(block);
        } else {
            out.extend_from_slice(&lz4_block_decompress(block)?);
        }
    }
    Ok(out)
}

pub fn lz4_block_decompress(src: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    let slen = src.len();
    while pos < slen {
        let token = src[pos];
        pos += 1;
        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            while pos < slen {
                let b = src[pos];
                pos += 1;
                lit += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        if pos + lit > slen {
            return Err("lz4: literal out of bounds".into());
        }
        out.extend_from_slice(&src[pos..pos + lit]);
        pos += lit;
        if pos == slen {
            break;
        }
        if pos + 2 > slen {
            return Err("lz4: offset truncated".into());
        }
        let offset = (src[pos] as usize) | ((src[pos + 1] as usize) << 8);
        pos += 2;
        if offset == 0 {
            return Err("lz4: offset is 0".into());
        }
        let mut mlen = (token & 0x0F) as usize;
        if mlen == 15 {
            while pos < slen {
                let b = src[pos];
                pos += 1;
                mlen += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        mlen += 4;
        let start = match out.len().checked_sub(offset) {
            Some(s) => s,
            None => return Err("lz4: back-reference out of bounds".into()),
        };
        for i in 0..mlen {
            let b = out[start + i];
            out.push(b);
        }
    }
    Ok(out)
}

// ── cpio (newc / 070702) parsing ──

#[derive(Debug, Clone)]
pub struct CpioEntry {
    pub name: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub data: Vec<u8>,
}

pub fn parse_cpio(buf: &[u8]) -> Result<Vec<CpioEntry>, String> {
    let mut entries = Vec::new();
    let mut pos = 0;
    loop {
        if pos + 110 > buf.len() {
            break;
        }
        let magic = &buf[pos..pos + 6];
        if magic != b"070701" && magic != b"070702" {
            if buf[pos..pos + 6].iter().all(|&b| b == 0) {
                pos += 1;
                continue;
            }
            return Err(format!(
                "cpio magic error @{}: {:?}",
                pos,
                &buf[pos..pos + 6]
            ));
        }
        let hx = |o: usize| {
            let s = &buf[pos + o..pos + o + 8];
            u32::from_str_radix(std::str::from_utf8(s).unwrap_or("0"), 16).unwrap_or(0)
        };
        let _ino = hx(6);
        let mode = hx(14);
        let uid = hx(22);
        let gid = hx(30);
        let _nlink = hx(38);
        let filesize = hx(54) as usize;
        let namesize = hx(94) as usize;
        let name_pos = pos + 110;
        let name_end = name_pos
            .checked_add(namesize.saturating_sub(1))
            .filter(|&end| end <= buf.len())
            .ok_or_else(|| format!("cpio name out of bounds @{}: namesize={}", pos, namesize))?;
        let name = String::from_utf8_lossy(&buf[name_pos..name_end]).into_owned();
        // newc alignment rules (same as the Linux initramfs parser):
        // the name field is aligned to (namesize+3)&!3, the data field to (filesize+3)&!3
        let namefield_len = namesize.checked_add(3).ok_or("cpio namesize overflow")? & !3;
        let data_pos = pos
            .checked_add(110)
            .and_then(|v| v.checked_add(namefield_len))
            .ok_or("cpio data offset overflow")?;
        let data_end = data_pos
            .checked_add(filesize.checked_add(3).ok_or("cpio filesize overflow")? & !3)
            .ok_or("cpio data offset overflow")?;
        if name == "TRAILER!!!" {
            break;
        }
        let data_limit = data_pos
            .checked_add(filesize)
            .ok_or("cpio data offset overflow")?;
        let data = if filesize > 0 && data_limit <= buf.len() {
            buf[data_pos..data_limit].to_vec()
        } else {
            Vec::new()
        };
        entries.push(CpioEntry {
            name,
            mode,
            uid,
            gid,
            data,
        });
        // A malformed entry must still advance the cursor to avoid an infinite loop.
        if data_end <= pos {
            return Err(format!("cpio entry did not advance @{}", pos));
        }
        pos = data_end;
    }
    Ok(entries)
}

pub fn classify(entries: &[CpioEntry]) -> &'static str {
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
