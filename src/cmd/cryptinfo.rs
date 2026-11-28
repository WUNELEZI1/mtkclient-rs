//! `cryptinfo`: offline encryption triage for Android FBE / metadata encryption.
//!
//! Answers "what encryption is in use, and is an offline key path viable?"
//! without any device connection. All parsing is pure and guarded; no key is
//! derived or fabricated.
//!
//! Usage:
//!   cryptinfo fstab <file>        parse a raw fstab file
//!   cryptinfo boot <file>         parse fstab.* from a boot/recovery image ramdisk
//!   cryptinfo ramdisk <file>      parse fstab.* from a raw cpio archive
//!   cryptinfo userdata <file>     inspect userdata superblock + fscrypt flags
//!
//! Every mode reads only the bytes it needs (userdata: a 16 KB superblock
//! sample), so multi-GB images are never loaded whole into memory.

use crate::crypto::{fstab, layout};

const MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).map_err(|e| format!("打开 {} 失败: {}", path, e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("读取 {} 元数据失败: {}", path, e))?;
    if meta.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "{} 超过 {} 字节上限，拒绝读取",
            path, MAX_INPUT_BYTES
        ));
    }
    let mut buf = Vec::with_capacity(meta.len().min(16 * 1024 * 1024) as usize);
    file.read_to_end(&mut buf)
        .map_err(|e| format!("读取 {} 失败: {}", path, e))?;
    Ok(buf)
}

fn print_triage(t: &fstab::Triage) {
    println!("═══ fstab 加密分诊 ═══");
    println!("  条目数            : {}", t.entries.len());
    println!("  FBE (fileencryption): {}", t.has_fbe);
    println!("  metadata encryption : {}", t.has_metadata_encryption);
    println!("  inline crypto (ICE) : {}", t.has_inlinecrypt);
    println!("  legacy forceencrypt : {}", t.has_legacy_forceencrypt);
    for e in &t.entries {
        if e.mount_point == "/data" || e.fbe.is_some() || e.metadata_encryption.is_some() {
            println!("  --- {} ---", e.mount_point);
            if let Some(f) = &e.fbe {
                println!("    fileencryption : {}", f.raw);
                println!("      内容密码     : {:?}", f.contents_cipher);
                println!("      文件名密码   : {:?}", f.filename_cipher);
                println!("      策略版本     : {:?}", f.version);
                println!("      inline crypto: {}", f.inlinecrypt);
            }
            if let Some(m) = &e.metadata_encryption {
                println!("    metadata_enc   : {}", m.raw);
                println!("      wrapped key  : {}", m.wrapped_key);
            }
            if let Some(f) = &e.forceencrypt {
                println!("    forceencrypt   : {}", f);
            }
            println!("    fs type        : {}", e.fs_type);
        }
    }
    println!("  ── 结论 ──");
    if t.has_metadata_encryption {
        println!("    整块 userdata 在文件系统之下还有一层 metadata 加密；");
        println!("    没有 metadata key（Keymaster 用 HUK 包裹）无法解出明文。");
    }
    if t.has_fbe {
        println!("    FBE 生效；CE/DE 密钥由 KeyMint 管理，离线解密需 KeyProvider 供给密钥。");
    }
    if !t.has_fbe && !t.has_metadata_encryption && !t.has_legacy_forceencrypt {
        println!("    未发现加密标记；若镜像可直接挂载则为明文。");
    }
}

fn print_layout(info: &layout::LayoutInfo) {
    println!("═══ userdata 布局分诊 ═══");
    println!("  文件系统   : {:?}", info.kind);
    println!("  magic      : 0x{:08X}", info.magic);
    println!("  fscrypt 特征: {}", info.fscrypt_feature);
    println!("  说明       : {}", info.note);
    if info.kind == layout::FsKind::Unknown {
        println!("  ── 注意 ── magic 未识别，可能是整块加密的密文，不能据此判断文件系统。");
    }
}

/// Entry point for `cryptinfo <mode> <file>`.
pub fn cmd_cryptinfo(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mode = args
        .first()
        .ok_or("用法: cryptinfo fstab|boot|ramdisk|userdata <file>")?
        .as_str();
    let path = args.get(1).ok_or("缺少文件路径: cryptinfo <mode> <file>")?;

    match mode {
        "fstab" => {
            let data = read_file(path)?;
            let t = fstab::parse_fstab(&data).map_err(|e| format!("fstab 解析失败: {e:?}"))?;
            print_triage(&t);
        }
        "ramdisk" => {
            let data = read_file(path)?;
            let entries = crate::format::boot::parse_cpio(&data)
                .map_err(|e| format!("cpio 解析失败: {e}"))?;
            let t = fstab::triage_from_ramdisk(&entries)
                .map_err(|e| format!("fstab 分诊失败: {e:?}"))?;
            match t {
                Some(t) => print_triage(&t),
                None => println!("cpio 中未找到 fstab 文件。"),
            }
        }
        "boot" => {
            let data = read_file(path)?;
            let bi =
                crate::format::boot::parse(&data).map_err(|e| format!("boot 头解析失败: {e}"))?;
            if bi.ramdisk_size == 0 {
                return Err("该 boot 镜像无 ramdisk".into());
            }
            let raw = crate::format::boot::slice(&data, bi.ramdisk_off, bi.ramdisk_size)?;
            let ramdisk = crate::format::boot::decompress(raw).unwrap_or_else(|_| raw.to_vec());
            let entries = crate::format::boot::parse_cpio(&ramdisk)
                .map_err(|e| format!("cpio 解析失败: {e}"))?;
            let t = fstab::triage_from_ramdisk(&entries)
                .map_err(|e| format!("fstab 分诊失败: {e:?}"))?;
            match t {
                Some(t) => print_triage(&t),
                None => println!("boot ramdisk 中未找到 fstab 文件。"),
            }
        }
        "userdata" => {
            use std::io::Read as _;
            let mut file =
                std::fs::File::open(path).map_err(|e| format!("打开 {} 失败: {}", path, e))?;
            let mut buf = vec![0u8; 16 * 1024];
            let n = file
                .read(&mut buf)
                .map_err(|e| format!("读取 {} 失败: {}", path, e))?;
            buf.truncate(n);
            let info = layout::inspect_userdata(&buf)
                .map_err(|e| format!("userdata 布局解析失败: {e:?}"))?;
            print_layout(&info);
        }
        other => {
            return Err(format!("未知模式: {}（可用: fstab/boot/ramdisk/userdata）", other).into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_mode_without_file() {
        assert!(cmd_cryptinfo(&[]).is_err());
    }

    #[test]
    fn rejects_unknown_mode() {
        assert!(cmd_cryptinfo(&["nope".into(), "/x".into()]).is_err());
    }

    #[test]
    fn missing_file_is_reported() {
        assert!(cmd_cryptinfo(&["fstab".into()]).is_err());
    }
}
