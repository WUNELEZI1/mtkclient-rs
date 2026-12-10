//! `cryptinfo`: offline encryption triage for Android FBE / metadata encryption.
//!
//! Answers "what encryption is in use, and is an offline key path viable?"
//! without any device connection. All parsing is pure and guarded; no key is
//! derived or fabricated.
//!
//! Usage:
//!   cryptinfo fstab `<file>`        parse a raw fstab file
//!   cryptinfo boot `<file>`         parse fstab.* from a boot/recovery image ramdisk
//!   cryptinfo ramdisk `<file>`      parse fstab.* from a raw cpio archive
//!   cryptinfo userdata `<file>`     inspect userdata superblock + fscrypt flags
//!   cryptinfo metadata `<dir>`      parse metadata encryption key directory
//!
//! Every mode reads only the bytes it needs (userdata: a 16 KB superblock
//! sample), so multi-GB images are never loaded whole into memory.

use crate::crypto::{fstab, layout, metadata};

const MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("Failed to open {}: {}", path, e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to read {} metadata: {}", path, e))?;
    if meta.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "{} exceeds the {} byte limit; refusing to read",
            path, MAX_INPUT_BYTES
        ));
    }
    let mut buf = Vec::with_capacity(meta.len().min(16 * 1024 * 1024) as usize);
    file.read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read {}: {}", path, e))?;
    Ok(buf)
}

fn print_triage(t: &fstab::Triage) {
    println!("═══ fstab encryption triage ═══");
    println!("  entry count        : {}", t.entries.len());
    println!("  FBE (fileencryption): {}", t.has_fbe);
    println!("  metadata encryption : {}", t.has_metadata_encryption);
    println!("  inline crypto (ICE) : {}", t.has_inlinecrypt);
    println!("  legacy forceencrypt : {}", t.has_legacy_forceencrypt);
    for e in &t.entries {
        if e.mount_point == "/data" || e.fbe.is_some() || e.metadata_encryption.is_some() {
            println!("  --- {} ---", e.mount_point);
            if let Some(f) = &e.fbe {
                println!("    fileencryption : {}", f.raw);
                println!("      content cipher   : {:?}", f.contents_cipher);
                println!("      filename cipher : {:?}", f.filename_cipher);
                println!("      policy version   : {:?}", f.version);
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
    println!("  -- verdict --");
    if t.has_metadata_encryption {
        println!("    The whole userdata has a metadata-encryption layer beneath the filesystem;");
        println!(
            "    Without the metadata key (wrapped by Keymaster with HUK) plaintext cannot be recovered."
        );
    }
    if t.has_fbe {
        println!(
            "    FBE is active; CE/DE keys are managed by KeyMint; offline decryption requires a KeyProvider to supply keys."
        );
    }
    if !t.has_fbe && !t.has_metadata_encryption && !t.has_legacy_forceencrypt {
        println!("    No encryption marker found; if the image mounts directly it is plaintext.");
    }
}

fn print_layout(info: &layout::LayoutInfo) {
    println!("═══ userdata layout triage ═══");
    println!("  filesystem    : {:?}", info.kind);
    println!("  magic      : 0x{:08X}", info.magic);
    println!("  fscrypt traits: {}", info.fscrypt_feature);
    println!("  description   : {}", info.note);
    if info.kind == layout::FsKind::Unknown {
        println!(
            "  -- Note -- unrecognized magic; the block may be fully encrypted, so the filesystem cannot be determined from it."
        );
    }
}

fn print_metadata(info: &metadata::MetadataKeyInfo) {
    println!("═══ metadata key-material triage ═══");
    println!(
        "  encrypted_key      : {} bytes",
        info.encrypted_key.ciphertext_len + 12 + 16
    );
    println!("    GCM nonce        : {:02x?}", info.encrypted_key.nonce);
    println!(
        "    ciphertext length   : {} bytes",
        info.encrypted_key.ciphertext_len
    );
    println!(
        "    suspected 64B XTS key : {}",
        info.encrypted_key.looks_like_xts_key
    );
    println!("  keymaster_key_blob : {} bytes", info.km_blob.blob_len);
    println!("    AOSP magic       : {}", info.km_blob.standard_magic);
    println!("    blob version      : 0x{:04X}", info.km_blob.version);
    println!("  secdiscardable     : {} bytes", info.secdiscardable_len);
    println!("  stretching         : {:?}", info.stretch_mode);
    println!("  format version     : {:?}", info.format_version);
    println!("  -- verdict --");
    if info.structurally_valid {
        println!("    Structure intact and matches the AOSP Keymaster standard format.");
        println!("    encrypted_key resolves to a 64-byte AES-256-XTS key (dm-default-key).");
        println!("    KEK is inside keymaster_key_blob, encrypted by a TA-internal key:");
        println!(
            "    Cannot decrypt offline; a KeyProvider must unwrap via the Keymaster/KeyMint TA."
        );
    } else {
        println!(
            "    Structure anomaly: unexpected magic or ciphertext length; possibly a non-standard/custom format requiring manual inspection."
        );
    }
}

/// Read one file from a metadata key directory with a size cap.
fn read_capped(path: &std::path::Path, cap: u64) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("Failed to open {:?}: {}", path, e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to read {:?} metadata: {}", path, e))?;
    if meta.len() > cap {
        return Err(format!("{:?} exceeds the {} byte limit", path, cap));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read {:?}: {}", path, e))?;
    Ok(buf)
}

fn cmd_metadata(dir: &str) -> Result<(), Box<dyn std::error::Error>> {
    let base = std::path::Path::new(dir);
    let ek = read_capped(&base.join("encrypted_key"), 4096)?;
    let km = read_capped(&base.join("keymaster_key_blob"), 64 * 1024)?;
    let sd = read_capped(&base.join("secdiscardable"), 1024 * 1024)?;
    let st = read_capped(&base.join("stretching"), 4096)?;
    let ver = match read_capped(&base.join("version"), 16) {
        Ok(v) => v.first().copied(),
        Err(_) => None, // version is optional on some builds
    };
    let info = metadata::analyze_metadata_keys(&ek, &km, &sd, &st, ver)
        .map_err(|e| format!("metadata key parse failed: {e:?}"))?;
    print_metadata(&info);
    Ok(())
}

/// Entry point for the `cryptinfo` command (mode plus file path).
pub fn cmd_cryptinfo(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mode = args
        .first()
        .ok_or("Usage: cryptinfo fstab|boot|ramdisk|userdata <file> | metadata <dir>")?
        .as_str();
    let path = args
        .get(1)
        .ok_or("Missing file path: cryptinfo <mode> <file>")?;

    match mode {
        "fstab" => {
            let data = read_file(path)?;
            let t = fstab::parse_fstab(&data).map_err(|e| format!("fstab parse failed: {e:?}"))?;
            print_triage(&t);
        }
        "ramdisk" => {
            let data = read_file(path)?;
            let entries = crate::format::boot::parse_cpio(&data)
                .map_err(|e| format!("cpio parse failed: {e}"))?;
            let t = fstab::triage_from_ramdisk(&entries)
                .map_err(|e| format!("fstab triage failed: {e:?}"))?;
            match t {
                Some(t) => print_triage(&t),
                None => println!("No fstab file found in cpio."),
            }
        }
        "boot" => {
            let data = read_file(path)?;
            let bi = crate::format::boot::parse(&data)
                .map_err(|e| format!("boot header parse failed: {e}"))?;
            if bi.ramdisk_size == 0 {
                return Err("This boot image has no ramdisk".into());
            }
            let raw = crate::format::boot::slice(&data, bi.ramdisk_off, bi.ramdisk_size)?;
            let ramdisk = crate::format::boot::decompress(raw).unwrap_or_else(|_| raw.to_vec());
            let entries = crate::format::boot::parse_cpio(&ramdisk)
                .map_err(|e| format!("cpio parse failed: {e}"))?;
            let t = fstab::triage_from_ramdisk(&entries)
                .map_err(|e| format!("fstab triage failed: {e:?}"))?;
            match t {
                Some(t) => print_triage(&t),
                None => println!("No fstab file found in the boot ramdisk."),
            }
        }
        "metadata" => {
            cmd_metadata(path)?;
        }
        "userdata" => {
            use std::io::Read as _;
            let mut file =
                std::fs::File::open(path).map_err(|e| format!("Failed to open {}: {}", path, e))?;
            let mut buf = vec![0u8; 16 * 1024];
            let n = file
                .read(&mut buf)
                .map_err(|e| format!("Failed to read {}: {}", path, e))?;
            buf.truncate(n);
            let info = layout::inspect_userdata(&buf)
                .map_err(|e| format!("userdata layout parse failed: {e:?}"))?;
            print_layout(&info);
        }
        other => {
            return Err(format!(
                "Unknown mode: {} (available: fstab/boot/ramdisk/userdata/metadata)",
                other
            )
            .into());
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

    #[test]
    fn metadata_mode_parses_a_real_key_directory() {
        // Reconstruct the user's on-device blob set in a temp dir and verify
        // the offline command triages it as structurally valid AOSP format.
        let dir = std::env::temp_dir().join("mtk_cryptinfo_metadata_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ek: Vec<u8> = vec![
            0xc3, 0x9f, 0x64, 0x63, 0xee, 0x6c, 0x5f, 0x07, 0xa9, 0x79, 0xca, 0xe4, 0x88, 0xfc,
            0xc9, 0xdd, 0x13, 0xf7, 0x31, 0x0f, 0x0d, 0xcc, 0x63, 0x9b, 0xb1, 0x11, 0xc6, 0xff,
            0x7a, 0x8b, 0xc6, 0x45, 0xb7, 0x5e, 0xf6, 0xa2, 0xa4, 0x81, 0xf7, 0x19, 0x45, 0xbd,
            0x77, 0xd3, 0x3e, 0xbe, 0x21, 0xd5, 0x8a, 0x36, 0x81, 0x48, 0x62, 0x38, 0xb5, 0x55,
            0x23, 0xfd, 0xc9, 0xd9, 0xac, 0x7c, 0x34, 0x40, 0xf2, 0x5c, 0xfc, 0x17, 0x53, 0xd5,
            0x33, 0x15, 0xe5, 0xca, 0x2b, 0xa7, 0xec, 0x3c, 0x04, 0x26, 0x05, 0x81, 0x90, 0x62,
            0xaf, 0xdd, 0xff, 0x27, 0xde, 0x8f, 0x3c, 0x7c,
        ];
        let mut km = b"pKMblob\0".to_vec();
        km.extend_from_slice(&[0x00, 0x20, 0x00, 0x00]);
        km.extend_from_slice(&[0u8; 100]);
        std::fs::write(dir.join("encrypted_key"), &ek).unwrap();
        std::fs::write(dir.join("keymaster_key_blob"), &km).unwrap();
        std::fs::write(dir.join("secdiscardable"), vec![0xAB; 16384]).unwrap();
        std::fs::write(dir.join("stretching"), b"nopassword").unwrap();
        std::fs::write(dir.join("version"), [1u8]).unwrap();

        let info =
            metadata::analyze_metadata_keys(&ek, &km, &[0xAB; 16384], b"nopassword", Some(1))
                .unwrap();
        assert!(info.structurally_valid);

        let path = dir.to_string_lossy().to_string();
        assert!(cmd_cryptinfo(&["metadata".into(), path]).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn metadata_missing_required_file_is_reported() {
        let dir = std::env::temp_dir().join("mtk_cryptinfo_metadata_missing");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.to_string_lossy().to_string();
        assert!(cmd_cryptinfo(&["metadata".into(), path]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
