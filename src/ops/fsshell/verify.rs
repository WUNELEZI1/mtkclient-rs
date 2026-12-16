//! Layered key verification (`verify-key`) and structural consistency check
//! (`verify`) over a decrypted userdata image.

use super::read_image_at;

/// CRC32C (Castagnoli) — ext4 metadata_csum uses this polynomial (reflected
/// 0x82F63B78). Used only as an informational superblock-checksum item in
/// `verify-key`; a mismatch is reported but never the sole hard verdict, since
/// the kernel may seed the checksum from `s_checksum_seed`.
pub(crate) fn crc32c(data: &[u8]) -> u32 {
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

/// Identify a known plaintext magic (or a printable-text heuristic) in a
/// decrypted file-content data unit. Used by the L5 content check of
/// `verify-key`. Returns a short human label when the content looks valid, or
/// `None` when it looks like random bytes (a strong signal of a wrong FBE key).
pub(crate) fn detect_content_magic(plain: &[u8]) -> Option<&'static str> {
    const MAGICS: &[(&[u8], &str)] = &[
        (b"\x7fELF", "ELF executable"),
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"),
        (b"GIF87a", "GIF87a image"),
        (b"GIF89a", "GIF89a image"),
        (b"%PDF-", "PDF document"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"\x1f\x8b", "gzip stream"),
        (b"\xfd7zXZ\x00", "xz stream"),
        (b"\x28\xb5\x2f\xfd", "zstd frame"),
        (b"SQLite format 3\x00", "SQLite database"),
        (b"ANDROID!", "Android boot image"),
    ];
    for (magic, label) in MAGICS {
        if plain.starts_with(magic) {
            return Some(label);
        }
    }
    // Text heuristic: mostly printable ASCII / whitespace over the sample.
    let sample = &plain[..plain.len().min(256)];
    if !sample.is_empty() {
        let printable = sample
            .iter()
            .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b))
            .count();
        if printable as f64 / sample.len() as f64 > 0.9 {
            return Some("printable text");
        }
    }
    None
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
    pub(crate) fn display(&self) -> String {
        let mut s = String::new();
        for l in &self.layers {
            s.push_str(&format!(
                "  [{}] {}: {}\n",
                if l.ok { "OK" } else { "!!" },
                l.name,
                l.detail
            ));
        }
        s.push_str(&format!("  => verdict: {}", self.verdict));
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
/// - L5 contents: decrypt the first data unit of an encrypted regular file and
///   check for a known magic / printable text; reported as informational (a
///   missing sample or unrecognized binary never downgrades the key verdict).
pub(crate) fn verify_key_layers(
    path: &str,
    key: &[u8; 64],
    fbe_key: Option<&[u8; 64]>,
    sector_size: u64,
) -> Result<VerifyKeyReport, String> {
    use crate::crypto::xts_io::XtsBlockReader;
    use crate::partition::explorer::ext4::{
        ROOT_INODE, get_inode_mode, get_inode_size, parse_dir, read_ext4_superblock, read_inode,
        read_inode_data, read_inode_data_units, read_inode_fscrypt_policy,
    };
    use crate::partition::explorer::lp::LpTranslator;

    let p = std::path::Path::new(path);
    let size = std::fs::metadata(p)
        .map_err(|e| format!("Failed to open {}: {}", path, e))?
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
                name: "Block-layer key",
                ok: false,
                detail: format!("No valid ext4 superblock after decryption: {} (wrong block-layer key or corrupt data)", e),
            });
            return Ok(VerifyKeyReport {
                layers,
                verdict: "Wrong block-layer key (or image is not ext4)".into(),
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
        name: "Block-layer key",
        ok: true,
        detail: format!(
            "ext4 magic=0xEF53, s_uuid={}, superblock CRC32C={} (stored 0x{:08X}/computed 0x{:08X}, informational)",
            if uuid_nonzero { "Non-zero" } else { "All zeros (suspicious)" },
            if csum_match { "Consistent" } else { "Inconsistent (possibly a differing seed; not a hard criterion)" },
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
        name: "Root directory structure",
        ok: l2_ok,
        detail: format!(
            "i_mode=0x{:04X} (dir={}), first dirent={:?} (expected .->ino2={}){}",
            get_inode_mode(&root),
            mode_ok,
            first.as_ref().map(|e| (e.name.as_str(), e.inode)),
            dirent_ok,
            if dirent_checkable {
                ""
            } else {
                "(legacy inode, dirent unreadable; skipped)"
            }
        ),
    });
    if !l2_ok {
        return Ok(VerifyKeyReport {
            layers,
            verdict: "Data itself is corrupt (root inode/dirent abnormal)".into(),
        });
    }

    // L3/L4: walk root + a few entries, find fscrypt policies and test keys.
    let entries = parse_dir(&root_data);
    let mut policy_count = 0usize;
    let mut id_hit = false;
    let mut flags_unsupported = false;
    let mut printable = 0usize;
    let mut names_checked = 0usize;
    // L5: content-magic check on the first encrypted regular file we find.
    let mut content_checked = false;
    let mut content_ok = false;
    let mut content_detail = String::from("no suitable encrypted regular file found");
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
                if let Ok(sel) = crate::crypto::fscrypt_io::select_master_key(&pol, &cands) {
                    id_hit = true;
                    // L5: regular file (0x8000), non-empty, one readable data unit.
                    if !content_checked
                        && (get_inode_mode(&child) & 0xf000) == 0x8000
                        && get_inode_size(&child) > 0
                    {
                        content_checked = true;
                        let unit = pol.data_unit_size().map(|n| n as usize).unwrap_or(4096);
                        let units = read_inode_data_units(&mut dec, &lp, &sb, &child);
                        match units {
                            Ok(mut units) => {
                                if let Some((lblk, bytes, is_zero)) = units.first_mut()
                                    && !*is_zero
                                    && bytes.len() == unit
                                {
                                    match crate::crypto::fscrypt_io::decrypt_content_block(
                                        &pol,
                                        sel.key,
                                        &sb.uuid,
                                        e.inode as u64,
                                        *lblk,
                                        bytes,
                                    ) {
                                        Ok(()) => {
                                            if let Some(label) = detect_content_magic(bytes) {
                                                content_ok = true;
                                                content_detail =
                                                    format!("recognized plaintext: {label}");
                                            } else {
                                                content_detail =
                                                    "decrypted but no known magic (inconclusive)"
                                                        .into();
                                            }
                                        }
                                        Err(e) => {
                                            content_detail = format!("content decrypt failed: {e}");
                                        }
                                    }
                                } else {
                                    content_detail = "no non-zero data unit in sampled file".into();
                                }
                            }
                            Err(e) => content_detail = format!("data-unit read failed: {e}"),
                        }
                    }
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
            detail: "Unsupported policy flags present (DIRECT_KEY/Adiantum/HCTR2, etc.)".into(),
        });
        return Ok(VerifyKeyReport {
            layers,
            verdict: "policy flags unsupported".into(),
        });
    }

    if policy_count == 0 {
        layers.push(VerifyLayer {
            name: "FBE policy",
            ok: true,
            detail: "Sampled inodes carry no fscrypt policy (directory unencrypted or already plaintext)".into(),
        });
        layers.push(VerifyLayer {
            name: "Filename",
            ok: true,
            detail: "No decryption needed (not encrypted)".into(),
        });
        layers.push(VerifyLayer {
            name: "File content magic",
            ok: true,
            detail: "informational: no FBE encryption (content is plaintext)".into(),
        });
        return Ok(VerifyKeyReport {
            layers,
            verdict: "OK (block layer correct, no FBE encryption detected)".into(),
        });
    }

    let l3_ok = fbe_key.is_some() && id_hit;
    layers.push(VerifyLayer {
        name: "FBE key",
        ok: l3_ok,
        detail: format!(
            "Detected {} policies; key-identifier matches={} ({})",
            policy_count,
            id_hit,
            if fbe_key.is_some() {
                "FBE key supplied"
            } else {
                "No FBE key supplied"
            }
        ),
    });
    let l4_ok = names_checked == 0 || printable > 0;
    layers.push(VerifyLayer {
        name: "Filename printable ratio",
        ok: l4_ok,
        detail: format!("Decrypted printable names {}/{}", printable, names_checked),
    });
    // L5 content magic is informational: a known magic is strong confirmation,
    // but "inconclusive" (binary content, no sample) never downgrades the key
    // verdict on its own.
    layers.push(VerifyLayer {
        name: "File content magic",
        ok: true,
        detail: if content_ok {
            format!("OK ({content_detail})")
        } else {
            format!("informational: {content_detail}")
        },
    });

    let verdict = if !l3_ok {
        "Wrong FBE key (not supplied or does not match the policy identifier)"
    } else if !l4_ok {
        "Wrong FBE key (decrypted filenames are not printable)"
    } else {
        "OK (block layer + FBE key + filenames all passed)"
    }
    .to_string();
    Ok(VerifyKeyReport { layers, verdict })
}

/// Structural consistency check (B6) — not a full e2fsck.
pub(crate) fn verify_structure(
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
        .map_err(|e| format!("Failed to open {}: {}", path, e))?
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
        name: "Root directory",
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
        name: "dirent chain",
        ok: chain_ok,
        detail: format!(
            "Parsed {} entries, boundaries contiguous={}",
            entries.len(),
            chain_ok
        ),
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
        name: "extent boundary",
        ok: extent_ok,
        detail: format!(
            "Sampled {} inodes, out-of-bounds reads={}",
            extent_checked, !extent_ok
        ),
    });

    Ok(out)
}
