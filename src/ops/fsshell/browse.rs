//! Decrypted userdata browsing: positioned reads over the image plus the
//! dm-default-key XTS block layer (gate 1) and optional fscrypt FBE (gate 2).

use log::info;

use super::FsAction;

/// Maximum userdata image size we will open for decrypted browsing (64 GiB).
/// The image is never loaded whole: every read is a positioned `read_at`.
const MAX_USERDATA_IMAGE: u64 = 64 * 1024 * 1024 * 1024;

/// Read `len` bytes at `offset` from an on-disk image using positioned I/O.
/// Absolute defense: offset/len overflow and the image size cap are checked, and
/// a short read is a hard error (never padded).
pub(crate) fn read_image_at(
    path: &std::path::Path,
    image_size: u64,
    offset: u64,
    len: u64,
) -> Result<Vec<u8>, String> {
    use std::io::{Read as _, Seek as _};
    let end = offset
        .checked_add(len)
        .ok_or_else(|| "userdata read offset overflow".to_string())?;
    if end > image_size {
        return Err(format!(
            "userdata read out of bounds: offset=0x{:X} len={} > size={}",
            offset, len, image_size
        ));
    }
    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("Failed to open {}: {}", path.display(), e))?;
    file.seek(std::io::SeekFrom::Start(offset))
        .map_err(|e| format!("Failed to locate userdata: {}", e))?;
    let mut buf = vec![0u8; len as usize];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file
            .read(&mut buf[filled..])
            .map_err(|e| format!("Failed to read userdata: {}", e))?;
        if n == 0 {
            return Err(format!(
                "userdata short read: expected {} bytes, got {}",
                len, filled
            ));
        }
        filled += n;
    }
    Ok(buf)
}

/// dm-default-key data unit size per MTK userdata spec: 4096 bytes. The XTS
/// tweak is `LE64(byte_offset / sector_size)`; Android metadata encryption
/// uses a 4096-byte data unit, so this is the correct default for real images.
/// Test fixtures may use 512 via an explicit parameter.
pub const DEFAULT_DM_SECTOR_SIZE: u64 = 4096;

/// Browse a decrypted userdata image (block layer only, legacy 512 fixture).
///
/// Kept for the existing synthetic fixtures (encrypted at 512-byte sectors).
/// The CLI path uses [`browse_decrypted_userdata_ex`] with the spec-correct
/// 4096-byte data unit.
pub(crate) fn browse_decrypted_userdata(
    path: &str,
    key: &[u8; 64],
    action: &FsAction,
) -> Result<crate::ops::OpOutcome, String> {
    browse_decrypted_userdata_ex(
        path,
        key,
        None,
        crate::crypto::xts_io::DEFAULT_SECTOR_SIZE,
        action,
    )
}

/// Browse a decrypted userdata image with optional gate-2 (fscrypt FBE) support.
///
/// - `key`: 64-byte dm-default-key metadata key (gate 1, always required).
/// - `fbe_key`: optional 64-byte CE/DE master key (gate 2). When present and an
///   inode carries an fscrypt policy whose identifier matches, filenames and
///   file contents are decrypted; otherwise the gate-2 boundary is reported
///   honestly.
/// - `sector_size`: dm-crypt data unit (4096 per spec; 512 for legacy fixtures).
pub(crate) fn browse_decrypted_userdata_ex(
    path: &str,
    key: &[u8; 64],
    fbe_key: Option<&[u8; 64]>,
    sector_size: u64,
    action: &FsAction,
) -> Result<crate::ops::OpOutcome, String> {
    use crate::crypto::xts_io::XtsBlockReader;
    use crate::partition::explorer::ext4::{
        ROOT_INODE, get_inode_mode, get_inode_size, parse_dir, read_ext4_superblock, read_inode,
        read_inode_data, read_inode_data_units, read_inode_fscrypt_policy, resolve_path,
    };
    use crate::partition::explorer::lp::LpTranslator;

    let p = std::path::Path::new(path);
    let meta =
        std::fs::metadata(p).map_err(|e| format!("Failed to read {} metadata: {}", path, e))?;
    let size = meta.len();
    if size > MAX_USERDATA_IMAGE {
        return Err(format!(
            "userdata image exceeds the {} byte limit",
            MAX_USERDATA_IMAGE
        ));
    }

    // Positioned raw read over the encrypted image; the XTS adapter decrypts
    // whole data units transparently (tweak = physical offset / sector_size).
    let mut raw = |off: u64, len: u64| read_image_at(p, size, off, len);
    let mut reader =
        XtsBlockReader::new(key, sector_size, 0, &mut raw).map_err(|e| e.to_string())?;
    let mut dec = |off: u64, len: u64| reader.read_string(off, len);

    let lp = LpTranslator::identity(size);
    let sb = read_ext4_superblock(&mut dec, &lp)?;
    info!(
        "Decrypted ext4: block_size={} inode_size={} bgd={}",
        sb.block_size, sb.inode_size, sb.bgd_entry_size
    );

    let gate2 = if fbe_key.is_some() {
        "key-supplied"
    } else {
        "unsupported"
    };
    match action {
        FsAction::Info => {
            println!("  -- Gate 1 (block-layer XTS) unlocked --");
            println!("  ext4 block_size : {}", sb.block_size);
            println!("  inode_size      : {}", sb.inode_size);
            println!("  bgd_entry_size  : {}", sb.bgd_entry_size);
            println!("  dm data unit    : {} bytes", sector_size);
            println!("  -- Gate 2 (fscrypt FBE) --");
            if fbe_key.is_some() {
                println!(
                    "  FBE master key supplied; ls/cat will decrypt filenames/content of inodes with a matching policy."
                );
            } else {
                println!(
                    "  No --fbe-key supplied: filenames/content remain fscrypt ciphertext (no fabricated decryption)."
                );
                println!(
                    "  Supply --fbe-key <hex64> (CE/DE master key) to enable Gate 2 plaintext browsing."
                );
            }
            Ok(crate::ops::OpOutcome {
                summary: format!(
                    "Block-layer decryption succeeded, ext4 structures visible (gate2={})",
                    gate2
                ),
                artifacts: Vec::new(),
                facts: vec![
                    ("block_size".into(), sb.block_size.to_string()),
                    ("data_unit".into(), sector_size.to_string()),
                    ("gate2".into(), gate2.into()),
                ],
            })
        }
        FsAction::List(dir) => {
            use crate::crypto::fscrypt_io as fio;
            let target = dir.trim().trim_matches('/');
            let dir_inode = if target.is_empty() {
                ROOT_INODE
            } else {
                resolve_path(&mut dec, &lp, &sb, ROOT_INODE, target)?
            };
            let inode = read_inode(&mut dec, &lp, &sb, dir_inode)?;
            if (get_inode_mode(&inode) & 0xF000) != 0x4000 {
                return Err(format!("{} is not a directory", dir));
            }
            // Gate-2: a directory's own policy/nonce decrypts all child names.
            let policy = read_inode_fscrypt_policy(&mut dec, &lp, &sb, &inode)
                .map_err(|e| format!("Failed to read directory fscrypt policy: {}", e))?;
            let fbe = match (policy.as_ref(), fbe_key) {
                (Some(p), Some(k)) => {
                    let cands = [fio::MasterKeyCandidate {
                        label: "cli",
                        key: k,
                    }];
                    let sel = fio::select_master_key(p, &cands)
                        .map_err(|e| format!("FBE key does not match policy: {}", e))?;
                    Some((p.clone(), sel))
                }
                _ => None,
            };

            let dir_data = read_inode_data(&mut dec, &lp, &sb, &inode)?;
            let entries = parse_dir(&dir_data);
            let mut n = 0;
            let mut decrypted = 0;
            for e in &entries {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                let display_name = if let Some((p, sel)) = &fbe {
                    match fio::decrypt_filename(p, sel.key, &sb.uuid, dir_inode as u64, &e.name_raw)
                    {
                        Ok(plain) => {
                            decrypted += 1;
                            String::from_utf8_lossy(&plain).into_owned()
                        }
                        Err(_) => format!("<ciphertext:{}>", e.name),
                    }
                } else {
                    e.name.clone()
                };
                let display_size = match read_inode(&mut dec, &lp, &sb, e.inode) {
                    Ok(ino) => {
                        let s = get_inode_size(&ino);
                        if s > 0x1_0000_0000 { 4096 } else { s }
                    }
                    Err(_) => 0,
                };
                println!("{:>12}  {:<8}  {}", display_size, e.file_type, display_name);
                n += 1;
            }
            let note = if fbe.is_some() {
                format!("{} entries total, {} filenames decrypted", n, decrypted)
            } else {
                format!(
                    "{} entries total (filenames may be fscrypt ciphertext; supply --fbe-key to decrypt)",
                    n
                )
            };
            println!("  （{}）", note);
            Ok(crate::ops::OpOutcome {
                summary: format!("Decrypted listing of {} entries (gate2={})", n, gate2),
                artifacts: Vec::new(),
                facts: vec![
                    ("listed".into(), n.to_string()),
                    ("decrypted".into(), decrypted.to_string()),
                ],
            })
        }
        FsAction::Cat(file) => {
            let target = file.trim().trim_matches('/');
            let inode_num = resolve_path(&mut dec, &lp, &sb, ROOT_INODE, target)?;
            let inode = read_inode(&mut dec, &lp, &sb, inode_num)?;
            if (get_inode_mode(&inode) & 0xF000) == 0x4000 {
                return Err(format!("{} is a directory", file));
            }
            // Gate-2: read content as lblk-faithful data units so a fragmented
            // file decrypts correctly. Without a key, fall back to the plain
            // concatenated read (ciphertext is left untouched — no forgery).
            let (data, decrypted) = if let Some(k) = fbe_key
                && let Some(p) = read_inode_fscrypt_policy(&mut dec, &lp, &sb, &inode)
                    .map_err(|e| format!("Failed to read file fscrypt policy: {}", e))?
            {
                use crate::crypto::fscrypt_io as fio;
                let cands = [fio::MasterKeyCandidate {
                    label: "cli",
                    key: k,
                }];
                let sel = fio::select_master_key(&p, &cands)
                    .map_err(|e| format!("FBE key does not match policy: {}", e))?;
                info!("Gate 2 file decryption: using key {}", sel.label);
                let unit = p.data_unit_size().map_err(|e| e.to_string())? as usize;
                // Each unit carries the REAL lblk from the extent tree. Holes
                // and unwritten extents are already plaintext zeros: skip them.
                let mut units = read_inode_data_units(&mut dec, &lp, &sb, &inode)?;
                let mut data = Vec::with_capacity(units.len() * unit);
                for (lblk, mut bytes, is_zero) in units.drain(..) {
                    if !is_zero && !bytes.is_empty() {
                        if bytes.len() != unit {
                            return Err(format!(
                                "Data unit {} length {} != fscrypt data unit {}",
                                lblk,
                                bytes.len(),
                                unit
                            ));
                        }
                        fio::decrypt_content_block(
                            &p,
                            sel.key,
                            &sb.uuid,
                            inode_num as u64,
                            lblk,
                            &mut bytes,
                        )
                        .map_err(|e| {
                            format!("File content decryption failed (lblk {}): {}", lblk, e)
                        })?;
                    }
                    data.extend_from_slice(&bytes);
                }
                (data, true)
            } else {
                (read_inode_data(&mut dec, &lp, &sb, &inode)?, false)
            };
            use std::io::Write as _;
            std::io::stdout()
                .write_all(&data)
                .map_err(|e| format!("Output failed: {}", e))?;
            Ok(crate::ops::OpOutcome {
                summary: format!(
                    "Decrypted read of {} ({} bytes, gate2={})",
                    file,
                    data.len(),
                    if decrypted { "decrypted" } else { gate2 }
                ),
                artifacts: Vec::new(),
                facts: vec![
                    ("bytes".into(), data.len().to_string()),
                    ("decrypted".into(), decrypted.to_string()),
                ],
            })
        }
        FsAction::Show => Err("userdata target does not support show".to_string()),
    }
}
