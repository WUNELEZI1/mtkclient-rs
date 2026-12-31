//! Streaming bundle verification/reconstruction helpers (bounded memory).

use super::manifest::Manifest;
use crate::crypto::hash::Sha256;
use std::fmt::Write as _;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const COPY_BUF: usize = 1 << 20;

/// Stream a file through SHA-256 and return the lowercase hex digest.
pub(crate) fn sha_file(path: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_BUF];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let mut out = String::with_capacity(64);
    for b in hasher.finalize() {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

pub(crate) fn sha_bytes(data: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(data) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Verify chunk hashes in `data.bin` and return the total stored payload bytes.
#[cfg(test)]
pub(crate) fn verify_data_chunks(m: &Manifest, data_path: &Path) -> Result<u64, String> {
    let mut f = std::fs::File::open(data_path).map_err(|e| format!("read data.bin: {e}"))?;
    let mut buf = vec![0u8; COPY_BUF];
    let mut total = 0u64;
    for c in &m.chunks {
        let mut remaining = c.length;
        let mut hasher = Sha256::new();
        while remaining > 0 {
            let take = (remaining as usize).min(COPY_BUF);
            f.read_exact(&mut buf[..take])
                .map_err(|_| "data.bin is truncated (chunk out of range)".to_string())?;
            hasher.update(&buf[..take]);
            remaining -= take as u64;
        }
        let digest: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if digest != c.sha256 {
            return Err(format!(
                "chunk at offset 0x{:X} failed hash verification",
                c.offset
            ));
        }
        total += c.length;
    }
    // No trailing bytes allowed.
    let mut extra = [0u8; 1];
    if f.read(&mut extra).map_err(|e| e.to_string())? != 0 {
        return Err("data.bin has trailing bytes not covered by chunks".into());
    }
    Ok(total)
}

/// Reconstruct the image from a bundle into `out` using streaming I/O, verify
/// every chunk and the final image hash.
pub(crate) fn reconstruct_to_file(
    m: &Manifest,
    bundle_dir: &Path,
    base: Option<&Path>,
    out_path: &Path,
) -> Result<(), String> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let data_path = bundle_dir.join("data.bin");
    if let Some(base_sha) = &m.base_sha256 {
        let base_path = base.ok_or("this bundle needs --base <old-image> to restore")?;
        let got = sha_file(base_path)?;
        if &got != base_sha {
            return Err(format!(
                "base image hash mismatch: expected {base_sha}, got {got}"
            ));
        }
        let base_len = std::fs::metadata(base_path)
            .map_err(|e| format!("stat base: {e}"))?
            .len();
        if base_len > m.size {
            return Err("base image is larger than the manifest size".into());
        }
        std::fs::copy(base_path, out_path)
            .map_err(|e| format!("copy base -> {}: {e}", out_path.display()))?;
        let out = std::fs::OpenOptions::new()
            .write(true)
            .open(out_path)
            .map_err(|e| format!("open {}: {e}", out_path.display()))?;
        out.set_len(m.size)
            .map_err(|e| format!("resize {}: {e}", out_path.display()))?;
    } else {
        // Full snapshot: data.bin is the image itself, but chunks may still be
        // written through the generic path for consistency.
        std::fs::File::create(out_path)
            .map_err(|e| format!("create {}: {e}", out_path.display()))?;
        let out = std::fs::OpenOptions::new()
            .write(true)
            .open(out_path)
            .map_err(|e| format!("open {}: {e}", out_path.display()))?;
        out.set_len(m.size)
            .map_err(|e| format!("resize {}: {e}", out_path.display()))?;
    }
    // Chunk-level verification + apply, bounded memory.
    let mut data_file =
        std::fs::File::open(&data_path).map_err(|e| format!("read data.bin: {e}"))?;
    let mut out_file = std::fs::OpenOptions::new()
        .write(true)
        .open(out_path)
        .map_err(|e| format!("open {}: {e}", out_path.display()))?;
    let progress = crate::progress::ProgressBar::new(m.size);
    progress.set_message(format!("snapshot reconstruct {}", out_path.display()));
    let mut buf = vec![0u8; COPY_BUF];
    let mut consumed = 0u64;
    for c in &m.chunks {
        if c.offset + c.length > m.size {
            return Err("chunk extends beyond image size".into());
        }
        out_file
            .seek(SeekFrom::Start(c.offset))
            .map_err(|e| format!("seek out: {e}"))?;
        let mut remaining = c.length;
        let mut hasher = Sha256::new();
        while remaining > 0 {
            let take = (remaining as usize).min(COPY_BUF);
            data_file
                .read_exact(&mut buf[..take])
                .map_err(|_| "data.bin is truncated (chunk out of range)".to_string())?;
            hasher.update(&buf[..take]);
            out_file
                .write_all(&buf[..take])
                .map_err(|e| format!("write out: {e}"))?;
            remaining -= take as u64;
        }
        let digest: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if digest != c.sha256 {
            return Err(format!(
                "chunk at offset 0x{:X} failed hash verification",
                c.offset
            ));
        }
        consumed += c.length;
        progress.set_position((c.offset + c.length).min(m.size));
    }
    let mut extra = [0u8; 1];
    if data_file.read(&mut extra).map_err(|e| e.to_string())? != 0 {
        return Err("data.bin has trailing bytes not covered by chunks".into());
    }
    drop(out_file);
    let _ = consumed;
    progress.finish_with_message(format!("snapshot verified {} byte(s)", m.size));
    let got = sha_file(out_path)?;
    if got != m.sha256 {
        return Err(format!(
            "reconstructed image hash mismatch: expected {}, got {got}",
            m.sha256
        ));
    }
    Ok(())
}
