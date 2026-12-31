//! `snapshot` — delta backup bundles with integrity verification and rollback.
//!
//! ```text
//! snapshot create <image> --out <bundle-dir> [--base <old-image>] [--block-size N]
//! snapshot verify <bundle-dir> [--base <old-image>]
//! snapshot restore <bundle-dir> --out <image> [--base <old-image>]
//! snapshot info <bundle-dir>
//! ```
//!
//! Bundle layout: `manifest.mtk` (text, stable key=value), `data.bin` (changed
//! blocks, or the full image when no base is supplied), `manifest.json`
//! (machine-readable copy for toolboxes). Every chunk and the reconstructed
//! image are SHA-256 verified.

use crate::crypto::hash::Sha256;
use crate::output::{Envelope, Json, OutputFormat, emit, json_object};
use crate::planning::twin::diff_spans;
use std::path::Path;

mod manifest;

#[cfg(test)]
use manifest::parse_manifest;
use manifest::{
    Chunk, Manifest, hex, load_bundle, manifest_path, render_manifest, render_manifest_json,
};

/// Verify chunk hashes and manifest consistency. Returns the reconstructed image.
fn reconstruct(m: &Manifest, data: &[u8], base: Option<&[u8]>) -> Result<Vec<u8>, String> {
    if let Some(base_sha) = &m.base_sha256 {
        let base = base.ok_or("this bundle needs --base <old-image> to restore")?;
        let got = hex(&Sha256::digest(base));
        if &got != base_sha {
            return Err(format!(
                "base image hash mismatch: expected {base_sha}, got {got}"
            ));
        }
    }
    let mut consumed = 0u64;
    for c in &m.chunks {
        let start = consumed as usize;
        let end = start
            .checked_add(c.length as usize)
            .ok_or("chunk length overflow")?;
        if end > data.len() {
            return Err("data.bin is truncated (chunk out of range)".into());
        }
        let got = hex(&Sha256::digest(&data[start..end]));
        if got != c.sha256 {
            return Err(format!(
                "chunk at offset 0x{:X} failed hash verification",
                c.offset
            ));
        }
        consumed += c.length;
    }
    if consumed as usize != data.len() {
        return Err(format!(
            "data.bin has {} trailing bytes not covered by chunks",
            data.len() - consumed as usize
        ));
    }
    let mut out = if m.base_sha256.is_some() {
        let base = base.unwrap();
        if base.len() as u64 != m.size && base.len() as u64 > m.size {
            return Err("base image is larger than the manifest size".into());
        }
        let mut buf = base.to_vec();
        buf.resize(m.size as usize, 0);
        buf
    } else {
        vec![0u8; m.size as usize]
    };
    let mut cursor = 0usize;
    for c in &m.chunks {
        let end = cursor + c.length as usize;
        let dst = c.offset as usize;
        let dst_end = dst + c.length as usize;
        if dst_end as u64 > m.size {
            return Err("chunk extends beyond image size".into());
        }
        out[dst..dst_end].copy_from_slice(&data[cursor..end]);
        cursor = end;
    }
    let got = hex(&Sha256::digest(&out));
    if got != m.sha256 {
        return Err(format!(
            "reconstructed image hash mismatch: expected {}, got {got}",
            m.sha256
        ));
    }
    Ok(out)
}

fn opt(args: &[String], key: &str) -> Option<String> {
    let eq = format!("{key}=");
    let mut i = 0;
    while i < args.len() {
        if args[i] == key {
            return args.get(i + 1).cloned();
        }
        if let Some(v) = args[i].strip_prefix(&eq) {
            return Some(v.to_string());
        }
        i += 1;
    }
    None
}

fn positionals(args: &[String]) -> Vec<String> {
    let value_keys = ["--out", "--base", "--block-size", "--format"];
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some((k, _)) = a.split_once('=')
            && value_keys.contains(&k)
        {
            i += 1;
            continue;
        }
        if value_keys.contains(&a.as_str()) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    out
}

fn usage() -> &'static str {
    "Usage:\n  snapshot create <image> --out <bundle-dir> [--base <old-image>] [--block-size N]\n  snapshot verify <bundle-dir> [--base <old-image>]\n  snapshot restore <bundle-dir> --out <image> [--base <old-image>]\n  snapshot info <bundle-dir>"
}

/// Command entry point (offline).
pub fn cmd_snapshot(args: &[String], root_format: OutputFormat) -> Result<(), String> {
    let fmt = OutputFormat::resolve_local(args, root_format)?;
    let pos = positionals(args);
    let sub = pos.first().map(|s| s.as_str()).unwrap_or("");
    match sub {
        "create" => create(args, &pos, fmt),
        "verify" => verify(args, &pos, fmt),
        "restore" => restore(args, &pos, fmt),
        "info" => info(args, &pos, fmt),
        _ => Err(usage().to_string()),
    }
}

fn create(args: &[String], pos: &[String], fmt: OutputFormat) -> Result<(), String> {
    let image_path = pos.get(1).ok_or("snapshot create: missing <image>")?;
    let out_dir =
        std::path::PathBuf::from(opt(args, "--out").ok_or("snapshot create: missing --out")?);
    let block_size = match opt(args, "--block-size") {
        Some(v) => v.parse::<u64>().map_err(|_| "snapshot: bad --block-size")?,
        None => 64 * 1024,
    };
    let image = std::fs::read(image_path).map_err(|e| format!("read {image_path}: {e}"))?;
    let base = match opt(args, "--base") {
        Some(p) => Some(std::fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
        None => None,
    };
    let base_sha = base.as_ref().map(|b| hex(&Sha256::digest(b)));
    let mut chunks = Vec::new();
    let mut data = Vec::new();
    let use_base = base
        .as_ref()
        .map(|b| b.len() as u64 <= image.len() as u64)
        .unwrap_or(false);
    if use_base {
        let base = base.as_ref().unwrap();
        let (spans, _) = diff_spans(base, &image, block_size as usize);
        for sp in spans {
            if sp.offset == u64::MAX {
                return Err("span overflow".into());
            }
            let slice = &image[sp.offset as usize..(sp.offset + sp.length) as usize];
            chunks.push(Chunk {
                offset: sp.offset,
                length: sp.length,
                sha256: hex(&Sha256::digest(slice)),
            });
            data.extend_from_slice(slice);
        }
    } else {
        let start = 0u64;
        chunks.push(Chunk {
            offset: start,
            length: image.len() as u64,
            sha256: hex(&Sha256::digest(&image)),
        });
        data.extend_from_slice(&image);
    }
    let manifest = Manifest {
        name: Path::new(image_path)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "image".into()),
        size: image.len() as u64,
        sha256: hex(&Sha256::digest(&image)),
        block_size,
        base_sha256: if use_base { base_sha.clone() } else { None },
        chunks,
    };
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("create {}: {e}", out_dir.display()))?;
    std::fs::write(manifest_path(&out_dir), render_manifest(&manifest))
        .map_err(|e| e.to_string())?;
    std::fs::write(
        out_dir.join("manifest.json"),
        format!("{}\n", render_manifest_json(&manifest)),
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("data.bin"), &data).map_err(|e| e.to_string())?;

    let fields = vec![
        (
            "bundle".to_string(),
            Json::s(out_dir.to_string_lossy().to_string()),
        ),
        ("name".to_string(), Json::s(manifest.name.clone())),
        ("size".to_string(), Json::n(manifest.size)),
        ("sha256".to_string(), Json::s(manifest.sha256.clone())),
        ("chunks".to_string(), Json::n(manifest.chunks.len())),
        ("delta".to_string(), Json::b(manifest.base_sha256.is_some())),
        ("stored_bytes".to_string(), Json::n(data.len())),
    ];
    let text = format!(
        "[snapshot] created {} ({} chunk(s), {} stored byte(s), sha256={})\n",
        out_dir.display(),
        manifest.chunks.len(),
        data.len(),
        manifest.sha256
    );
    emit::data(
        &Envelope::ok("snapshot-create").data("snapshot", Json::raw(json_object(&fields))),
        fmt,
        &text,
    );
    Ok(())
}

fn load_base(args: &[String]) -> Result<Option<Vec<u8>>, String> {
    match opt(args, "--base") {
        Some(p) => Ok(Some(
            std::fs::read(&p).map_err(|e| format!("read {p}: {e}"))?,
        )),
        None => Ok(None),
    }
}

fn verify(args: &[String], pos: &[String], fmt: OutputFormat) -> Result<(), String> {
    let dir = pos.get(1).ok_or("snapshot verify: missing <bundle-dir>")?;
    let (m, data) = load_bundle(Path::new(dir))?;
    let base = load_base(args)?;
    let image = reconstruct(&m, &data, base.as_deref())?;
    let fields = vec![
        ("bundle".to_string(), Json::s(dir.clone())),
        ("valid".to_string(), Json::b(true)),
        ("size".to_string(), Json::n(m.size)),
        ("sha256".to_string(), Json::s(m.sha256.clone())),
        ("chunks".to_string(), Json::n(m.chunks.len())),
        ("image_bytes".to_string(), Json::n(image.len())),
    ];
    let text = format!(
        "[snapshot] OK: {dir} verified ({} chunk(s), {} bytes, sha256={})\n",
        m.chunks.len(),
        m.size,
        m.sha256
    );
    emit::data(
        &Envelope::ok("snapshot-verify").data("snapshot", Json::raw(json_object(&fields))),
        fmt,
        &text,
    );
    Ok(())
}

fn restore(args: &[String], pos: &[String], fmt: OutputFormat) -> Result<(), String> {
    let dir = pos.get(1).ok_or("snapshot restore: missing <bundle-dir>")?;
    let out_path = opt(args, "--out").ok_or("snapshot restore: missing --out <image>")?;
    let (m, data) = load_bundle(Path::new(dir))?;
    let base = load_base(args)?;
    let image = reconstruct(&m, &data, base.as_deref())?;
    std::fs::write(&out_path, &image).map_err(|e| format!("write {out_path}: {e}"))?;
    let fields = vec![
        ("bundle".to_string(), Json::s(dir.clone())),
        ("output".to_string(), Json::s(out_path.clone())),
        ("size".to_string(), Json::n(image.len())),
        ("sha256".to_string(), Json::s(m.sha256.clone())),
        ("verified".to_string(), Json::b(true)),
    ];
    let text = format!(
        "[snapshot] restored {} -> {} ({} bytes, verified)\n",
        dir,
        out_path,
        image.len()
    );
    emit::data(
        &Envelope::ok("snapshot-restore").data("snapshot", Json::raw(json_object(&fields))),
        fmt,
        &text,
    );
    Ok(())
}

fn info(args: &[String], pos: &[String], fmt: OutputFormat) -> Result<(), String> {
    let dir = pos.get(1).ok_or("snapshot info: missing <bundle-dir>")?;
    let (m, data) = load_bundle(Path::new(dir))?;
    let _ = args;
    let obj = render_manifest_json(&m);
    let text = format!(
        "name={} size={} sha256={} block_size={} base={} chunks={} stored_bytes={}\n",
        m.name,
        m.size,
        m.sha256,
        m.block_size,
        m.base_sha256.as_deref().unwrap_or("none"),
        m.chunks.len(),
        data.len()
    );
    emit::data(
        &Envelope::ok("snapshot-info").data("snapshot", Json::raw(obj)),
        fmt,
        &text,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_round_trip() {
        let m = Manifest {
            name: "boot.img".into(),
            size: 4096,
            sha256: "ab".repeat(32),
            block_size: 512,
            base_sha256: Some("cd".repeat(32)),
            chunks: vec![Chunk {
                offset: 512,
                length: 512,
                sha256: "ef".repeat(32),
            }],
        };
        let text = render_manifest(&m);
        let back = parse_manifest(&text).unwrap();
        assert_eq!(back.name, m.name);
        assert_eq!(back.size, m.size);
        assert_eq!(back.base_sha256, m.base_sha256);
        assert_eq!(back.chunks.len(), 1);
        assert_eq!(back.chunks[0].offset, 512);
        assert!(parse_manifest("BAD\n").is_err());
    }

    #[test]
    fn delta_bundle_restore_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("mtk_snap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        let new_path = dir.join("new.img");
        let bundle = dir.join("bundle");
        let restored = dir.join("restored.img");
        let old: Vec<u8> = (0..4096).map(|i| (i % 97) as u8).collect();
        let mut new = old.clone();
        new[1024..1536].fill(0x5A);
        std::fs::write(&base_path, &old).unwrap();
        std::fs::write(&new_path, &new).unwrap();
        let args: Vec<String> = vec![
            "create".into(),
            new_path.to_string_lossy().to_string(),
            "--out".into(),
            bundle.to_string_lossy().to_string(),
            "--base".into(),
            base_path.to_string_lossy().to_string(),
            "--block-size".into(),
            "512".into(),
        ];
        create(&args, &positionals(&args), OutputFormat::Text).unwrap();
        let (m, data) = load_bundle(&bundle).unwrap();
        assert_eq!(m.chunks.len(), 1);
        assert_eq!(data.len(), 512);
        // verify + restore
        let vargs = vec![
            "verify".into(),
            bundle.to_string_lossy().to_string(),
            "--base".into(),
            base_path.to_string_lossy().to_string(),
        ];
        verify(&vargs, &positionals(&vargs), OutputFormat::Text).unwrap();
        let rargs = vec![
            "restore".into(),
            bundle.to_string_lossy().to_string(),
            "--base".into(),
            base_path.to_string_lossy().to_string(),
            "--out".into(),
            restored.to_string_lossy().to_string(),
        ];
        restore(&rargs, &positionals(&rargs), OutputFormat::Text).unwrap();
        assert_eq!(std::fs::read(&restored).unwrap(), new);

        // Tampered data must fail verification.
        let mut bad = data.clone();
        bad[0] ^= 1;
        assert!(reconstruct(&m, &bad, Some(&old)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
