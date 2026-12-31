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
//! image are SHA-256 verified. All paths stream in fixed-size buffers so
//! multi-GB partitions do not need to fit in memory.

use crate::crypto::hash::Sha256;
use crate::output::{Envelope, Json, OutputFormat, emit, json_object};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

mod manifest;

#[cfg(test)]
use manifest::parse_manifest;
use manifest::{
    Chunk, Manifest, hex, load_manifest, manifest_path, render_manifest, render_manifest_json,
};

mod stream;

#[cfg(test)]
use stream::verify_data_chunks;
use stream::{reconstruct_to_file, sha_bytes, sha_file};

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
    let bs = crate::planning::twin::validate_block_size(block_size)?;

    let mut new_file =
        std::fs::File::open(image_path).map_err(|e| format!("read {image_path}: {e}"))?;
    let new_len = new_file
        .metadata()
        .map_err(|e| format!("stat {image_path}: {e}"))?
        .len();
    let base_path = opt(args, "--base");
    let base_len = match &base_path {
        Some(p) => std::fs::metadata(p).map(|m| m.len()).unwrap_or(0),
        None => 0,
    };
    let use_base = base_path.is_some()
        && std::path::Path::new(base_path.as_deref().unwrap()).exists()
        && base_len <= new_len;
    let mut base_file = if use_base {
        Some(
            std::fs::File::open(base_path.as_deref().unwrap())
                .map_err(|e| format!("read base: {e}"))?,
        )
    } else {
        None
    };

    std::fs::create_dir_all(&out_dir).map_err(|e| format!("create {}: {e}", out_dir.display()))?;
    let data_tmp = out_dir.join("data.bin.part");
    let mut data_out =
        std::fs::File::create(&data_tmp).map_err(|e| format!("create data.bin: {e}"))?;
    let progress = crate::progress::ProgressBar::new(new_len);
    progress.set_message(format!("snapshot create {image_path}"));
    let mut chunks: Vec<Chunk> = Vec::new();
    let mut stored = 0u64;
    let mut overall = Sha256::new();
    let mut new_buf = vec![0u8; bs];
    let mut old_buf = vec![0u8; bs];

    if use_base {
        let mut offset = 0u64;
        while offset < new_len {
            let want = ((new_len - offset) as usize).min(bs);
            new_file
                .read_exact(&mut new_buf[..want])
                .map_err(|e| format!("read {image_path}: {e}"))?;
            overall.update(&new_buf[..want]);
            let mut same = false;
            if offset < base_len {
                let old_want = ((base_len - offset) as usize).min(bs);
                let f = base_file.as_mut().unwrap();
                f.seek(SeekFrom::Start(offset))
                    .map_err(|e| format!("seek base: {e}"))?;
                f.read_exact(&mut old_buf[..old_want])
                    .map_err(|e| format!("read base: {e}"))?;
                same = old_want == want && old_buf[..want] == new_buf[..want];
            }
            if !same {
                let slice = &new_buf[..want];
                data_out
                    .write_all(slice)
                    .map_err(|e| format!("write data.bin: {e}"))?;
                chunks.push(Chunk {
                    offset,
                    length: want as u64,
                    sha256: sha_bytes(slice),
                });
                stored += want as u64;
            }
            progress.set_position(offset + want as u64);
            offset += want as u64;
        }
    } else {
        // Full snapshot: store the image as one contiguous stream.
        let mut hasher = Sha256::new();
        loop {
            let n = new_file
                .read(&mut new_buf)
                .map_err(|e| format!("read {image_path}: {e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&new_buf[..n]);
            overall.update(&new_buf[..n]);
            data_out
                .write_all(&new_buf[..n])
                .map_err(|e| format!("write data.bin: {e}"))?;
            stored += n as u64;
            progress.set_position(stored);
        }
        chunks.push(Chunk {
            offset: 0,
            length: new_len,
            sha256: hex(&hasher.finalize()),
        });
    }
    progress.finish_with_message(format!("snapshot stored {stored} byte(s)"));
    data_out.flush().map_err(|e| e.to_string())?;
    drop(data_out);
    drop(new_file);
    let data_path = out_dir.join("data.bin");
    std::fs::rename(&data_tmp, &data_path).map_err(|e| format!("commit data.bin: {e}"))?;

    let base_sha = if use_base {
        Some(sha_file(Path::new(base_path.as_deref().unwrap()))?)
    } else {
        None
    };
    let manifest = Manifest {
        name: Path::new(image_path)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "image".into()),
        size: new_len,
        sha256: hex(&overall.finalize()),
        block_size,
        base_sha256: base_sha.clone(),
        chunks,
    };
    std::fs::write(manifest_path(&out_dir), render_manifest(&manifest))
        .map_err(|e| e.to_string())?;
    std::fs::write(
        out_dir.join("manifest.json"),
        format!("{}\n", render_manifest_json(&manifest)),
    )
    .map_err(|e| e.to_string())?;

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
        ("stored_bytes".to_string(), Json::n(stored)),
    ];
    let text = format!(
        "[snapshot] created {} ({} chunk(s), {} stored byte(s), sha256={})\n",
        out_dir.display(),
        manifest.chunks.len(),
        stored,
        manifest.sha256
    );
    emit::data(
        &Envelope::ok("snapshot-create").data("snapshot", Json::raw(json_object(&fields))),
        fmt,
        &text,
    );
    Ok(())
}

fn load_base(args: &[String]) -> Option<std::path::PathBuf> {
    opt(args, "--base").map(std::path::PathBuf::from)
}

fn temp_output(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "mtk_snapshot_{tag}_{}_{}.bin",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ))
}

fn verify(args: &[String], pos: &[String], fmt: OutputFormat) -> Result<(), String> {
    let dir = pos.get(1).ok_or("snapshot verify: missing <bundle-dir>")?;
    let m = load_manifest(Path::new(dir))?;
    let stored = std::fs::metadata(Path::new(dir).join("data.bin"))
        .map(|m| m.len())
        .unwrap_or(0);
    let base = load_base(args);
    let tmp = temp_output("verify");
    let res = reconstruct_to_file(&m, Path::new(dir), base.as_deref(), &tmp);
    let _ = std::fs::remove_file(&tmp);
    res?;
    let fields = vec![
        ("bundle".to_string(), Json::s(dir.clone())),
        ("valid".to_string(), Json::b(true)),
        ("size".to_string(), Json::n(m.size)),
        ("sha256".to_string(), Json::s(m.sha256.clone())),
        ("chunks".to_string(), Json::n(m.chunks.len())),
        ("stored_bytes".to_string(), Json::n(stored)),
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
    let m = load_manifest(Path::new(dir))?;
    let base = load_base(args);
    reconstruct_to_file(&m, Path::new(dir), base.as_deref(), Path::new(&out_path))?;
    let fields = vec![
        ("bundle".to_string(), Json::s(dir.clone())),
        ("output".to_string(), Json::s(out_path.clone())),
        ("size".to_string(), Json::n(m.size)),
        ("sha256".to_string(), Json::s(m.sha256.clone())),
        ("verified".to_string(), Json::b(true)),
    ];
    let text = format!(
        "[snapshot] restored {} -> {} ({} bytes, verified)\n",
        dir, out_path, m.size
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
    let m = load_manifest(Path::new(dir))?;
    let stored = std::fs::metadata(Path::new(dir).join("data.bin"))
        .map(|m| m.len())
        .unwrap_or(0);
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
        stored
    );
    emit::data(
        &Envelope::ok("snapshot-info").data("snapshot", Json::raw(obj)),
        fmt,
        &text,
    );
    Ok(())
}

#[cfg(test)]
mod tests;
