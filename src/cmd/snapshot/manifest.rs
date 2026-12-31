//! Snapshot manifest format (MTKSNAP1 text + JSON mirror) and bundle I/O.

use crate::output::{Json, json_object};
use std::fmt::Write as _;
use std::path::Path;

const MAGIC: &str = "MTKSNAP1";

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub(crate) struct Chunk {
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
}

pub(crate) struct Manifest {
    pub name: String,
    pub size: u64,
    pub sha256: String,
    pub block_size: u64,
    pub base_sha256: Option<String>,
    pub chunks: Vec<Chunk>,
}

pub(crate) fn render_manifest(m: &Manifest) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "{MAGIC}");
    let _ = writeln!(s, "name={}", m.name.replace(['\r', '\n'], " "));
    let _ = writeln!(s, "size={}", m.size);
    let _ = writeln!(s, "sha256={}", m.sha256);
    let _ = writeln!(s, "block_size={}", m.block_size);
    let _ = writeln!(
        s,
        "base_sha256={}",
        m.base_sha256.as_deref().unwrap_or("none")
    );
    let _ = writeln!(s, "chunks={}", m.chunks.len());
    for c in &m.chunks {
        let _ = writeln!(s, "chunk={},{},{}", c.offset, c.length, c.sha256);
    }
    s
}

pub(crate) fn parse_manifest(text: &str) -> Result<Manifest, String> {
    let mut lines = text.lines();
    let first = lines.next().ok_or("empty manifest")?;
    if first.trim() != MAGIC {
        return Err(format!("bad manifest magic: expected {MAGIC}"));
    }
    let mut name = None;
    let mut size = None;
    let mut sha256 = None;
    let mut block_size = 65536u64;
    let mut base_sha256: Option<String> = None;
    let mut decl_chunks = None;
    let mut chunks = Vec::new();
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or("manifest: expected key=value")?;
        match k {
            "name" => name = Some(v.to_string()),
            "size" => size = Some(v.parse::<u64>().map_err(|_| "manifest: bad size")?),
            "sha256" => sha256 = Some(v.to_string()),
            "block_size" => {
                block_size = v.parse::<u64>().map_err(|_| "manifest: bad block_size")?
            }
            "base_sha256" => {
                base_sha256 = if v == "none" {
                    None
                } else {
                    Some(v.to_string())
                }
            }
            "chunks" => decl_chunks = Some(v.parse::<usize>().map_err(|_| "manifest: bad chunks")?),
            "chunk" => {
                let mut it = v.split(',');
                let offset = it
                    .next()
                    .and_then(|x| x.parse::<u64>().ok())
                    .ok_or("manifest: bad chunk offset")?;
                let length = it
                    .next()
                    .and_then(|x| x.parse::<u64>().ok())
                    .ok_or("manifest: bad chunk length")?;
                let sha256 = it.next().ok_or("manifest: missing chunk sha")?.to_string();
                chunks.push(Chunk {
                    offset,
                    length,
                    sha256,
                });
            }
            _ => {}
        }
    }
    if let Some(n) = decl_chunks
        && n != chunks.len()
    {
        return Err(format!(
            "manifest: declared {n} chunks but listed {}",
            chunks.len()
        ));
    }
    Ok(Manifest {
        name: name.ok_or("manifest: missing name")?,
        size: size.ok_or("manifest: missing size")?,
        sha256: sha256.ok_or("manifest: missing sha256")?,
        block_size,
        base_sha256,
        chunks,
    })
}

pub(crate) fn render_manifest_json(m: &Manifest) -> String {
    let chunks: Vec<String> = m
        .chunks
        .iter()
        .map(|c| {
            format!(
                "{{\"offset\":{},\"length\":{},\"sha256\":\"{}\"}}",
                c.offset, c.length, c.sha256
            )
        })
        .collect();
    let fields = vec![
        ("name".to_string(), Json::s(m.name.clone())),
        ("size".to_string(), Json::n(m.size)),
        ("sha256".to_string(), Json::s(m.sha256.clone())),
        ("block_size".to_string(), Json::n(m.block_size)),
        (
            "base_sha256".to_string(),
            Json::s(m.base_sha256.clone().unwrap_or_default()),
        ),
        (
            "chunks".to_string(),
            Json::raw(format!("[{}]", chunks.join(","))),
        ),
    ];
    json_object(&fields)
}

pub(crate) fn manifest_path(dir: &Path) -> std::path::PathBuf {
    dir.join("manifest.mtk")
}

/// Load only the manifest (never reads `data.bin` into memory).
pub(crate) fn load_manifest(dir: &Path) -> Result<Manifest, String> {
    let text = std::fs::read_to_string(manifest_path(dir))
        .map_err(|e| format!("read manifest in {}: {e}", dir.display()))?;
    parse_manifest(&text)
}

#[cfg(test)]
pub(crate) fn load_bundle(dir: &Path) -> Result<(Manifest, Vec<u8>), String> {
    let text = std::fs::read_to_string(manifest_path(dir))
        .map_err(|e| format!("read manifest in {}: {e}", dir.display()))?;
    let m = parse_manifest(&text)?;
    let data = std::fs::read(dir.join("data.bin")).map_err(|e| format!("read data.bin: {e}"))?;
    Ok((m, data))
}
