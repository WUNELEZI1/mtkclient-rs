//! Offline performance harness (ignored by default).
//!
//! Run with `cargo test --release --test bench -- --ignored --nocapture` to
//! track throughput of streaming diff / JSON parsing / CRC across releases.
//! Uses temporary files only; no real device access.

use std::io::Write;
use std::path::Path;
use std::time::Instant;

fn write_synthetic(path: &Path, len: usize, seed: u8) {
    let mut f = std::fs::File::create(path).unwrap();
    let buf: Vec<u8> = (0..len.min(1 << 20))
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect();
    let mut left = len;
    while left > 0 {
        let take = left.min(buf.len());
        f.write_all(&buf[..take]).unwrap();
        left -= take;
    }
}

#[test]
#[ignore = "performance harness; run explicitly with --ignored"]
fn bench_twin_streaming_diff() {
    let dir = std::env::temp_dir().join(format!("mtk_bench_twin_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let len = 16 * 1024 * 1024;
    let base = dir.join("base.img");
    let new = dir.join("new.img");
    write_synthetic(&base, len, 7);
    write_synthetic(&new, len, 7);
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(&new).unwrap();
        f.write_all(&[0x5A; 4096]).unwrap();
    }
    let t = Instant::now();
    let diff = mtkclient_rs::twin_diff_files(Some(&base), &new, 64 * 1024).unwrap();
    let mb = len as f64 / (1024.0 * 1024.0);
    let secs = t.elapsed().as_secs_f64();
    println!(
        "twin diff: {mb:.1} MiB in {secs:.3}s = {:.1} MiB/s ({} changed bytes, {} spans)",
        mb / secs,
        diff.changed_bytes,
        diff.spans.len()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "performance harness; run explicitly with --ignored"]
fn bench_jsonparse_strict() {
    let line =
        r#"{"schema_version":1,"command":"w","status":"ok","data":{"bytes":4096,"name":"boot_a"}}"#;
    let t = Instant::now();
    let mut ok = 0usize;
    for _ in 0..50_000 {
        if mtkclient_rs::parse_json(line).is_ok() {
            ok += 1;
        }
    }
    let secs = t.elapsed().as_secs_f64();
    println!(
        "jsonparse: {ok} strict envelopes in {secs:.3}s = {:.0} parses/s",
        ok as f64 / secs
    );
}

#[test]
#[ignore = "performance harness; run explicitly with --ignored"]
fn bench_cpu_block_crc() {
    let data: Vec<u8> = (0..(8 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
    let t = Instant::now();
    let crc = mtkclient_rs::crc32(&data);
    let secs = t.elapsed().as_secs_f64();
    println!(
        "crc32: {} MiB in {secs:.3}s = {:.1} MiB/s (crc={crc:08x})",
        data.len() / (1024 * 1024),
        (data.len() as f64 / (1024.0 * 1024.0)) / secs
    );
}
