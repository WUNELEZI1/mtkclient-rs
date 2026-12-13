//! `diff` — offline differential-flash index tooling (no device connection).
//!
//! Subcommands (all read local files only):
//! - `build <image> -o <index> [--block-size N]` — build a block index from an image;
//! - `build-bmap <image> <bmap.xml> -o <index>` — build a sparse index from a bmap file;
//! - `check <index> <baseline>` — verify an index still matches the on-device baseline;
//! - `plan <index> <baseline> <target>` — print byte spans that must be written;
//! - `dump-spans <index>` — print valid-block byte spans for an incremental dump.
//!
//! The actual write path stays full-write by default. These spans are consumed
//! by the planner/ops layer when a caller opts into `--diff`; this command makes
//! the whole thing inspectable and testable without hardware.

use crate::planning::diff::{BlockIndex, diff_against, parse_bmap_block_size, parse_bmap_ranges};

const DEFAULT_BLOCK_SIZE: u64 = 1024 * 1024; // 1 MiB

/// Command entry point. `args` e.g. `["build", "boot.img", "-o", "boot.idx"]`.
pub fn cmd_diff(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err(usage());
    }
    let rest = &args[1..];
    match args[0].as_str() {
        "build" => build(rest),
        "build-bmap" => build_bmap(rest),
        "check" => check(rest),
        "plan" => plan(rest),
        "dump-spans" => dump_spans(rest),
        _ => Err(usage()),
    }
}

fn build(args: &[String]) -> Result<(), String> {
    let image = args.first().ok_or_else(usage)?;
    let out = opt_value(args, "-o").ok_or("diff build: missing -o <index>")?;
    let block_size = opt_value(args, "--block-size")
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| "invalid --block-size".to_string())
        })
        .transpose()?
        .unwrap_or(DEFAULT_BLOCK_SIZE);
    let data = std::fs::read(image).map_err(|e| format!("read {}: {}", image, e))?;
    let idx = BlockIndex::build_full(&data, block_size)?;
    std::fs::write(out, idx.to_bytes()).map_err(|e| format!("write {}: {}", out, e))?;
    println!(
        "[diff] built index: {} blocks @ {} bytes/block, image size {} CRC {:08X} -> {}",
        idx.valid_blocks(),
        idx.block_size,
        idx.fingerprint.size,
        idx.fingerprint.crc,
        out
    );
    Ok(())
}

fn build_bmap(args: &[String]) -> Result<(), String> {
    let image = args.first().ok_or_else(usage)?;
    let bmap_path = args.get(1).ok_or("diff build-bmap: missing <bmap.xml>")?;
    let out = opt_value(args, "-o").ok_or("diff build-bmap: missing -o <index>")?;
    let data = std::fs::read(image).map_err(|e| format!("read {}: {}", image, e))?;
    let xml =
        std::fs::read_to_string(bmap_path).map_err(|e| format!("read {}: {}", bmap_path, e))?;
    let block_size =
        parse_bmap_block_size(&xml).ok_or("diff build-bmap: <BlockSize> missing or invalid")?;
    let ranges = parse_bmap_ranges(&xml, block_size);
    if ranges.is_empty() {
        return Err("diff build-bmap: no <BlockRange> entries found".to_string());
    }
    let idx = BlockIndex::from_ranges(&data, block_size, &ranges)?;
    std::fs::write(out, idx.to_bytes()).map_err(|e| format!("write {}: {}", out, e))?;
    println!(
        "[diff] built bmap index: {} valid block(s) @ {} bytes/block from {} range(s), image size {} -> {}",
        idx.valid_blocks(),
        idx.block_size,
        ranges.len(),
        idx.fingerprint.size,
        out
    );
    Ok(())
}

fn check(args: &[String]) -> Result<(), String> {
    let index = args.first().ok_or_else(usage)?;
    let baseline = args.get(1).ok_or("diff check: missing <baseline>")?;
    let idx = load_index(index)?;
    let data = std::fs::read(baseline).map_err(|e| format!("read {}: {}", baseline, e))?;
    match idx.verify(&data) {
        Ok(()) => {
            println!(
                "[diff] OK: index matches baseline ({} blocks @ {} bytes)",
                idx.valid_blocks(),
                idx.block_size
            );
            Ok(())
        }
        Err(e) => Err(format!("index is STALE for {}: {}", baseline, e)),
    }
}

fn plan(args: &[String]) -> Result<(), String> {
    let index = args.first().ok_or_else(usage)?;
    let baseline = args.get(1).ok_or("diff plan: missing <baseline>")?;
    let target = args.get(2).ok_or("diff plan: missing <target>")?;
    let idx = load_index(index)?;
    let base = std::fs::read(baseline).map_err(|e| format!("read {}: {}", baseline, e))?;
    let tgt = std::fs::read(target).map_err(|e| format!("read {}: {}", target, e))?;
    let result = diff_against(&idx, &base, &tgt)?;
    println!(
        "[diff] plan: {} write span(s), skip {:.1}% of blocks",
        result.write_spans.len(),
        result.skip_ratio() * 100.0
    );
    for span in &result.write_spans {
        println!("  write offset=0x{:X} length={}", span.offset, span.length);
    }
    if result.write_spans.is_empty() {
        println!("  (no changes — a full write is unnecessary)");
    }
    Ok(())
}

fn dump_spans(args: &[String]) -> Result<(), String> {
    let index = args.first().ok_or_else(usage)?;
    let idx = load_index(index)?;
    let spans = idx.dump_spans();
    let total: u64 = spans.iter().map(|s| s.length).sum();
    println!(
        "[diff] dump-spans: {} span(s), total {} bytes of {} indexed",
        spans.len(),
        total,
        idx.fingerprint.size
    );
    for span in &spans {
        println!("  dump offset=0x{:X} length={}", span.offset, span.length);
    }
    Ok(())
}

fn load_index(path: &str) -> Result<BlockIndex, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {}", path, e))?;
    BlockIndex::from_bytes(&bytes)
}

fn opt_value<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == key)?;
    args.get(i + 1).map(String::as_str)
}

fn usage() -> String {
    "Usage: diff build <image> -o <index> [--block-size N]\n       diff build-bmap <image> <bmap.xml> -o <index>\n       diff check <index> <baseline>\n       diff plan <index> <baseline> <target>\n       diff dump-spans <index>"
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_lists_all_subcommands() {
        let u = usage();
        assert!(u.contains("build"));
        assert!(u.contains("check"));
        assert!(u.contains("plan"));
        assert!(u.contains("dump-spans"));
    }

    #[test]
    fn unknown_subcommand_rejected() {
        assert!(cmd_diff(&["nonsense".to_string()]).is_err());
        assert!(cmd_diff(&[]).is_err());
    }

    #[test]
    fn build_check_plan_roundtrip_on_disk() {
        let dir = std::env::temp_dir().join(format!(
            "mtk_diff_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let base = dir.join("base.bin");
        let target = dir.join("target.bin");
        let index = dir.join("base.idx");
        let mut data = vec![0u8; 4096];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        std::fs::write(&base, &data).unwrap();
        let mut tgt = data.clone();
        tgt[1024..2048].fill(0xFF);
        std::fs::write(&target, &tgt).unwrap();

        let bs = "1024".to_string();
        cmd_diff(&[
            "build".into(),
            base.to_string_lossy().into_owned(),
            "-o".into(),
            index.to_string_lossy().into_owned(),
            "--block-size".into(),
            bs,
        ])
        .unwrap();
        cmd_diff(&[
            "check".into(),
            index.to_string_lossy().into_owned(),
            base.to_string_lossy().into_owned(),
        ])
        .unwrap();
        cmd_diff(&[
            "plan".into(),
            index.to_string_lossy().into_owned(),
            base.to_string_lossy().into_owned(),
            target.to_string_lossy().into_owned(),
        ])
        .unwrap();
        cmd_diff(&["dump-spans".into(), index.to_string_lossy().into_owned()]).unwrap();

        // Stale baseline must be refused.
        let mut drifted = data.clone();
        drifted[0] ^= 0xFF;
        let drift_path = dir.join("drift.bin");
        std::fs::write(&drift_path, &drifted).unwrap();
        assert!(
            cmd_diff(&[
                "check".into(),
                index.to_string_lossy().into_owned(),
                drift_path.to_string_lossy().into_owned(),
            ])
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_bmap_index() {
        let dir = std::env::temp_dir().join(format!(
            "mtk_diff_bmap_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("img.bin");
        let bmap = dir.join("img.bmap");
        let index = dir.join("img.idx");
        std::fs::write(&img, vec![0u8; 4096]).unwrap();
        std::fs::write(
            &bmap,
            "<bmap><BlockSize>1024</BlockSize><Map><BlockRange start=\"0\" end=\"2\"/></Map></bmap>",
        )
        .unwrap();
        cmd_diff(&[
            "build-bmap".into(),
            img.to_string_lossy().into_owned(),
            bmap.to_string_lossy().into_owned(),
            "-o".into(),
            index.to_string_lossy().into_owned(),
        ])
        .unwrap();
        let bytes = std::fs::read(&index).unwrap();
        let idx = BlockIndex::from_bytes(&bytes).unwrap();
        assert_eq!(idx.valid_blocks(), 2);
        assert_eq!(idx.block_size, 1024);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
