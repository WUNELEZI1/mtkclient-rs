//! `preflight` — offline pre-flash health check report (no device connection).
//!
//! Usage:
//! ```text
//!   preflight <image> [--extcsd <bin>] [--part-size N] [--offset N] [--block-size N] [--force]
//! ```
//!
//! Reads only local files. `--extcsd <bin>` supplies a 512-byte EXT_CSD dump
//! (from a prior real-device read) to decode real health bytes; without it the
//! health stays `Unknown` — explicitly **not** "healthy". The real EXT_CSD read
//! channel is not wired yet (see `session::real`), so this command is the
//! offline/simulation face of the framework. It never writes to a device.

use crate::core::flash_health::FlashHealth;
use crate::core::imgcheck::check_header;
use crate::core::preflight::{PreflightInput, preflight};
use std::io::Read;

/// Command entry point.
pub fn cmd_preflight(args: &[String]) -> Result<(), String> {
    let image = args.first().ok_or_else(usage)?;
    if !args.iter().all(|a| !a.starts_with('-') || is_known_flag(a)) {
        return Err(usage());
    }
    // Only the header prefix is needed for classification; never load a
    // multi-GB image just to inspect its first bytes.
    const HEADER_SAMPLE: u64 = 1024 * 1024;
    let mut file = std::fs::File::open(image).map_err(|e| format!("open {}: {}", image, e))?;
    let image_size = file
        .metadata()
        .map_err(|e| format!("stat {}: {}", image, e))?
        .len();
    let mut data = Vec::with_capacity(image_size.min(HEADER_SAMPLE) as usize);
    std::io::Read::take(&mut file, HEADER_SAMPLE)
        .read_to_end(&mut data)
        .map_err(|e| format!("read {}: {}", image, e))?;
    let image_check = check_header(&data);

    let mut health = FlashHealth::default(); // Unknown unless a real dump is supplied
    if let Some(path) = opt_value(args, "--extcsd") {
        let ext = std::fs::read(path).map_err(|e| format!("read {}: {}", path, e))?;
        health = FlashHealth::from_ext_csd(&ext);
    }
    let part_size = opt_value(args, "--part-size")
        .map(parse_u64)
        .transpose()?
        .unwrap_or(0);
    let offset = opt_value(args, "--offset")
        .map(parse_u64)
        .transpose()?
        .unwrap_or(0);
    let block_size = opt_value(args, "--block-size")
        .map(parse_u64)
        .transpose()?
        .unwrap_or(512);

    let input = PreflightInput {
        health,
        image: Some(image_check),
        image_size,
        partition_size: part_size,
        write_offset: offset,
        block_size,
        force: args.iter().any(|a| a == "--force"),
    };
    let report = preflight(&input);
    print!("{}", report.render());
    Ok(())
}

fn is_known_flag(a: &str) -> bool {
    matches!(
        a,
        "--extcsd" | "--part-size" | "--offset" | "--block-size" | "--force"
    )
}

fn opt_value<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == key)?;
    args.get(i + 1).map(String::as_str)
}

fn parse_u64(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let hex = crate::util::strip_hex_prefix(s);
    if hex.len() < s.len() {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid number: {}", s))
    } else {
        s.parse::<u64>()
            .map_err(|_| format!("invalid number: {}", s))
    }
}

fn usage() -> String {
    "Usage: preflight <image> [--extcsd <bin>] [--part-size N] [--offset N] [--block-size N] [--force]"
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_and_flags() {
        assert!(usage().contains("preflight"));
        assert!(is_known_flag("--extcsd"));
        assert!(is_known_flag("--force"));
        assert!(!is_known_flag("--bogus"));
    }

    #[test]
    fn parse_u64_decimal_and_hex() {
        assert_eq!(parse_u64("4096"), Ok(4096));
        assert_eq!(parse_u64("0x1000"), Ok(4096));
        assert!(parse_u64("nope").is_err());
    }

    #[test]
    fn missing_image_rejected() {
        assert!(cmd_preflight(&[]).is_err());
    }

    #[test]
    fn preflight_on_real_file_unknown_health() {
        let dir = std::env::temp_dir().join(format!(
            "mtk_preflight_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("img.bin");
        // Android sparse magic so header check is OK.
        let mut data = vec![0u8; 64];
        data[..4].copy_from_slice(&0xED26_FF3Au32.to_le_bytes());
        std::fs::write(&img, &data).unwrap();
        let r = cmd_preflight(&[
            img.to_string_lossy().into_owned(),
            "--part-size".into(),
            "1024".into(),
        ]);
        assert!(r.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
