//! `imgcheck`: offline pre-flash image sanity check (no device connection).
//!
//! Answers "is this image what I think it is, and is its header intact?" before
//! a destructive write. It reads only a small header slice (plus an optional
//! streaming SHA-256) so multi-GB images are never loaded whole into memory.
//!
//! Usage:
//!   imgcheck `<file>...`            human-readable report
//!   imgcheck `<file>...` --json     machine-readable JSON report
//!   imgcheck `<file>...` --hash     include full-file SHA-256
//!
//! Absolute defense: an unrecognised magic is reported as `raw` (never guessed),
//! a corrupt header is a hard error, and a file over the size cap is rejected.

use std::io::Read as _;
use std::path::Path;

use crate::core::imgcheck::{ImageCheck, check_header};
use crate::crypto::hash::Sha256;

/// Default header bytes read per file (enough for ext4 @0x438 and GPT @LBA1).
const DEFAULT_HEADER_BYTES: usize = 64 * 1024;
/// Hard cap for header bytes requested via `--header-bytes`.
const MAX_HEADER_BYTES: usize = 1024 * 1024;
/// Hard cap for a single image file size (512 GiB).
const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024 * 1024;

/// One file's check result (pure data, used by both renderers).
#[derive(Debug, Clone)]
struct Report {
    path: String,
    size: u64,
    check: ImageCheck,
    sha256: Option<String>,
}

/// Parse `imgcheck` arguments. Returns (files, json, hash, header_bytes).
fn parse_args(args: &[String]) -> Result<(Vec<String>, bool, bool, usize), String> {
    let mut files = Vec::new();
    let mut json = false;
    let mut hash = false;
    let mut header_bytes = DEFAULT_HEADER_BYTES;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--hash" => hash = true,
            "--header-bytes" => {
                let v = args
                    .get(i + 1)
                    .ok_or("--header-bytes is missing a value")?
                    .parse::<usize>()
                    .map_err(|_| "--header-bytes must be a positive integer".to_string())?;
                if v == 0 || v > MAX_HEADER_BYTES {
                    return Err(format!("--header-bytes must be in 1..={MAX_HEADER_BYTES}"));
                }
                header_bytes = v;
                i += 1;
            }
            a if a.starts_with('-') => return Err(format!("Unknown option: {a}")),
            a => files.push(a.to_string()),
        }
        i += 1;
    }
    if files.is_empty() {
        return Err("Usage: imgcheck <file>... [--json] [--hash] [--header-bytes N]".into());
    }
    Ok((files, json, hash, header_bytes))
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("Failed to open {}: {}", path.display(), e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xF) as usize] as char);
    }
    s
}

fn check_file(path_str: &str, header_bytes: usize, hash: bool) -> Result<Report, String> {
    let path = Path::new(path_str);
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("Failed to read {} metadata: {}", path_str, e))?;
    if !meta.is_file() {
        return Err(format!("{path_str} is not a regular file"));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!(
            "{path_str} exceeds the {} byte limit; refusing to inspect",
            MAX_FILE_BYTES
        ));
    }

    let mut file =
        std::fs::File::open(path).map_err(|e| format!("Failed to open {}: {}", path_str, e))?;
    let want = header_bytes.min(meta.len() as usize);
    let mut header = vec![0u8; want];
    file.read_exact(&mut header)
        .map_err(|e| format!("Failed to read {} header: {}", path_str, e))?;

    let check = check_header(&header);
    let sha256 = if hash { Some(sha256_file(path)?) } else { None };
    Ok(Report {
        path: path_str.to_string(),
        size: meta.len(),
        check,
        sha256,
    })
}

/// Render a human-readable report. Pure function over the reports.
fn format_report(reports: &[Report]) -> String {
    let mut out = String::new();
    out.push_str("═══ image pre-check ═══\n");
    for r in reports {
        out.push_str(&format!("\nfile: {}\n", r.path));
        out.push_str(&format!("  size    : {} bytes\n", r.size));
        out.push_str(&format!("  type    : {}\n", r.check.kind.as_str()));
        out.push_str(&format!(
            "  header check : {}\n",
            render_header_status(&r.check)
        ));
        out.push_str(&format!("  details : {}\n", r.check.detail));
        if let Some(h) = &r.sha256 {
            out.push_str(&format!("  SHA256  : {h}\n"));
        }
    }
    out.push_str("\n-- verdict --\n");
    let bad: Vec<&Report> = reports
        .iter()
        .filter(|r| r.check.header_error.is_some())
        .collect();
    if bad.is_empty() {
        out.push_str("All image headers are well-formed (unrecognized ones are treated as raw; no guessing).\n");
    } else {
        out.push_str(&format!(
            "{} image(s) have abnormal headers; flashing is blocked:\n",
            bad.len()
        ));
        for r in bad {
            out.push_str(&format!(
                "  - {}: {}\n",
                r.path,
                r.check.header_error.as_deref().unwrap_or("")
            ));
        }
    }
    out
}

fn render_header_status(c: &ImageCheck) -> &'static str {
    match (&c.header_error, c.kind.has_checked_header()) {
        (Some(_), _) => "Error",
        (None, true) => "Normal",
        (None, false) => "No structure header",
    }
}

/// Minimal JSON escaping (no serde dependency).
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Render a machine-readable JSON report. Pure function over the reports.
fn format_json(reports: &[Report]) -> String {
    let mut out = String::from("[\n");
    for (i, r) in reports.iter().enumerate() {
        out.push_str("  {\n");
        out.push_str(&format!("    \"path\": \"{}\",\n", json_escape(&r.path)));
        out.push_str(&format!("    \"size\": {},\n", r.size));
        out.push_str(&format!("    \"kind\": \"{}\",\n", r.check.kind.as_str()));
        out.push_str(&format!(
            "    \"header_error\": {},\n",
            match &r.check.header_error {
                Some(e) => format!("\"{}\"", json_escape(e)),
                None => "null".to_string(),
            }
        ));
        out.push_str(&format!(
            "    \"detail\": \"{}\"{}",
            json_escape(&r.check.detail),
            if r.sha256.is_some() { ",\n" } else { "\n" }
        ));
        if let Some(h) = &r.sha256 {
            out.push_str(&format!("    \"sha256\": \"{h}\"\n"));
        }
        out.push_str("  }");
        if i + 1 < reports.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("]\n");
    out
}

/// Check every file on the rayon pool, preserving input order exactly.
///
/// Per-file header reads and optional SHA-256 are independent. Rayon's indexed
/// `par_iter().map().collect::<Vec<_>>()` guarantees the output vector follows
/// input order, so both renderers and the "first bad header" verdict stay
/// byte-for-byte identical to a serial run — no wall-clock or completion-order
/// dependence leaks into the report or the trace. The pool is sized once at
/// startup via `--threads`; no device state is touched.
fn check_all(files: &[String], header_bytes: usize, hash: bool) -> Vec<Result<Report, String>> {
    use rayon::prelude::*;
    files
        .par_iter()
        .map(|f| check_file(f, header_bytes, hash))
        .collect()
}

/// CLI entry point (offline, no device connection).
pub fn cmd_imgcheck(args: &[String]) -> Result<(), String> {
    let (files, json, hash, header_bytes) = parse_args(args)?;
    let results = check_all(&files, header_bytes, hash);
    // Results are in input order; surface the first error in that same order
    // (not completion order) so failure messages are deterministic.
    let mut reports = Vec::with_capacity(results.len());
    for r in results {
        reports.push(r?);
    }
    if json {
        print!("{}", format_json(&reports));
    } else {
        print!("{}", format_report(&reports));
    }
    // Absolute defense: a corrupt header is a hard failure so callers/scripts
    // cannot proceed to a destructive flash on a malformed image.
    if let Some(bad) = reports.iter().find(|r| r.check.header_error.is_some()) {
        return Err(format!(
            "Image {} header abnormal: {}",
            bad.path,
            bad.check.header_error.as_deref().unwrap_or("")
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(
        kind: crate::core::imgcheck::ImageKind,
        err: Option<&str>,
        sha: Option<&str>,
    ) -> Report {
        Report {
            path: "system.img".into(),
            size: 1024,
            check: ImageCheck {
                kind,
                header_error: err.map(str::to_string),
                detail: "test detail".into(),
            },
            sha256: sha.map(str::to_string),
        }
    }

    #[test]
    fn parse_args_defaults_and_flags() {
        let a: Vec<String> = [
            "a.img",
            "b.img",
            "--json",
            "--hash",
            "--header-bytes",
            "4096",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let (files, json, hash, hb) = parse_args(&a).unwrap();
        assert_eq!(files, vec!["a.img", "b.img"]);
        assert!(json && hash);
        assert_eq!(hb, 4096);
    }

    #[test]
    fn parse_args_rejects_empty_and_bad_header_bytes() {
        assert!(parse_args(&[]).is_err());
        let a: Vec<String> = ["x".into(), "--header-bytes".into(), "0".into()].to_vec();
        assert!(parse_args(&a).is_err());
        let a: Vec<String> = ["x".into(), "--header-bytes".into(), "999999999".into()].to_vec();
        assert!(parse_args(&a).is_err());
    }

    #[test]
    fn report_marks_bad_header() {
        use crate::core::imgcheck::ImageKind;
        let good = format_report(&[report(ImageKind::Sparse, None, None)]);
        assert!(good.contains("Normal"));
        let bad = format_report(&[report(ImageKind::Sparse, Some("bad magic"), None)]);
        assert!(bad.contains("Error"));
        assert!(bad.contains("flashing is blocked"));
    }

    #[test]
    fn json_report_escapes_and_includes_hash() {
        use crate::core::imgcheck::ImageKind;
        let s = format_json(&[report(ImageKind::Ext4, None, Some("abc"))]);
        assert!(s.contains("\"kind\": \"ext4\""));
        assert!(s.contains("\"sha256\": \"abc\""));
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn header_status_distinguishes_three_cases() {
        use crate::core::imgcheck::ImageKind;
        assert_eq!(
            render_header_status(&report(ImageKind::Sparse, None, None).check),
            "Normal"
        );
        assert_eq!(
            render_header_status(&report(ImageKind::Raw, None, None).check),
            "No structure header"
        );
        assert_eq!(
            render_header_status(&report(ImageKind::Raw, Some("x"), None).check),
            "Error"
        );
    }

    #[test]
    fn hex_is_lowercase() {
        assert_eq!(hex(&[0xAB, 0xCD]), "abcd");
    }

    #[test]
    fn parallel_check_all_preserves_input_order() {
        // Determinism contract for M9 Step 1: parallel execution must not
        // reorder reports. Use distinct file sizes so the sha256 path also
        // exercises ordering for variable-length work.
        let dir = std::env::temp_dir().join(format!("mtk_imgcheck_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let names = ["a.img", "b.img", "c.img", "d.img"];
        for (i, n) in names.iter().enumerate() {
            let p = dir.join(n);
            std::fs::write(&p, vec![i as u8; 1024 * (i + 1)]).unwrap();
        }
        let files: Vec<String> = names
            .iter()
            .map(|n| dir.join(n).to_string_lossy().into_owned())
            .collect();
        let reports: Vec<Report> = check_all(&files, 512, true)
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        for (got, want) in reports.iter().zip(names.iter()) {
            assert!(
                got.path.ends_with(want),
                "report order changed: got {} want {want}",
                got.path
            );
        }
        assert_eq!(reports.len(), names.len());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
