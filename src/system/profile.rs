//! User configuration file (`--config <FILE>` / `MTK_CONFIG`).
//!
//! The file is a tiny TOML subset (`key = value`, optional `[defaults]`
//! header, `#` comments) parsed without dependencies. Every key maps to the
//! equivalent global CLI flag; the expanded flags are inserted **before** the
//! user's own arguments so explicit CLI values always win (argparse applies
//! last-wins for value flags; boolean flags are OR-ed).
//!
//! Unknown keys or malformed values are rejected (fail closed) with a
//! line-numbered message instead of being silently ignored.

/// All recognised keys and the CLI flag each one maps to (for help/manifest).
pub const CONFIG_KEYS: &[(&str, &str)] = &[
    ("format", "--format text|json"),
    ("progress", "--progress text|json|none"),
    ("log", "--log 1..3"),
    ("threads", "--threads 0..1024"),
    ("max_retries", "--max-retries N"),
    ("mode", "--mode brom|preloader|auto"),
    ("exploit", "--exploit KIND"),
    ("da", "--da FILE"),
    ("da2", "--da2 FILE"),
    ("preloader", "--preloader FILE"),
    ("data_dir", "--data-dir DIR"),
    ("skip", "--skip part1,part2"),
    ("language", "--language LANG"),
    ("trace_capacity", "--trace_capacity N"),
    ("dump_trace", "--dump_trace FILE"),
    ("sim", "--sim SPEC"),
    ("sim_state", "--sim-state FILE"),
    ("quiet", "--quiet"),
    ("quiet_dump", "--quiet_dump"),
    ("usb_log", "--usb_log"),
    ("verify", "--verify"),
    ("yes", "--yes"),
    ("expert", "--expert"),
    ("no_elevate", "--no_elevate"),
    ("no_color", "--no-color"),
    ("non_interactive", "--non-interactive"),
    ("patch_da", "--patch_da true|false"),
];

/// Extract the config path from argv (`--config X` / `--config=X`), falling
/// back to `MTK_CONFIG`. `--no-config` disables the profile entirely.
pub fn extract_config(argv: &[String]) -> Result<Option<String>, String> {
    if argv.iter().any(|a| a == "--no-config") {
        return Ok(None);
    }
    let mut explicit = None;
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--config" {
            let v = argv
                .get(i + 1)
                .ok_or_else(|| "config: --config needs a file path".to_string())?;
            explicit = Some(v.clone());
            i += 1;
        } else if let Some(v) = a.strip_prefix("--config=") {
            if v.is_empty() {
                return Err("config: --config needs a file path".to_string());
            }
            explicit = Some(v.to_string());
        }
        i += 1;
    }
    if explicit.is_some() {
        return Ok(explicit);
    }
    Ok(std::env::var("MTK_CONFIG").ok().filter(|s| !s.is_empty()))
}

/// Strip `--config` / `--config=X` / `--no-config` tokens from argv.
fn strip_config_tokens(argv: &mut Vec<String>) {
    let mut out = Vec::with_capacity(argv.len());
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--config" {
            i += 2; // skip flag and its value
            continue;
        }
        if a.starts_with("--config=") || a == "--no-config" {
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    *argv = out;
}

/// Load the profile (if any), expand it to global flags and splice them into
/// `argv` right after the program name. Returns whether a profile was applied.
pub fn inject_defaults(argv: &mut Vec<String>) -> Result<bool, String> {
    let Some(path) = extract_config(argv)? else {
        strip_config_tokens(argv);
        return Ok(false);
    };
    strip_config_tokens(argv);
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("config: cannot read '{path}': {e}"))?;
    let entries = parse(&text).map_err(|e| format!("config: {path}: {e}"))?;
    let flags = to_argv(&entries).map_err(|e| format!("config: {path}: {e}"))?;
    if argv.is_empty() {
        argv.push("mtkclient-rs".to_string());
    }
    for (offset, flag) in flags.into_iter().enumerate() {
        argv.insert(1 + offset, flag);
    }
    Ok(true)
}

/// Parse the TOML subset: `key = value` lines, optional `[defaults]` header.
pub fn parse(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut entries = Vec::new();
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for (idx, original) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_comment(original).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let inner = rest
                .strip_suffix(']')
                .ok_or_else(|| format!("line {line_no}: unterminated table header"))?
                .trim();
            if inner != "defaults" {
                return Err(format!(
                    "line {line_no}: unknown table [{inner}] (only [defaults] is supported)"
                ));
            }
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("line {line_no}: expected key = value"))?;
        let key = k.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!("line {line_no}: unsupported key `{key}`"));
        }
        let value = parse_value(v.trim(), line_no)?;
        entries.push((key.replace('-', "_"), value));
    }
    Ok(entries)
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '#' {
            return &line[..i];
        }
    }
    line
}

fn parse_value(text: &str, line_no: usize) -> Result<String, String> {
    if let Some(inner) = text.strip_prefix('"') {
        let inner = inner
            .strip_suffix('"')
            .ok_or_else(|| format!("line {line_no}: unterminated string"))?;
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        return Err(format!("line {line_no}: unsupported escape \\{other}"));
                    }
                    None => return Err(format!("line {line_no}: dangling escape")),
                }
            } else {
                out.push(c);
            }
        }
        return Ok(out);
    }
    if text.is_empty() {
        return Err(format!("line {line_no}: empty value"));
    }
    Ok(text.to_string())
}

fn parse_bool(key: &str, raw: &str) -> Result<bool, String> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(format!("key `{key}` expects a boolean, got `{raw}`")),
    }
}

fn parse_u32(key: &str, raw: &str, min: u32, max: u32) -> Result<u32, String> {
    let n: u32 = raw
        .parse()
        .map_err(|_| format!("key `{key}` expects a number, got `{raw}`"))?;
    if n < min || n > max {
        return Err(format!("key `{key}` must be in {min}..={max}, got {n}"));
    }
    Ok(n)
}

/// Expand parsed entries into root-level CLI flags (ranges are validated;
/// enum validation stays in the CLI parser, the single validator).
pub fn to_argv(entries: &[(String, String)]) -> Result<Vec<String>, String> {
    fn pair(out: &mut Vec<String>, flag: &str, value: &str) {
        out.push(flag.to_string());
        out.push(value.to_string());
    }
    let mut out = Vec::new();
    for (key, value) in entries {
        match key.as_str() {
            "format" => {
                let v = value.to_ascii_lowercase();
                if !matches!(v.as_str(), "text" | "json") {
                    return Err(format!("key `format` expects text|json, got `{value}`"));
                }
                pair(&mut out, "--format", &v);
            }
            "log" => {
                let n = parse_u32(key, value, 1, 3)?;
                pair(&mut out, "--log", &n.to_string());
            }
            "progress" => {
                let v = value.to_ascii_lowercase();
                if !matches!(v.as_str(), "text" | "json" | "jsonl" | "none") {
                    return Err(format!(
                        "key `progress` expects text|json|none, got `{value}`"
                    ));
                }
                pair(&mut out, "--progress", &v);
            }
            "threads" => {
                let n = parse_u32(key, value, 0, 1024)?;
                pair(&mut out, "--threads", &n.to_string());
            }
            "max_retries" => {
                let n = parse_u32(key, value, 0, 1000)?;
                pair(&mut out, "--max-retries", &n.to_string());
            }
            "trace_capacity" => {
                let n: usize = value
                    .parse()
                    .map_err(|_| format!("key `trace_capacity` expects a number, got `{value}`"))?;
                pair(&mut out, "--trace_capacity", &n.to_string());
            }
            "mode" => {
                let v = value.to_ascii_lowercase();
                if !matches!(v.as_str(), "brom" | "preloader" | "auto") {
                    return Err(format!(
                        "key `mode` expects brom|preloader|auto, got `{value}`"
                    ));
                }
                pair(&mut out, "--mode", &v);
            }
            "exploit" => pair(&mut out, "--exploit", value),
            "da" => pair(&mut out, "--da", value),
            "da2" => pair(&mut out, "--da2", value),
            "preloader" => pair(&mut out, "--preloader", value),
            "data_dir" => pair(&mut out, "--data-dir", value),
            "skip" => pair(&mut out, "--skip", value),
            "language" => pair(&mut out, "--language", value),
            "dump_trace" => pair(&mut out, "--dump_trace", value),
            "sim" => pair(&mut out, "--sim", value),
            "sim_state" => pair(&mut out, "--sim-state", value),
            "quiet" | "quiet_dump" | "usb_log" | "verify" | "yes" | "expert" | "no_elevate"
            | "no_color" | "non_interactive" => {
                if parse_bool(key, value)? {
                    // argparse spells quiet_dump / usb_log with underscores.
                    if key == "quiet_dump" || key == "usb_log" {
                        out.push(format!("--{key}"));
                    } else {
                        out.push(format!("--{}", key.replace('_', "-")));
                    }
                }
            }
            "patch_da" => {
                let b = parse_bool(key, value)?;
                pair(&mut out, "--patch_da", &b.to_string());
            }
            other => {
                return Err(format!(
                    "unknown key `{other}` (valid: {})",
                    CONFIG_KEYS
                        .iter()
                        .map(|(k, _)| *k)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_defaults_section_comments_and_quotes() {
        let text = "\u{feff}# profile\n[defaults]\nformat = \"json\" # trailing\nquiet = true\nthreads = 4\nda = \"C:\\\\fw\\\\da.bin\"\n";
        let e = parse(text).unwrap();
        assert_eq!(
            e,
            vec![
                ("format".to_string(), "json".to_string()),
                ("quiet".to_string(), "true".to_string()),
                ("threads".to_string(), "4".to_string()),
                ("da".to_string(), "C:\\fw\\da.bin".to_string()),
            ]
        );
    }

    #[test]
    fn parse_rejects_unknown_section_key_and_malformed_lines() {
        assert!(parse("[other]\nformat = \"json\"\n").is_err());
        assert!(to_argv(&parse("bogus = 1\n").unwrap()).is_err());
        assert!(parse("format = \"json\n").is_err());
        assert!(parse("format\n").is_err());
    }

    #[test]
    fn to_argv_maps_keys_and_validates_ranges() {
        let entries = vec![
            ("format".to_string(), "json".to_string()),
            ("quiet".to_string(), "true".to_string()),
            ("quiet_dump".to_string(), "false".to_string()),
            ("log".to_string(), "2".to_string()),
            ("threads".to_string(), "8".to_string()),
            ("no_color".to_string(), "true".to_string()),
            ("non_interactive".to_string(), "true".to_string()),
            ("patch_da".to_string(), "false".to_string()),
            ("language".to_string(), "zh-CN".to_string()),
        ];
        let flags = to_argv(&entries).unwrap();
        let joined = flags.join(" ");
        assert!(joined.contains("--format json"), "{joined}");
        assert!(joined.contains("--quiet"), "{joined}");
        assert!(!joined.contains("--quiet_dump"), "{joined}");
        assert!(joined.contains("--log 2"), "{joined}");
        assert!(joined.contains("--threads 8"), "{joined}");
        assert!(joined.contains("--no-color"), "{joined}");
        assert!(joined.contains("--non-interactive"), "{joined}");
        assert!(joined.contains("--patch_da false"), "{joined}");
        assert!(joined.contains("--language zh-CN"), "{joined}");

        assert!(to_argv(&[("format".into(), "xml".into())]).is_err());
        assert_eq!(
            to_argv(&[("progress".into(), "json".into())]).unwrap(),
            vec!["--progress".to_string(), "json".to_string()]
        );
        assert!(to_argv(&[("progress".into(), "xml".into())]).is_err());
        assert!(to_argv(&[("log".into(), "9".into())]).is_err());
        assert!(to_argv(&[("threads".into(), "2000".into())]).is_err());
        assert!(to_argv(&[("quiet".into(), "maybe".into())]).is_err());
        assert!(to_argv(&[("nope".into(), "1".into())]).is_err());
    }

    #[test]
    fn inject_defaults_prepends_before_user_flags() {
        let dir = std::env::temp_dir().join(format!("mtk_profile_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cfg = dir.join("p.toml");
        std::fs::write(&cfg, "format = \"json\"\nthreads = 2\n").unwrap();
        let path = cfg.to_string_lossy().to_string();
        let mut argv = vec![
            "mtkclient-rs".to_string(),
            "--config".to_string(),
            path,
            "--threads".to_string(),
            "6".to_string(),
            "printgpt".to_string(),
        ];
        assert!(inject_defaults(&mut argv).unwrap());
        assert_eq!(argv[0], "mtkclient-rs");
        assert!(!argv.iter().any(|a| a == "--config"));
        // Profile flags come before user flags, so user flags appear last.
        let fmt_pos = argv.iter().position(|a| a == "--format").unwrap();
        assert_eq!(argv[fmt_pos + 1], "json");
        // Both the profile value and the user value are present, user last
        // (argparse applies last-wins for value flags).
        let positions: Vec<usize> = argv
            .iter()
            .enumerate()
            .filter(|(_, a)| a.as_str() == "--threads")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(positions.len(), 2, "{argv:?}");
        assert_eq!(argv[positions[0] + 1], "2");
        assert_eq!(argv[positions[1] + 1], "6");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_config_file_is_an_error() {
        let mut argv = vec![
            "mtkclient-rs".to_string(),
            "--config".to_string(),
            "/definitely/missing/mtk.toml".to_string(),
        ];
        let err = inject_defaults(&mut argv).unwrap_err();
        assert!(err.starts_with("config:"), "{err}");
    }
}
