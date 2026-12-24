//! Local de-identified case library (M6).
//!
//! Stores validated `CaseEntry` JSONL under `.mtk-cases/cases.jsonl` relative
//! to CWD (human-readable, trivially deletable, no credentials). An optional
//! `MTK_CASES_PATH` env var points to an external read-only case library file
//! (e.g. a future offline export of the community case database). Built-in
//! synthetic seed cases are available for offline demonstration and are always
//! tagged `source=seed` so they are never mistaken for field reports.

use std::fs;
use std::path::PathBuf;

use crate::output::{Json, json_object};

use super::model::{CaseEntry, CaseSource};

const STORE_DIR: &str = ".mtk-cases";
const LIBRARY_FILE: &str = "cases.jsonl";
/// Environment variable pointing to an external read-only case JSONL file.
pub const CASES_PATH_ENV: &str = "MTK_CASES_PATH";
/// Upper bound on imported file size (defense against accidental huge files).
const MAX_IMPORT_BYTES: usize = 4 * 1024 * 1024;

/// Parse a JSONL text into validated entries, failing closed on the first bad
/// line. Every entry passes the telemetry redaction guard.
pub fn parse_jsonl(text: &str, source: CaseSource) -> Result<Vec<CaseEntry>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let entry = CaseEntry::from_json(line, source)
            .map_err(|e| format!("invalid case at line {}: {e}", i + 1))?;
        out.push(entry);
    }
    Ok(out)
}

/// Read the active library: external `MTK_CASES_PATH` if set, else local store.
pub fn load() -> Result<Vec<CaseEntry>, String> {
    match std::env::var(CASES_PATH_ENV) {
        Ok(path) if !path.trim().is_empty() => {
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("cannot read case library '{path}': {e}"))?;
            parse_jsonl(&text, CaseSource::Imported)
        }
        _ => {
            let path = library_path();
            let text = match fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => return Err(format!("cannot read case library: {e}")),
            };
            parse_jsonl(&text, CaseSource::Local)
        }
    }
}

/// Import validated entries from a user-provided local JSONL file into the
/// local library. Atomic: validates all lines before writing anything.
pub fn import_from(path: &str) -> Result<usize, String> {
    let meta = fs::metadata(path).map_err(|e| format!("cannot stat '{path}': {e}"))?;
    if meta.len() > MAX_IMPORT_BYTES as u64 {
        return Err("case import file exceeds 4 MiB limit".into());
    }
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read '{path}': {e}"))?;
    let entries = parse_jsonl(&text, CaseSource::Imported)?;
    if entries.is_empty() {
        return Err("no case records found in import file".into());
    }
    let dir = store_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create case library dir: {e}"))?;
    let mut existing = load_local()?;
    existing.extend(entries.iter().cloned());
    let mut content = String::new();
    for e in &existing {
        content.push_str(&e.to_json());
        content.push('\n');
    }
    fs::write(library_path(), content).map_err(|e| format!("cannot write case library: {e}"))?;
    Ok(entries.len())
}

/// Add the built-in synthetic seed cases (idempotent by title+chip).
pub fn seed() -> Result<usize, String> {
    let seeds = seed_cases();
    let mut existing = load_local()?;
    let mut added = 0usize;
    for s in seeds {
        let dup = existing
            .iter()
            .any(|e| e.title == s.title && e.chip == s.chip);
        if !dup {
            existing.push(s);
            added += 1;
        }
    }
    if added > 0 {
        let dir = store_dir();
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create case library dir: {e}"))?;
        let mut content = String::new();
        for e in &existing {
            content.push_str(&e.to_json());
            content.push('\n');
        }
        fs::write(library_path(), content)
            .map_err(|e| format!("cannot write case library: {e}"))?;
    }
    Ok(added)
}

/// Remove the local case library (idempotent).
pub fn clear() -> Result<(), String> {
    let dir = store_dir();
    if !dir.exists() {
        return Ok(());
    }
    fs::remove_dir_all(&dir).map_err(|e| format!("cannot clear case library: {e}"))
}

/// Status summary for `cases status`.
pub fn status_json() -> Result<String, String> {
    let entries = load()?;
    let mut chips: Vec<String> = entries.iter().map(|e| e.chip.clone()).collect();
    chips.sort();
    chips.dedup();
    let seeds = entries
        .iter()
        .filter(|e| e.source == CaseSource::Seed)
        .count();
    Ok(json_object(&[
        ("path".into(), Json::s(active_path())),
        ("entries".into(), Json::n(entries.len())),
        ("seed_entries".into(), Json::n(seeds)),
        ("distinct_chips".into(), Json::n(chips.len())),
        (
            "external_library".into(),
            Json::b(external_path().is_some()),
        ),
    ]))
}

fn external_path() -> Option<String> {
    std::env::var(CASES_PATH_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn active_path() -> String {
    external_path().unwrap_or_else(|| library_path().to_string_lossy().to_string())
}

fn store_dir() -> PathBuf {
    PathBuf::from(STORE_DIR)
}

fn library_path() -> PathBuf {
    store_dir().join(LIBRARY_FILE)
}

fn load_local() -> Result<Vec<CaseEntry>, String> {
    let text = match fs::read_to_string(library_path()) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read local case library: {e}")),
    };
    parse_jsonl(&text, CaseSource::Local)
}

/// Synthetic, fully de-identified demo cases. Never represent field data.
fn seed_cases() -> Vec<CaseEntry> {
    let specs = [
        (
            "MT6768",
            "doctor",
            "failed",
            Some("E_AUTH_L2"),
            "blocked · MT6768 · exploit · carbonara",
            "3 steps / 1240ms, goal unmet",
        ),
        (
            "MT6768",
            "flash_w",
            "success",
            None,
            "ok · MT6768 · flash · boot_a",
            "2 steps / 980ms, goal met",
        ),
        (
            "MT6768",
            "unlock",
            "failed",
            Some("E_SECCFG_V3"),
            "blocked · MT6768 · seccfg · v3",
            "4 steps / 2100ms, goal unmet",
        ),
        (
            "MT6771",
            "doctor",
            "success",
            None,
            "ok · MT6771 · exploit · kamakiri",
            "2 steps / 640ms, goal met",
        ),
        (
            "MT6877",
            "flash_w",
            "failed",
            Some("E_AUTH_L3"),
            "blocked · MT6877 · da · v6",
            "3 steps / 3100ms, goal unmet",
        ),
    ];
    specs
        .iter()
        .enumerate()
        .map(|(i, (chip, cmd, outcome, code, title, summary))| {
            let fields = vec![
                ("schema_version".into(), Json::n(1)),
                (
                    "timestamp_unix".into(),
                    Json::n(1_700_000_000u64 + i as u64),
                ),
                ("timestamp_utc".into(), Json::s("2023-11-14T22:13:00Z")),
                ("tool_version".into(), Json::s("0.1.6")),
                ("host_os".into(), Json::s("windows")),
                ("arch".into(), Json::s("x86_64")),
                ("locale".into(), Json::s("en-US")),
                ("expert_mode".into(), Json::b(false)),
                ("chip".into(), Json::s(*chip)),
                ("preloader_ver".into(), Json::raw("null")),
                ("da_ver".into(), Json::raw("null")),
                ("layout_digest".into(), Json::raw("null")),
                ("command_path".into(), Json::s(*cmd)),
                ("outcome".into(), Json::s(*outcome)),
                (
                    "error_code".into(),
                    match code {
                        Some(c) => Json::s(*c),
                        None => Json::raw("null"),
                    },
                ),
                ("elapsed_ms".into(), Json::n(1000 + i as u32)),
                (
                    "case_title".into(),
                    Json::raw(json_object(&[
                        ("title".into(), Json::s(*title)),
                        ("summary".into(), Json::s(*summary)),
                    ])),
                ),
                ("source".into(), Json::s("seed")),
            ];
            CaseEntry::from_json(&json_object(&fields), CaseSource::Seed)
                .expect("synthetic seed case must be valid")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_jsonl_rejects_pii_line() {
        let seeds = seed_cases();
        let good = seeds[0].to_json();
        let bad = good.replace("MT6768", "C:\\Users\\alice\\secret");
        assert!(parse_jsonl(&format!("{good}\n{bad}\n"), CaseSource::Imported).is_err());
        assert_eq!(parse_jsonl(&good, CaseSource::Imported).unwrap().len(), 1);
    }

    #[test]
    fn seed_cases_are_tagged_and_valid() {
        let s = seed_cases();
        assert_eq!(s.len(), 5);
        assert!(s.iter().all(|e| e.source == CaseSource::Seed));
        assert!(status_json().unwrap().contains("\"entries\":"));
    }
}
