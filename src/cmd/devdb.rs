//! `devdb` — local device-fingerprint catalog (offline, JSONL).
//!
//! Records chip identity (hw_code/hw_sub/chip) together with preloader and DA
//! SHA-256 fingerprints so a toolbox can recognise a device before uploading a
//! loader. Stores one flat JSON object per line; community catalogs can be
//! merged offline with boundary validation and deduplication.
//!
//! ```text
//! devdb record --chip mt6768 --hw-code 0x0707 [--hw-sub 0x8A00]
//!              [--preloader <file>] [--da <file>] [--note text] [--db <file>]
//! devdb list [--hw-code 0x0707] [--json]
//! devdb import <catalog.jsonl> [--db <file>]
//! devdb path
//! ```

use crate::output::{Envelope, Json, OutputFormat, emit, json_object, json_string_array};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const SCHEMA_VERSION: u64 = 1;

/// One fingerprint record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub hw_code: String,
    pub hw_sub: String,
    pub chip: String,
    pub preloader_sha256: String,
    pub da_sha256: String,
    pub note: String,
    pub created: String,
}

impl Record {
    fn key(&self) -> (&str, &str, &str, &str) {
        (
            &self.hw_code,
            &self.hw_sub,
            &self.da_sha256,
            &self.preloader_sha256,
        )
    }

    fn to_json(&self) -> String {
        let fields = vec![
            ("schema_version".to_string(), Json::n(SCHEMA_VERSION)),
            ("hw_code".to_string(), Json::s(self.hw_code.clone())),
            ("hw_sub".to_string(), Json::s(self.hw_sub.clone())),
            ("chip".to_string(), Json::s(self.chip.clone())),
            (
                "preloader_sha256".to_string(),
                Json::s(self.preloader_sha256.clone()),
            ),
            ("da_sha256".to_string(), Json::s(self.da_sha256.clone())),
            ("note".to_string(), Json::s(self.note.clone())),
            ("created".to_string(), Json::s(self.created.clone())),
        ];
        json_object(&fields)
    }

    /// Parse one flat JSON object line; missing optional fields become empty.
    fn from_json(line: &str) -> Result<Self, String> {
        let v = crate::jsonparse::parse(line)?;
        if v.as_object().is_none() {
            return Err("record is not a JSON object".into());
        }
        let s = |k: &str| -> String {
            match v.get(k) {
                Some(crate::jsonparse::Value::Str(s)) => s.clone(),
                Some(crate::jsonparse::Value::Num(n)) => {
                    if n.fract() == 0.0 {
                        format!("0x{:04x}", *n as u64)
                    } else {
                        n.to_string()
                    }
                }
                _ => String::new(),
            }
        };
        let hw = s("hw_code");
        if hw.is_empty() {
            return Err("record is missing hw_code".into());
        }
        if let Some(sv) = v.get("schema_version").and_then(|x| x.as_u64())
            && sv > SCHEMA_VERSION
        {
            return Err(format!("unsupported schema_version {sv}"));
        }
        Ok(Self {
            hw_code: normalize_hex(&hw)?,
            hw_sub: {
                let x = s("hw_sub");
                if x.is_empty() {
                    String::new()
                } else {
                    normalize_hex(&x)?
                }
            },
            chip: s("chip"),
            preloader_sha256: normalize_sha(&s("preloader_sha256"))?,
            da_sha256: normalize_sha(&s("da_sha256"))?,
            note: s("note"),
            created: s("created"),
        })
    }
}

fn normalize_hex(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    let t = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    let v = u32::from_str_radix(t, 16).map_err(|_| format!("invalid hex value `{raw}`"))?;
    Ok(format!("0x{v:04X}"))
}

fn normalize_sha(raw: &str) -> Result<String, String> {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() {
        return Ok(String::new());
    }
    if t.len() != 64 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("invalid sha256 `{raw}` (64 hex chars expected)"));
    }
    Ok(t)
}

fn hex_digest(path: &str) -> Result<String, String> {
    let data = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    let digest = crate::crypto::hash::Sha256::digest(&data);
    let mut s = String::with_capacity(64);
    for b in digest {
        let _ = write!(s, "{b:02x}");
    }
    Ok(s)
}

/// Default catalog path (`--db` > `MTK_DEVDB` > `<data-dir>/tmp/devdb.jsonl`).
pub fn default_db_path(override_path: Option<&str>) -> PathBuf {
    if let Some(p) = override_path {
        return PathBuf::from(p);
    }
    if let Ok(p) = std::env::var("MTK_DEVDB")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    crate::system::paths::get_tmp_path("devdb.jsonl")
}

/// Load all records from a catalog file (missing file => empty catalog).
pub fn load(path: &Path) -> Result<Vec<Record>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let rec =
            Record::from_json(line).map_err(|e| format!("{}:{}: {e}", path.display(), i + 1))?;
        out.push(rec);
    }
    Ok(out)
}

/// Merge `incoming` into `existing` with dedupe by fingerprint key; returns the
/// number of newly added records.
pub fn merge(existing: &mut Vec<Record>, incoming: Vec<Record>) -> usize {
    let mut added = 0;
    for rec in incoming {
        if existing.iter().any(|r| r.key() == rec.key()) {
            continue;
        }
        existing.push(rec);
        added += 1;
    }
    added
}

fn save(path: &Path, records: &[Record]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut text = String::new();
    for r in records {
        text.push_str(&r.to_json());
        text.push('\n');
    }
    std::fs::write(path, text).map_err(|e| format!("write {}: {e}", path.display()))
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
    let value_keys = [
        "--chip",
        "--hw-code",
        "--hw-sub",
        "--preloader",
        "--da",
        "--note",
        "--db",
        "--format",
    ];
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

fn records_json(records: &[Record]) -> String {
    let items: Vec<String> = records.iter().map(Record::to_json).collect();
    format!("[{}]", items.join(","))
}

fn usage() -> &'static str {
    "Usage:\n  devdb record --chip <name> --hw-code 0xNNNN [--hw-sub 0xNNNN] [--preloader <file>] [--da <file>] [--note text]\n  devdb list [--hw-code 0xNNNN] [--json]\n  devdb import <catalog.jsonl> [--db <file>]\n  devdb path"
}

/// Command entry point (offline).
pub fn cmd_devdb(args: &[String], root_format: OutputFormat) -> Result<(), String> {
    let fmt = OutputFormat::resolve_local(args, root_format)?;
    let pos = positionals(args);
    let sub = pos.first().map(|s| s.as_str()).unwrap_or("");
    match sub {
        "record" | "add" => record(args, fmt),
        "list" | "query" | "ls" => list(args, fmt),
        "import" | "merge" => import(args, &pos, fmt),
        "path" => {
            let p = default_db_path(opt(args, "--db").as_deref());
            let text = format!("{}\n", p.display());
            let env =
                Envelope::ok("devdb-path").data("path", Json::s(p.to_string_lossy().to_string()));
            emit::data(&env, fmt, &text);
            Ok(())
        }
        _ => Err(usage().to_string()),
    }
}

fn record(args: &[String], fmt: OutputFormat) -> Result<(), String> {
    let hw_raw = opt(args, "--hw-code").ok_or("devdb record: missing --hw-code")?;
    let hw_code = normalize_hex(&hw_raw)?;
    let hw_sub = match opt(args, "--hw-sub") {
        Some(v) => normalize_hex(&v)?,
        None => String::new(),
    };
    let preloader_sha256 = match opt(args, "--preloader") {
        Some(p) => hex_digest(&p)?,
        None => String::new(),
    };
    let da_sha256 = match opt(args, "--da") {
        Some(p) => hex_digest(&p)?,
        None => String::new(),
    };
    let rec = Record {
        hw_code,
        hw_sub,
        chip: opt(args, "--chip").unwrap_or_default(),
        preloader_sha256,
        da_sha256,
        note: opt(args, "--note").unwrap_or_default(),
        created: crate::util::now_iso8601(),
    };
    let db = default_db_path(opt(args, "--db").as_deref());
    let mut records = load(&db)?;
    let added = merge(&mut records, vec![rec.clone()]);
    save(&db, &records)?;
    let fields = vec![
        (
            "path".to_string(),
            Json::s(db.to_string_lossy().to_string()),
        ),
        ("added".to_string(), Json::n(added)),
        ("total".to_string(), Json::n(records.len())),
        ("record".to_string(), Json::raw(rec.to_json())),
    ];
    let text = format!(
        "[devdb] {} record hw_code={} chip={} (added={}, total={})\n",
        if added > 0 { "added" } else { "duplicate" },
        rec.hw_code,
        rec.chip,
        added,
        records.len()
    );
    emit::data(
        &Envelope::ok("devdb-record").data("devdb", Json::raw(json_object(&fields))),
        fmt,
        &text,
    );
    Ok(())
}

fn list(args: &[String], fmt: OutputFormat) -> Result<(), String> {
    let db = default_db_path(opt(args, "--db").as_deref());
    let records = load(&db)?;
    let filter = match opt(args, "--hw-code") {
        Some(v) => Some(normalize_hex(&v)?),
        None => None,
    };
    let matched: Vec<Record> = records
        .into_iter()
        .filter(|r| filter.as_deref().map(|f| r.hw_code == f).unwrap_or(true))
        .collect();
    let fields = vec![
        (
            "path".to_string(),
            Json::s(db.to_string_lossy().to_string()),
        ),
        ("count".to_string(), Json::n(matched.len())),
        ("records".to_string(), Json::raw(records_json(&matched))),
    ];
    let mut text = format!("[devdb] {} record(s) in {}\n", matched.len(), db.display());
    for r in &matched {
        let _ = writeln!(
            text,
            "  hw_code={} hw_sub={} chip={} preloader={} da={} {}",
            r.hw_code,
            r.hw_sub,
            r.chip,
            if r.preloader_sha256.is_empty() {
                "-"
            } else {
                &r.preloader_sha256[..16]
            },
            if r.da_sha256.is_empty() {
                "-"
            } else {
                &r.da_sha256[..16]
            },
            r.note
        );
    }
    emit::data(
        &Envelope::ok("devdb-list").data("devdb", Json::raw(json_object(&fields))),
        fmt,
        &text,
    );
    Ok(())
}

fn import(args: &[String], pos: &[String], fmt: OutputFormat) -> Result<(), String> {
    let src = pos.get(1).ok_or("devdb import: missing <catalog.jsonl>")?;
    let incoming = load(Path::new(src))?;
    let incoming_count = incoming.len();
    let db = default_db_path(opt(args, "--db").as_deref());
    let mut records = load(&db)?;
    let before = records.len();
    let added = merge(&mut records, incoming);
    save(&db, &records)?;
    let fields = vec![
        ("source".to_string(), Json::s(src.clone())),
        (
            "path".to_string(),
            Json::s(db.to_string_lossy().to_string()),
        ),
        ("imported".to_string(), Json::n(added)),
        (
            "skipped".to_string(),
            Json::n(incoming_count.saturating_sub(added)),
        ),
        ("before".to_string(), Json::n(before)),
        ("total".to_string(), Json::n(records.len())),
        ("note".to_string(), Json::raw(json_string_array(&[]))),
    ];
    let text = format!(
        "[devdb] imported {added} new record(s) from {src} into {} (total {})\n",
        db.display(),
        records.len()
    );
    emit::data(
        &Envelope::ok("devdb-import").data("devdb", Json::raw(json_object(&fields))),
        fmt,
        &text,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_helpers_are_strict() {
        assert_eq!(normalize_hex("707").unwrap(), "0x0707");
        assert_eq!(normalize_hex("0x707").unwrap(), "0x0707");
        assert!(normalize_hex("zz").is_err());
        assert_eq!(normalize_sha("").unwrap(), "");
        assert!(normalize_sha("abcd").is_err());
        assert_eq!(normalize_sha(&"AB".repeat(32)).unwrap(), "ab".repeat(32));
    }

    #[test]
    fn record_json_round_trip_and_merge_dedupes() {
        let rec = Record {
            hw_code: "0x0707".into(),
            hw_sub: "0x8A00".into(),
            chip: "mt6768".into(),
            preloader_sha256: "aa".repeat(32),
            da_sha256: "bb".repeat(32),
            note: "v5".into(),
            created: "2026-12-31T00:00:00Z".into(),
        };
        let line = rec.to_json();
        let back = Record::from_json(&line).unwrap();
        assert_eq!(back, rec);
        assert!(Record::from_json("{\"chip\":\"x\"}").is_err());
        assert!(Record::from_json("not json").is_err());

        let mut db = vec![rec.clone()];
        assert_eq!(merge(&mut db, vec![rec.clone()]), 0);
        let other = Record {
            hw_code: "0x0707".into(),
            da_sha256: "cc".repeat(32),
            ..rec
        };
        assert_eq!(merge(&mut db, vec![other]), 1);
        assert_eq!(db.len(), 2);
    }

    #[test]
    fn record_list_import_cli_round_trip() {
        let dir = std::env::temp_dir().join(format!("mtk_devdb_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("db.jsonl");
        let db_s = db.to_string_lossy().to_string();
        let pre = dir.join("pre.bin");
        std::fs::write(&pre, b"preloader").unwrap();
        let args: Vec<String> = vec![
            "record".into(),
            "--chip".into(),
            "mt6768".into(),
            "--hw-code".into(),
            "0x707".into(),
            "--preloader".into(),
            pre.to_string_lossy().to_string(),
            "--db".into(),
            db_s.clone(),
        ];
        cmd_devdb(&args, OutputFormat::Text).unwrap();
        // duplicate record is ignored
        cmd_devdb(&args, OutputFormat::Text).unwrap();
        let loaded = load(&db).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].hw_code, "0x0707");
        assert_eq!(loaded[0].preloader_sha256.len(), 64);
        // import the same catalog into a fresh db
        let db2 = dir.join("db2.jsonl");
        let args2: Vec<String> = vec![
            "import".into(),
            db_s.clone(),
            "--db".into(),
            db2.to_string_lossy().to_string(),
        ];
        cmd_devdb(&args2, OutputFormat::Text).unwrap();
        assert_eq!(load(&db2).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
