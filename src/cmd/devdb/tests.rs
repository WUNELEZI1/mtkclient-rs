//! Unit tests for the device fingerprint catalog.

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
