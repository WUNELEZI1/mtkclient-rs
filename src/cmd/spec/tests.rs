//! Unit tests for the command specification registry.
//!
//! Moved verbatim out of the former single-file `spec.rs`; only the module
//! resolution path changed.

use super::*;

/// The dispatcher/main/validate union, kept verbatim so adding a command
/// without registering it fails loudly.
const KNOWN_CANONICAL: &[&str] = &[
    "printgpt",
    "r",
    "rl",
    "w",
    "wl",
    "e",
    "unlock",
    "zyb",
    "xml",
    "frp",
    "rpmb",
    "genkey",
    "dumppreloader",
    "dumpbrom",
    "chain",
    "reboot",
    "slot",
    "adb",
    "peek",
    "poke",
    "fs_shell",
    "boot",
    "proinfo",
    "heapb8",
    "serial",
    "plan",
    "avb",
    "replay",
    "imgcheck",
    "exploit",
    "strategy",
    "guide",
    "doctor",
    "fix",
    "multi",
    "run",
    "helpall",
];

#[test]
fn registry_covers_known_commands() {
    for name in KNOWN_CANONICAL {
        assert!(
            COMMANDS.iter().any(|s| s.name == *name),
            "unregistered command: {name}"
        );
    }
}

#[test]
fn no_duplicate_canonical_or_alias() {
    let mut seen: Vec<&str> = Vec::new();
    for spec in COMMANDS {
        for token in std::iter::once(spec.name).chain(spec.aliases.iter().copied()) {
            let key = token.to_ascii_lowercase();
            assert!(
                !seen.iter().any(|s| s.eq_ignore_ascii_case(&key)),
                "duplicate token: {token}"
            );
            seen.push(token);
        }
    }
}

#[test]
fn canonicalize_resolves_every_alias() {
    for spec in COMMANDS {
        assert_eq!(canonicalize(spec.name), Some(spec.name));
        for alias in spec.aliases {
            assert_eq!(canonicalize(alias), Some(spec.name), "alias: {alias}");
        }
    }
}

#[test]
fn canonicalize_is_case_insensitive_and_unknown_is_none() {
    assert_eq!(canonicalize("READ"), Some("r"));
    assert_eq!(canonicalize("GenerateKeys"), Some("genkey"));
    assert_eq!(canonicalize("not-a-command"), None);
    assert!(!is_known("nonsense"));
}

#[test]
fn group_parse_and_by_group_round_trip() {
    for group in CommandGroup::ALL {
        assert_eq!(CommandGroup::parse(group.token()), Some(group));
        assert!(
            !by_group(group).is_empty(),
            "empty group: {}",
            group.token()
        );
    }
    assert_eq!(CommandGroup::parse("PARTITIONS"), Some(CommandGroup::Flash));
    assert_eq!(CommandGroup::parse("bogus"), None);
}

#[test]
fn danger_tier_is_assigned_to_irreversible_commands() {
    for name in ["e", "unlock", "zyb", "frp", "rpmb", "poke"] {
        let spec = COMMANDS.iter().find(|s| s.name == name).unwrap();
        assert_eq!(spec.risk, RiskTier::Danger, "risk for {name}");
    }
}

#[test]
fn suggest_offers_close_names() {
    assert!(suggest("red").contains(&"r"));
    assert!(suggest("genkeys").contains(&"genkey"));
    assert!(suggest("zzzzzzzz").is_empty());
}

#[test]
fn canonicalize_ref_preserves_lifetime_and_unknowns() {
    let owned = String::from("WRITE");
    let resolved = canonicalize_ref(&owned);
    assert_eq!(resolved, "w");
    let unknown = String::from("totally-unknown");
    assert_eq!(canonicalize_ref(&unknown), "totally-unknown");
}

#[test]
fn to_json_is_valid_shape_and_group_filtered() {
    let all = to_json(None);
    assert!(all.starts_with("[\n"), "{all}");
    assert!(all.contains("\"name\":\"r\""), "{all}");
    assert!(all.contains("\"aliases\":[\"read\""), "{all}");
    let flash = to_json(Some(CommandGroup::Flash));
    assert!(flash.contains("\"name\":\"printgpt\""), "{flash}");
    assert!(
        !flash.contains("\"name\":\"reboot\""),
        "group leaked: {flash}"
    );
    assert!(flash.ends_with("]\n"), "{flash}");
}

#[test]
fn json_escape_handles_control_and_quotes() {
    let s = "a\"b\\c\nd\te\u{1}";
    let escaped = json_escape(s);
    assert!(escaped.contains("\\\"") && escaped.contains("\\\\"));
    assert!(escaped.contains("\\n") && escaped.contains("\\t"));
    assert!(escaped.contains("\\u0001"), "{escaped}");
}

#[test]
fn format_table_marks_danger_and_filters_group() {
    let table = format_table(Some(CommandGroup::Security), false);
    assert!(table.contains("[security]"), "{table}");
    assert!(table.contains("unlock"), "{table}");
    // Dangerous commands get the (!) marker
    assert!(table.contains("(!)"), "{table}");
    assert!(!table.contains("printgpt"), "group leaked: {table}");
}
