//! Command specification registry — the single source of truth for command names,
//! aliases, grouping and audience.
//!
//! Design notes:
//! - The canonical names are the short mtkclient-compatible tokens (`r`, `w`, `e`,
//!   `printgpt`, ...). They keep byte-for-byte compatibility with the existing
//!   dispatcher — this module does NOT change command behaviour.
//! - Human-friendly long aliases (`read`, `write`, `erase`, `generatekeys`, ...)
//!   are resolved to the canonical token before dispatch, so novices and scripts
//!   can use descriptive names while developers keep the terse ones.
//! - `zyb` / `xml` / `rpmb` remain two-level command families; their sub-commands
//!   are validated by the existing `validate_command`, not duplicated here.
//! - Pure data + pure functions only: no I/O, no device access, cheap to unit-test.
//!
//! `dead_code` is allowed at module scope: C1 establishes the registry first, and
//! C2 (alias normalization) / C3 (layered help) consume these APIs in follow-up
//! commits. This is intentional staged rollout, not abandoned code.

#![allow(dead_code)]

/// Coarse grouping shown in layered help (`help <group>`) and developer listings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CommandGroup {
    /// Partition read / write / erase (the mtkclient flash core).
    Flash,
    /// Read-only information queries and offline image inspection.
    Info,
    /// Bootloader / FRP / RPMB / key operations (irreversible).
    Security,
    /// Device control: reboot, slot, ADB, memory peek/poke.
    Control,
    /// Platform-specific protocol entry points (XML DA, filesystem shell).
    Platform,
    /// Offline analysis and diagnostics (no device connection).
    Offline,
    /// Batch execution and help entry points.
    Script,
}

impl CommandGroup {
    /// Stable kebab-case token used by `help <group>` and JSON output.
    pub const fn token(self) -> &'static str {
        match self {
            Self::Flash => "flash",
            Self::Info => "info",
            Self::Security => "security",
            Self::Control => "control",
            Self::Platform => "platform",
            Self::Offline => "offline",
            Self::Script => "script",
        }
    }

    /// One-line English label for layered help.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Flash => "Partition read / write / erase",
            Self::Info => "Device & image information (read-only)",
            Self::Security => "Bootloader / FRP / RPMB / keys (irreversible)",
            Self::Control => "Reboot, slot, ADB and memory access",
            Self::Platform => "Protocol-specific entry points (XML DA, FS shell)",
            Self::Offline => "Offline analysis (no device required)",
            Self::Script => "Batch execution and help",
        }
    }

    /// All groups in display order.
    pub const ALL: [Self; 7] = [
        Self::Flash,
        Self::Info,
        Self::Security,
        Self::Control,
        Self::Platform,
        Self::Offline,
        Self::Script,
    ];

    /// Parse a group token (case-insensitive, ignores `-` and `_`).
    pub fn parse(s: &str) -> Option<Self> {
        let key: String = s
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect();
        match key.as_str() {
            "flash" | "partition" | "partitions" => Some(Self::Flash),
            "info" | "information" => Some(Self::Info),
            "security" | "secure" | "unlock" => Some(Self::Security),
            "control" | "device" => Some(Self::Control),
            "platform" | "protocol" => Some(Self::Platform),
            "offline" | "diagnostics" | "diag" => Some(Self::Offline),
            "script" | "scripts" | "batch" => Some(Self::Script),
            _ => None,
        }
    }
}

/// How risky a command is, used by layered help and planner-facing tooling.
/// This is advisory metadata only — it never gates execution (no behaviour change).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RiskTier {
    /// Read-only or purely local operation.
    Safe,
    /// Writes data or changes volatile state; backup recommended.
    Careful,
    /// Potentially irreversible (erase, unlock, RPMB key burning, efuse).
    Danger,
}

impl RiskTier {
    pub const fn token(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Careful => "careful",
            Self::Danger => "danger",
        }
    }
}

/// Who a command is primarily aimed at; both audiences can always use every command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Audience {
    /// Terse canonical token, familiar to mtkclient / penumbra users.
    Developer,
    /// Descriptive long alias is offered alongside the canonical token.
    Novice,
    /// Both forms are equally discoverable.
    Both,
}

/// Immutable metadata for one top-level command.
#[derive(Debug, Clone, Copy)]
pub struct CommandSpec {
    /// Canonical short token consumed by the existing dispatcher.
    pub name: &'static str,
    /// Accepted aliases; `canonicalize` maps each back to `name`.
    pub aliases: &'static [&'static str],
    pub group: CommandGroup,
    pub risk: RiskTier,
    pub audience: Audience,
    /// Short English summary (used by layered help and JSON output).
    pub summary: &'static str,
}

impl CommandSpec {
    /// Whether `token` is the canonical name or one of the accepted aliases.
    pub fn accepts(&self, token: &str) -> bool {
        if self.name.eq_ignore_ascii_case(token) {
            return true;
        }
        self.aliases.iter().any(|a| a.eq_ignore_ascii_case(token))
    }
}

/// All top-level commands, mirroring the union of `dispatch_cmd`, `main.rs`
/// offline branches and `validate_command`. Adding a command elsewhere without
/// registering it here is caught by `registry_covers_known_commands`.
pub static COMMANDS: &[CommandSpec] = &[
    // --- Flash -----------------------------------------------------------------
    CommandSpec {
        name: "r",
        aliases: &["read", "readpart"],
        group: CommandGroup::Flash,
        risk: RiskTier::Safe,
        audience: Audience::Both,
        summary: "Read a partition to an image file (dynamic partitions auto-detected)",
    },
    CommandSpec {
        name: "rl",
        aliases: &["readall", "rall", "read-all"],
        group: CommandGroup::Flash,
        risk: RiskTier::Safe,
        audience: Audience::Both,
        summary: "Read all partitions into a directory",
    },
    CommandSpec {
        name: "w",
        aliases: &["write", "writepart"],
        group: CommandGroup::Flash,
        risk: RiskTier::Careful,
        audience: Audience::Both,
        summary: "Write an image file to a partition",
    },
    CommandSpec {
        name: "wl",
        aliases: &["writeall", "wall", "write-all"],
        group: CommandGroup::Flash,
        risk: RiskTier::Careful,
        audience: Audience::Both,
        summary: "Restore all partitions from a directory",
    },
    CommandSpec {
        name: "e",
        aliases: &["erase"],
        group: CommandGroup::Flash,
        risk: RiskTier::Danger,
        audience: Audience::Both,
        summary: "Erase a partition",
    },
    CommandSpec {
        name: "printgpt",
        aliases: &["partitions", "print-partitions"],
        group: CommandGroup::Flash,
        risk: RiskTier::Safe,
        audience: Audience::Both,
        summary: "Print the GPT table, eMMC info and super partition tree",
    },
    // --- Info ------------------------------------------------------------------
    CommandSpec {
        name: "dumppreloader",
        aliases: &["dump-preloader", "dumppre"],
        group: CommandGroup::Info,
        risk: RiskTier::Safe,
        audience: Audience::Novice,
        summary: "Extract the preloader from device RAM (BROM exploit fallback)",
    },
    CommandSpec {
        name: "dumpbrom",
        aliases: &["dump-brom"],
        group: CommandGroup::Info,
        risk: RiskTier::Safe,
        audience: Audience::Developer,
        summary: "Extract the BROM from device RAM (read-only)",
    },
    CommandSpec {
        name: "slot",
        aliases: &["slots"],
        group: CommandGroup::Info,
        risk: RiskTier::Careful,
        audience: Audience::Both,
        summary: "Show or switch the active A/B slot",
    },
    CommandSpec {
        name: "plan",
        aliases: &["dryrun", "dry-run"],
        group: CommandGroup::Info,
        risk: RiskTier::Safe,
        audience: Audience::Developer,
        summary: "Offline view of the capability planner decision (>=2 paths + rationale)",
    },
    CommandSpec {
        name: "chain",
        aliases: &["exploit-chain", "chain-plan"],
        group: CommandGroup::Info,
        risk: RiskTier::Safe,
        audience: Audience::Developer,
        summary: "Print the recommended exploit chain for a goal (read-only)",
    },
    // --- Security --------------------------------------------------------------
    CommandSpec {
        name: "zyb",
        aliases: &[],
        group: CommandGroup::Security,
        risk: RiskTier::Danger,
        audience: Audience::Novice,
        summary: "seccfg / oem / vbmeta / erase_data / get_build_prop family",
    },
    CommandSpec {
        name: "unlock",
        aliases: &["unlock-bl", "unlock-bootloader"],
        group: CommandGroup::Security,
        risk: RiskTier::Danger,
        audience: Audience::Novice,
        summary: "One-shot bootloader unlock (seccfg + vbmeta)",
    },
    CommandSpec {
        name: "frp",
        aliases: &["frp-unlock"],
        group: CommandGroup::Security,
        risk: RiskTier::Danger,
        audience: Audience::Both,
        summary: "FRP OEM unlock (alias of `zyb oem unlock`)",
    },
    CommandSpec {
        name: "rpmb",
        aliases: &[],
        group: CommandGroup::Security,
        risk: RiskTier::Danger,
        audience: Audience::Developer,
        summary: "RPMB info / init / set-key / read / write",
    },
    CommandSpec {
        name: "genkey",
        aliases: &["generatekeys", "genkeys"],
        group: CommandGroup::Security,
        risk: RiskTier::Safe,
        audience: Audience::Developer,
        summary: "Generate RPMB keys offline (`--seed` is reproducible)",
    },
    CommandSpec {
        name: "cryptinfo",
        aliases: &["crypt"],
        group: CommandGroup::Security,
        risk: RiskTier::Safe,
        audience: Audience::Both,
        summary: "Offline FBE/metadata encryption triage from fstab or images",
    },
    // --- Control ---------------------------------------------------------------
    CommandSpec {
        name: "reboot",
        aliases: &["reset"],
        group: CommandGroup::Control,
        risk: RiskTier::Careful,
        audience: Audience::Both,
        summary: "Reboot to system / fastboot / recovery / fastbootd / meta",
    },
    CommandSpec {
        name: "adb",
        aliases: &["enable-adb"],
        group: CommandGroup::Control,
        risk: RiskTier::Careful,
        audience: Audience::Both,
        summary: "Enable ADB in DA mode and reboot",
    },
    CommandSpec {
        name: "peek",
        aliases: &["memread", "mem-read"],
        group: CommandGroup::Control,
        risk: RiskTier::Safe,
        audience: Audience::Developer,
        summary: "Read device memory (hex dump)",
    },
    CommandSpec {
        name: "poke",
        aliases: &["memwrite", "mem-write"],
        group: CommandGroup::Control,
        risk: RiskTier::Danger,
        audience: Audience::Developer,
        summary: "Write data to device memory (hex input)",
    },
    // --- Platform --------------------------------------------------------------
    CommandSpec {
        name: "xml",
        aliases: &["xflash-v6"],
        group: CommandGroup::Platform,
        risk: RiskTier::Careful,
        audience: Audience::Developer,
        summary: "V6/XML DA command family (new platforms)",
    },
    CommandSpec {
        name: "fs_shell",
        aliases: &["fsshell", "fs"],
        group: CommandGroup::Platform,
        risk: RiskTier::Safe,
        audience: Audience::Both,
        summary: "Interactive filesystem browser (super / boot / proinfo)",
    },
    // --- Offline ---------------------------------------------------------------
    CommandSpec {
        name: "heapb8",
        aliases: &["heapbait", "heap8"],
        group: CommandGroup::Offline,
        risk: RiskTier::Safe,
        audience: Audience::Developer,
        summary: "Offline heapb8 exploit plan from DA1/DA2 files",
    },
    CommandSpec {
        name: "replay",
        aliases: &["replay-trace"],
        group: CommandGroup::Offline,
        risk: RiskTier::Safe,
        audience: Audience::Developer,
        summary: "Analyze a JSONL trace exported by --dump-trace",
    },
    CommandSpec {
        name: "serial",
        aliases: &["ports", "list-ports"],
        group: CommandGroup::Offline,
        risk: RiskTier::Safe,
        audience: Audience::Both,
        summary: "Enumerate local COM/serial ports (VID:PID + MTK tag)",
    },
    CommandSpec {
        name: "boot",
        aliases: &["bootimg"],
        group: CommandGroup::Offline,
        risk: RiskTier::Safe,
        audience: Audience::Both,
        summary: "Parse a boot/recovery image and optionally extract its parts",
    },
    CommandSpec {
        name: "proinfo",
        aliases: &[],
        group: CommandGroup::Offline,
        risk: RiskTier::Safe,
        audience: Audience::Developer,
        summary: "Parse an MTK proinfo partition image",
    },
    CommandSpec {
        name: "avb",
        aliases: &["vbmeta-tool"],
        group: CommandGroup::Offline,
        risk: RiskTier::Safe,
        audience: Audience::Both,
        summary: "Inspect / patch a vbmeta image offline",
    },
    // --- Script ----------------------------------------------------------------
    CommandSpec {
        name: "multi",
        aliases: &["batch"],
        group: CommandGroup::Script,
        risk: RiskTier::Careful,
        audience: Audience::Developer,
        summary: "Run several commands in one DA session",
    },
    CommandSpec {
        name: "run",
        aliases: &["script"],
        group: CommandGroup::Script,
        risk: RiskTier::Careful,
        audience: Audience::Developer,
        summary: "Execute a JSON script file",
    },
    CommandSpec {
        name: "helpall",
        aliases: &["help-all"],
        group: CommandGroup::Script,
        risk: RiskTier::Safe,
        audience: Audience::Both,
        summary: "Print full help plus the extended-options cheat sheet",
    },
    CommandSpec {
        name: "commands",
        aliases: &["list-commands", "cmds"],
        group: CommandGroup::Script,
        risk: RiskTier::Safe,
        audience: Audience::Developer,
        summary: "List all commands as JSON (`--group`/`--json` for tooling)",
    },
];

/// Find the spec whose canonical name or alias matches `token` (case-insensitive).
pub fn lookup(token: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|spec| spec.accepts(token))
}

/// Resolve any accepted alias to its canonical dispatcher token.
/// Returns `None` for unknown tokens; callers decide how to report that.
pub fn canonicalize(token: &str) -> Option<&'static str> {
    lookup(token).map(|spec| spec.name)
}

/// Borrow-friendly wrapper: maps a known alias to its canonical token while
/// preserving the caller's lifetime, and returns unknown tokens unchanged.
/// This lets command-entry code normalize in place without allocating.
pub fn canonicalize_ref(token: &str) -> &str {
    canonicalize(token).unwrap_or(token)
}

/// Whether the token names a known top-level command or alias.
pub fn is_known(token: &str) -> bool {
    lookup(token).is_some()
}

/// All specs in one group, in declaration order.
pub fn by_group(group: CommandGroup) -> Vec<&'static CommandSpec> {
    COMMANDS.iter().filter(|s| s.group == group).collect()
}

/// Close canonical names for a mistyped token, for an actionable error message.
/// Uses a small Levenshtein distance (<= 2) plus prefix matching; no dependency.
pub fn suggest(token: &str) -> Vec<&'static str> {
    let needle = token.to_ascii_lowercase();
    let mut scored: Vec<(usize, &'static str)> = COMMANDS
        .iter()
        .filter_map(|spec| {
            let name = spec.name.to_ascii_lowercase();
            let d = levenshtein(&needle, &name);
            if d <= 2 || name.starts_with(&needle) {
                Some((d, spec.name))
            } else {
                None
            }
        })
        .collect();
    scored.sort_by_key(|(d, n)| (*d, *n));
    scored.into_iter().map(|(_, n)| n).take(5).collect()
}

/// Escape a string for strict JSON output (no serde dependency).
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Serialize all commands (or one group) as a JSON array for scripts/tooling.
/// Fields: name, aliases, group, risk, audience, summary.
pub fn to_json(group: Option<CommandGroup>) -> String {
    let specs: Vec<&CommandSpec> = match group {
        Some(g) => by_group(g),
        None => COMMANDS.iter().collect(),
    };
    let mut out = String::from("[\n");
    for (i, spec) in specs.iter().enumerate() {
        let aliases: Vec<String> = spec
            .aliases
            .iter()
            .map(|a| format!("\"{}\"", json_escape(a)))
            .collect();
        out.push_str(&format!(
            "  {{\"name\":\"{}\",\"aliases\":[{}],\"group\":\"{}\",\"risk\":\"{}\",\"audience\":\"{}\",\"summary\":\"{}\"}}{}\n",
            json_escape(spec.name),
            aliases.join(","),
            spec.group.token(),
            spec.risk.token(),
            audience_token(spec.audience),
            json_escape(spec.summary),
            if i + 1 == specs.len() { "" } else { "," }
        ));
    }
    out.push_str("]\n");
    out
}

/// Audience token for JSON output.
pub fn audience_token(a: Audience) -> &'static str {
    match a {
        Audience::Developer => "developer",
        Audience::Novice => "novice",
        Audience::Both => "both",
    }
}

/// Render a human-readable command table (English) for one group or all groups.
pub fn format_table(group: Option<CommandGroup>, show_group: bool) -> String {
    let groups: Vec<CommandGroup> = match group {
        Some(g) => vec![g],
        None => CommandGroup::ALL.to_vec(),
    };
    let mut out = String::new();
    for g in groups {
        let specs = by_group(g);
        out.push_str(&format!("[{}] {}\n", g.token(), g.label()));
        for spec in specs {
            let alias_hint = if spec.aliases.is_empty() {
                String::new()
            } else {
                format!("  (alias: {})", spec.aliases.join(", "))
            };
            let prefix = if show_group {
                format!("{:<12}", format!("{} {}", g.token(), spec.name))
            } else {
                format!("{:<12}", spec.name)
            };
            out.push_str(&format!(
                "  {}{}  {}{}\n",
                prefix,
                if spec.risk == RiskTier::Danger {
                    "(!) "
                } else {
                    "    "
                },
                spec.summary,
                alias_hint
            ));
        }
        out.push('\n');
    }
    out
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            cur[j + 1] = (cur[j] + 1).min(prev[j + 1] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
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
}
