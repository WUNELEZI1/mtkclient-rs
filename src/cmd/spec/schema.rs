//! Spec types: coarse grouping, advisory risk tier, audience and one command record.
//!
//! Pure data only — no I/O, no device access.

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
