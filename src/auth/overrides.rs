//! User-supplied partition overrides from `partitions.toml`.
//!
//! Vendors customise partition layouts, so a built-in alias table can be wrong
//! or incomplete. This module lets an expert pin roles for a specific device.
//! The override is deliberately **one-directional**:
//! - `[roles]` may only resolve a partition the built-in identification could
//!   not recognise (`Unknown`). It can never replace a known role with a weaker
//!   one.
//! - `[min_levels]` may only raise the required level (tighten). It can never
//!   lower it.
//!
//! This is enforced in [`Overrides::apply`], not trusted from the config file. Every
//! applied override is returned so callers can audit it.

use super::role::{AuthLevel, Confidence, Role};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

const CONFIG_ENV: &str = "MTK_PARTITIONS_CONFIG";
const DEFAULT_FILE: &str = "partitions.toml";

#[derive(Debug, Default, Deserialize)]
struct RawOverrides {
    #[serde(default)]
    roles: HashMap<String, String>,
    #[serde(default)]
    min_levels: HashMap<String, String>,
}

/// Parsed, validated overrides.
#[derive(Debug, Default, Clone)]
pub struct Overrides {
    roles: HashMap<String, Role>,
    min_levels: HashMap<String, AuthLevel>,
}

impl Overrides {
    /// Build overrides from raw TOML strings, ignoring unrecognised values
    /// (an invalid override must never weaken safety).
    fn from_raw(raw: RawOverrides) -> Self {
        let roles = raw
            .roles
            .into_iter()
            .filter_map(|(k, v)| parse_role(&v).map(|r| (normalize(&k), r)))
            .collect();
        let min_levels = raw
            .min_levels
            .into_iter()
            .filter_map(|(k, v)| parse_level(&v).map(|l| (normalize(&k), l)))
            .collect();
        Self { roles, min_levels }
    }

    /// Load overrides from a TOML string (used by tests and GUI callers).
    pub fn parse(text: &str) -> Result<Self, toml::de::Error> {
        let raw: RawOverrides = toml::from_str(text)?;
        Ok(Self::from_raw(raw))
    }

    /// Load from `MTK_PARTITIONS_CONFIG` or a local `partitions.toml`. A missing
    /// file is not an error — it simply means no overrides.
    pub fn load_default() -> Self {
        let path = std::env::var(CONFIG_ENV)
            .ok()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| Path::new(DEFAULT_FILE).to_path_buf());
        match std::fs::read_to_string(&path) {
            Ok(text) => Self::parse(&text).unwrap_or_else(|_| Self::default()),
            Err(_) => Self::default(),
        }
    }

    /// Minimum level floor for a partition, if configured.
    pub fn min_level(&self, name: &str) -> Option<AuthLevel> {
        self.min_levels.get(&normalize(name)).copied()
    }

    /// Role pin for a partition, if configured.
    pub fn role(&self, name: &str) -> Option<Role> {
        self.roles.get(&normalize(name)).copied()
    }

    /// Apply overrides to a built-in identification, enforcing the
    /// tighten-only rule. Returns the effective (role, confidence) and any
    /// `min_level` floor the caller must apply via `policy::apply_override`.
    pub fn apply(&self, name: &str, builtin_role: Role, builtin_conf: Confidence) -> Applied {
        let key = normalize(name);
        let mut audit = Vec::new();
        let (role, confidence) = if builtin_role == Role::Unknown {
            if let Some(pinned) = self.roles.get(&key) {
                audit.push(format!(
                    "role:{}->{:?} (resolved unknown)",
                    builtin_role.as_str(),
                    pinned
                ));
                (*pinned, Confidence::High)
            } else {
                (builtin_role, builtin_conf)
            }
        } else if let Some(pinned) = self.roles.get(&key) {
            // A known role cannot be replaced — that could lower the level.
            audit.push(format!(
                "role override ignored: {:?} already identified (refusing to downgrade to {:?})",
                builtin_role, pinned
            ));
            (builtin_role, builtin_conf)
        } else {
            (builtin_role, builtin_conf)
        };

        let floor = self.min_levels.get(&key).copied();
        if let Some(l) = floor {
            audit.push(format!("min_level floor: {l:?}"));
        }
        Applied {
            role,
            confidence,
            min_level: floor,
            audit,
        }
    }
}

/// Result of applying overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub role: Role,
    pub confidence: Confidence,
    /// Level floor to merge with `policy::apply_override`.
    pub min_level: Option<AuthLevel>,
    /// Audit entries describing what was applied or refused.
    pub audit: Vec<String>,
}

/// Process-wide override table, loaded once on first access.
static OVERRIDES: OnceLock<Overrides> = OnceLock::new();

pub fn global() -> &'static Overrides {
    OVERRIDES.get_or_init(Overrides::load_default)
}

fn normalize(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    for suffix in ["_a", "_b", "-a", "-b"] {
        if let Some(stripped) = lower.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    lower
}

fn parse_role(s: &str) -> Option<Role> {
    match normalize(s).replace(['_', ' '], "-").as_str() {
        "boot-chain" | "bootchain" => Some(Role::BootChain),
        "boot-image" | "bootimage" => Some(Role::BootImage),
        "seccfg" => Some(Role::SecCfg),
        "rpmb" => Some(Role::Rpmb),
        "userdata" | "user-data" => Some(Role::UserData),
        "nvram" => Some(Role::Nvram),
        "dynamic" => Some(Role::Dynamic),
        "durable" => Some(Role::Durable),
        "firmware" => Some(Role::Firmware),
        "unknown" => Some(Role::Unknown),
        _ => None,
    }
}

fn parse_level(s: &str) -> Option<AuthLevel> {
    match normalize(s).as_str() {
        "l0" | "auto" => Some(AuthLevel::Auto),
        "l1" | "standard" => Some(AuthLevel::Standard),
        "l2" | "elevated" => Some(AuthLevel::Elevated),
        "l3" | "critical" => Some(AuthLevel::Critical),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_unknown_role() {
        let o = Overrides::parse("[roles]\nloader = \"boot-image\"\n").unwrap();
        let applied = o.apply("loader", Role::Unknown, Confidence::Unknown);
        assert_eq!(applied.role, Role::BootImage);
        assert_eq!(applied.confidence, Confidence::High);
    }

    #[test]
    fn refuses_to_downgrade_known_role() {
        let o = Overrides::parse("[roles]\nseccfg = \"firmware\"\n").unwrap();
        let applied = o.apply("seccfg", Role::SecCfg, Confidence::High);
        assert_eq!(
            applied.role,
            Role::SecCfg,
            "must not downgrade a known role"
        );
        assert!(applied.audit.iter().any(|s| s.contains("downgrade")));
    }

    #[test]
    fn min_level_only_tightens() {
        let o = Overrides::parse("[min_levels]\nboot = \"elevated\"\n").unwrap();
        assert_eq!(o.min_level("boot_a"), Some(AuthLevel::Elevated));
        assert_eq!(o.min_level("boot"), Some(AuthLevel::Elevated));
    }

    #[test]
    fn invalid_values_are_ignored() {
        let o = Overrides::parse("[roles]\nfoo = \"nonsense\"\n[min_levels]\nbar = \"god-mode\"\n")
            .unwrap();
        assert_eq!(o.role("foo"), None);
        assert_eq!(o.min_level("bar"), None);
    }
}
