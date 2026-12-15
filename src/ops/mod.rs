//! Business operations (ops): declared by target capabilities, not by execution steps.
//!
//! Each op answers only two things:
//! 1. Which capabilities it needs ([`Op::required_caps`]);
//! 2. What to do once they are available ([`Op::run`]).
//!
//! How to obtain those capabilities is delegated by [`crate::exec::Executor`] to the
//! Planner / Orchestrator, so the CLI no longer hardcodes any flow.
//!
//! Note: adding an op needs no Executor change — it only declares capabilities and implements `run`.

pub mod avb_guard;
pub mod checkpoint;
pub mod erase;
pub mod format;
pub mod fsshell;
pub mod printgpt;
pub mod read;
pub mod seccfg;
pub mod self_heal;
pub mod unlock;
pub mod vbmeta;
pub mod write;

use crate::confirm::{ConfirmContext, ConfirmError, Danger, DangerConfirm};
use crate::core::capability::{Capability, CapabilitySet};
use crate::session::Session;

/// Execution context.
pub struct OpCtx<'a> {
    pub session: &'a mut dyn Session,
    /// Whether artifact files may be written (scatter.txt / gpt_debug_*.bin).
    /// Set to false in unit tests to avoid polluting the repo.
    pub write_artifacts: bool,
    pub log_level: u8,
    /// Dangerous-operation confirmer (`--yes` / interactive terminal)
    pub confirm: &'a mut DangerConfirm,
}

impl OpCtx<'_> {
    /// Confirm a dangerous operation.
    ///
    /// - Without `--yes`: prints the risk warning first, then asks `y/N` interactively;
    ///   in a non-interactive environment it errors out and suggests adding `--yes`.
    /// - With `--yes`: passes silently (`--yes` targets scripts/programs, so no warning is printed).
    pub fn confirm_action(
        &mut self,
        action: &'static str,
        danger: Danger,
        detail: &str,
    ) -> Result<(), String> {
        let serial = self
            .session
            .serial()
            .unwrap_or_else(|| "UNKNOWN".to_string());
        let ctx = ConfirmContext {
            serial,
            fingerprint: detail.to_string(),
            timestamp: crate::util::now_iso8601(),
        };
        match self.confirm.require(action, danger, &ctx) {
            Ok(()) => Ok(()),
            Err(ConfirmError::NeedConfirmation) => Err(format!(
                "{} needs confirmation ({} operation): answer y in the interactive terminal, or pass --yes to skip",
                action,
                danger.label()
            )),
            Err(ConfirmError::Declined) => {
                Err(format!("{} not confirmed: operation was cancelled", action))
            }
        }
    }
}

impl OpCtx<'_> {
    /// M0: authorize a capability through the sandbox (the single enforcement
    /// point). The required level is recomputed from `role/op/confidence` via
    /// `auth::policy`, so a caller cannot forge a low level. `--yes` only
    /// auto-approves L0/L1; elevated/critical levels fall back to the interactive
    /// backend held in this context.
    pub fn authorize(
        &mut self,
        role: crate::auth::Role,
        confidence: crate::auth::Confidence,
        resource: crate::auth::Resource,
        operation: crate::auth::Operation,
        min_level: Option<crate::auth::AuthLevel>,
    ) -> Result<crate::auth::AuthGrant, crate::auth::AuthError> {
        use crate::auth::{AuthLevel, Authorizer};
        let level: AuthLevel = crate::auth::policy::apply_override(
            crate::auth::required_level(role, operation, confidence),
            min_level,
        );
        let cap = crate::auth::Capability::new(level, resource, operation);
        // Read `--yes` before taking a mutable borrow of the backend. The
        // Authorizer enforces that it only auto-approves L0/L1; the backend
        // (require_force) cannot be short-circuited for L2/L3.
        let assume_yes = self.confirm.assume_yes();
        #[cfg(not(test))]
        let mut authorizer = Authorizer::new(assume_yes, &mut *self.confirm);
        #[cfg(test)]
        let mut authorizer = {
            let approve_all = self.confirm.approve_all;
            Authorizer::new(assume_yes, &mut *self.confirm).with_approve_all(approve_all)
        };
        authorizer.check(cap)
    }

    /// Authorize an operation on a partition by name, resolving its role via
    /// [`role_for_partition`]. Returns a human-readable error on denial.
    pub fn authorize_partition(
        &mut self,
        partition: &str,
        operation: crate::auth::Operation,
    ) -> Result<(), String> {
        use crate::auth::{Resource, overrides};
        let (builtin_role, builtin_conf) = role_for_partition(partition);
        let applied = overrides::global().apply(partition, builtin_role, builtin_conf);
        // Emit override audit entries (stderr) so both novice and expert can see
        // why a role was pinned or a level tightened.
        for entry in &applied.audit {
            eprintln!("[auth] partition={partition} {entry}");
        }
        match self.authorize(
            applied.role,
            applied.confidence,
            Resource::Partition(partition.to_string()),
            operation,
            applied.min_level,
        ) {
            Ok(_) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Strip the A/B slot suffix (`boot_a` → `boot`).
///
/// Only strips `_a`/`_b` or a directly adjacent single-letter suffix; **never blindly `trim_end_matches('a')`** —
/// the trailing a in `userdata` / `nvdata` / `para` is part of the name; stripping it breaks critical matches.
fn strip_slot(name: &str) -> &str {
    if let Some(s) = name.strip_suffix("_a").or_else(|| name.strip_suffix("_b")) {
        return s;
    }
    if let Some(s) = name.strip_suffix('a').or_else(|| name.strip_suffix('b')) {
        return s;
    }
    name
}

/// Critical partitions (erase/write requires confirmation).
///
/// Rule: partitions that **cannot be recovered by the device** after a bad write, or that hold
/// rollback/calibration data. Normal data partitions (super sub-partitions, vendor, etc.) are excluded.
#[cfg(test)]
pub fn is_critical_partition(name: &str) -> bool {
    const EXACT: [&str; 25] = [
        "preloader",
        "preloader_backup",
        "seccfg",
        "nvram",
        "nvdata",
        "nvcfg",
        "persist",
        "protect1",
        "protect2",
        "proinfo",
        "frp",
        "misc",
        "para",
        "expdb",
        "metadata",
        "userdata",
        "data",
        "super",
        "boot",
        "init_boot",
        "vendor_boot",
        "recovery",
        "lk",
        "tee",
        "dtbo",
    ];
    // Match both the raw name and the slot-stripped name, so `boot_a` is not missed and `userdata` is not mangled
    [name, strip_slot(name)].iter().any(|n| {
        EXACT.contains(n)
            || n.starts_with("vbmeta")
            || n.starts_with("tee")
            || n.starts_with("lk")
            || n.starts_with("md1img")
            || n.starts_with("scp")
            || n.starts_with("sspm")
            || n.starts_with("spmfw")
            || n.starts_with("cam_vpu")
            || n.starts_with("gz")
    })
}

/// Irreversible partitions: after a bad write/erase the device **cannot recover** (brick, or lost calibration/rollback data).
///
/// These require a fresh confirmation on every operation (`Danger::Irreversible`); a session-level confirmation does not count.
pub fn is_irreversible_partition(name: &str) -> bool {
    const SET: [&str; 11] = [
        "preloader",
        "preloader_backup",
        "seccfg",
        "nvram",
        "nvdata",
        "nvcfg",
        "persist",
        "proinfo",
        "protect1",
        "protect2",
        "frp",
    ];
    [name, strip_slot(name)]
        .iter()
        .any(|n| SET.contains(n) || n.starts_with("preloader"))
}

/// Danger level for writing/erasing this partition.
#[cfg(test)]
pub fn danger_for_partition(name: &str) -> Danger {
    if is_irreversible_partition(name) {
        Danger::Irreversible
    } else {
        Danger::High
    }
}

/// M0: infer an authorization role from a partition name at the ops layer,
/// where only the name is available (content magic / GPT GUID are not loaded
/// here). This is deliberately conservative: recognised names that map to a
/// security/boot-critical role are treated as high confidence; anything
/// unrecognised falls back to `Unknown`, which fails closed to Critical for
/// state-changing operations. M0-3 will layer `partitions.toml` overrides on
/// top of this for vendor-customised layouts.
pub fn role_for_partition(name: &str) -> (crate::auth::Role, crate::auth::Confidence) {
    use crate::auth::{Confidence, Role, identify};
    // Hard safety net: known brick-risk names stay critical regardless of the
    // alias table (which is intentionally vendor-agnostic and may miss them).
    if is_irreversible_partition(name) {
        let role = match strip_slot(name) {
            "seccfg" => Role::SecCfg,
            "nvram" | "nvdata" | "nvcfg" | "persist" | "proinfo" | "protect1" | "protect2"
            | "frp" => Role::Nvram,
            n if n.starts_with("preloader") => Role::BootChain,
            _ => Role::Unknown,
        };
        return (role, Confidence::High);
    }
    if name.starts_with("rpmb") {
        return (Role::Rpmb, Confidence::High);
    }
    match identify::name_alias_signal(name) {
        // The alias table is a reviewed, deterministic mapping; an exact hit
        // is high-confidence for authorization even though the *signal* is
        // weak for multi-signal voting in `identify::classify`.
        Some(sig) => (sig.role, Confidence::High),
        None => (Role::Unknown, Confidence::Unknown),
    }
}

/// Execution result.
#[derive(Debug, Clone, Default)]
pub struct OpOutcome {
    /// One-line result (goes to the log)
    pub summary: String,
    /// Paths of produced files
    pub artifacts: Vec<String>,
    /// Key facts (e.g. partition count) for test assertions
    pub facts: Vec<(String, String)>,
}

/// A business operation.
pub trait Op {
    /// Goal name (goes to the `goal` field of the decision log)
    fn name(&self) -> &'static str;
    /// Required capabilities
    fn required_caps(&self) -> CapabilitySet;
    /// Execute
    fn run(&self, ctx: &mut OpCtx<'_>) -> Result<OpOutcome, String>;
}

/// Metadata for a single operation.
///
/// Both the op name and the `'static` log name are kept here alongside the required
/// capabilities, so there is only one place to register an op.
struct OpMeta {
    /// CLI/op name used by both `plan` and `exec`.
    name: &'static str,
    /// `'static` name written to the decision log.
    static_name: &'static str,
    /// Capabilities this op requires.
    caps: &'static [Capability],
}

/// Single source of truth for op metadata.
///
/// Both [`required_caps`] and [`op_static_name`] derive from this table, so the two
/// views of an op can no longer drift apart.
const OP_REGISTRY: &[OpMeta] = &[
    // printgpt is read-only: no write capability needed
    OpMeta {
        name: "printgpt",
        static_name: "printgpt",
        caps: &[Capability::StorageRead, Capability::GptParsed],
    },
    // Name-based read/write requires the GPT first (otherwise names cannot resolve to addresses)
    OpMeta {
        name: "read",
        static_name: "read",
        caps: &[Capability::StorageRead, Capability::GptParsed],
    },
    OpMeta {
        name: "write",
        static_name: "write",
        caps: &[Capability::StorageWrite, Capability::GptParsed],
    },
    OpMeta {
        name: "erase",
        static_name: "erase",
        caps: &[Capability::StorageWrite, Capability::GptParsed],
    },
    OpMeta {
        name: "vbmeta",
        static_name: "vbmeta",
        caps: &[Capability::StorageWrite, Capability::GptParsed],
    },
    OpMeta {
        name: "seccfg",
        static_name: "seccfg",
        caps: &[
            Capability::StorageRead,
            Capability::StorageWrite,
            Capability::GptParsed,
        ],
    },
    OpMeta {
        name: "unlock",
        static_name: "unlock",
        caps: &[
            Capability::StorageRead,
            Capability::StorageWrite,
            Capability::GptParsed,
        ],
    },
    OpMeta {
        name: "fs_shell",
        static_name: "fs_shell",
        caps: &[Capability::StorageRead, Capability::GptParsed],
    },
    OpMeta {
        name: "rpmb",
        static_name: "rpmb",
        caps: &[Capability::RpmbAccess],
    },
];

/// op name → required capabilities (shared by CLI `plan` and `exec` to avoid drift).
pub fn required_caps(op: &str) -> Option<CapabilitySet> {
    let meta = OP_REGISTRY.iter().find(|m| m.name == op)?;
    let mut set = CapabilitySet::EMPTY;
    for c in meta.caps {
        set.insert(*c);
    }
    Some(set)
}

/// op name → `'static` name (needed by the decision log).
pub fn op_static_name(op: &str) -> &'static str {
    OP_REGISTRY
        .iter()
        .find(|m| m.name == op)
        .map(|m| m.static_name)
        .unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m0_partition_roles_and_write_levels() {
        use crate::auth::{Confidence, Operation, Role};
        let check = |name: &str, role: Role| {
            let (r, conf) = role_for_partition(name);
            assert_eq!(r, role, "role for {name}");
            assert_eq!(conf, Confidence::High, "confidence for {name}");
            crate::auth::required_level(r, Operation::Write, conf)
        };
        // expdb: durable, write L0 (auto)
        assert_eq!(check("expdb", Role::Durable), crate::auth::AuthLevel::Auto);
        // boot: boot image, write L1 (standard)
        assert_eq!(
            check("boot_a", Role::BootImage),
            crate::auth::AuthLevel::Standard
        );
        // super: dynamic, write L1
        assert_eq!(
            check("super", Role::Dynamic),
            crate::auth::AuthLevel::Standard
        );
        // lk: boot chain, write L2 (elevated)
        assert_eq!(
            check("lk", Role::BootChain),
            crate::auth::AuthLevel::Elevated
        );
        // rpmb: L3 (critical)
        assert_eq!(check("rpmb", Role::Rpmb), crate::auth::AuthLevel::Critical);
    }

    #[test]
    fn m0_unknown_partition_write_is_critical() {
        use crate::auth::{Confidence, Operation, Role};
        let (r, conf) = role_for_partition("vendor_custom_magic_loader");
        assert_eq!(r, Role::Unknown);
        assert_eq!(conf, Confidence::Unknown);
        assert_eq!(
            crate::auth::required_level(r, Operation::Write, conf),
            crate::auth::AuthLevel::Critical
        );
    }

    #[test]
    fn printgpt_is_read_only() {
        let r = required_caps("printgpt").unwrap();
        assert!(r.contains(Capability::StorageRead));
        assert!(r.contains(Capability::GptParsed));
        assert!(
            !r.contains(Capability::StorageWrite),
            "printgpt should not require write capability"
        );
    }

    /// Partition names that merely end in a/b must not be treated as slot suffixes (e.g. `userdata` → `userdat`).
    #[test]
    fn critical_partition_names_with_trailing_a_or_b() {
        for name in ["userdata", "nvdata", "para", "data", "nvdata_bak"] {
            let expect = name != "nvdata_bak"; // bak is not listed; this only ensures no panic
            assert_eq!(
                is_critical_partition(name),
                expect,
                "{} critical-partition verdict is wrong",
                name
            );
        }
        // Slot-suffixed names still match
        assert!(is_critical_partition("boot_a"));
        assert!(is_critical_partition("boot_b"));
        assert!(is_critical_partition("vbmeta_system_b"));
        assert!(is_critical_partition("lk"));
        // Normal partitions must not trip the check
        assert!(!is_critical_partition("vendor"));
        assert!(!is_critical_partition("system"));
    }

    #[test]
    fn irreversible_set_is_a_subset_of_critical() {
        for name in [
            "preloader",
            "preloader_backup",
            "seccfg",
            "nvram",
            "nvdata",
            "nvcfg",
            "persist",
            "proinfo",
            "protect1",
            "protect2",
            "frp",
        ] {
            assert!(
                is_critical_partition(name),
                "{} should be a critical partition",
                name
            );
            assert!(
                is_irreversible_partition(name),
                "{} should be unrecoverable",
                name
            );
            assert_eq!(danger_for_partition(name), Danger::Irreversible);
        }
        // boot is critical but recoverable (just flash it back)
        assert!(is_critical_partition("boot_a"));
        assert!(!is_irreversible_partition("boot_a"));
        assert_eq!(danger_for_partition("boot_a"), Danger::High);
    }

    #[test]
    fn unknown_op_has_no_caps() {
        assert!(required_caps("nope").is_none());
        assert_eq!(op_static_name("nope"), "unknown");
    }

    /// The `required_caps(op)` table must match each `Op::required_caps()` bit for bit.
    ///
    /// If the two definitions drift, `plan` (table-driven) and `exec` (trait-driven) report
    /// different capability gaps for the same operation, and the planned steps go wrong.
    #[test]
    fn capability_table_matches_each_op() {
        let ops: Vec<(&str, CapabilitySet)> = vec![
            ("printgpt", printgpt::PrintGptOp.required_caps()),
            (
                "read",
                read::ReadOp {
                    part: "boot_a".into(),
                    out: "x".into(),
                }
                .required_caps(),
            ),
            (
                "write",
                write::WriteOp {
                    part: "boot_a".into(),
                    file: "x".into(),
                    verify: false,
                }
                .required_caps(),
            ),
            (
                "erase",
                erase::EraseOp {
                    part: "boot_a".into(),
                    check: true,
                }
                .required_caps(),
            ),
            (
                "seccfg",
                seccfg::SeccfgOp {
                    action: seccfg::SeccfgAction::Unlock,
                }
                .required_caps(),
            ),
            ("vbmeta", vbmeta::VbmetaOp { mode: 3 }.required_caps()),
            ("unlock", unlock::UnlockOp.required_caps()),
            (
                "fs_shell",
                fsshell::FsShellOp {
                    target: fsshell::FsTarget::Boot,
                    file: None,
                    action: fsshell::FsAction::Info,
                    metadata_key: None,
                }
                .required_caps(),
            ),
        ];
        for (name, want) in ops {
            let got = required_caps(name)
                .unwrap_or_else(|| panic!("{} has no registered capability", name));
            assert_eq!(
                got, want,
                "{} capability table does not match the Op implementation",
                name
            );
            assert_eq!(op_static_name(name), name);
        }
    }
}
