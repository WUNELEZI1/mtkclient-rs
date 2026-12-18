//! Built-in declarative recipes (M1).
//!
//! These translate verified operational knowledge (notably the ZYB three-stage
//! recovery: `read boot → vbmeta → erase_data`) into capability-carrying steps.
//! They are *advisory by default*: the CLI renders the plan and requires an
//! explicit `--apply` to run it through the authorization sandbox and the ops
//! sink. Built-ins never bypass M0 — a write step still derives its level from
//! role/op/confidence and must be granted by the authorizer.

use super::model::{OpIntent, Recipe, Step, StepBuilder};
use crate::auth::{AuthLevel, Confidence, Operation, Resource, Role};

fn read_partition(id: &str, part: &str, out: &str, desc: &str) -> Step {
    StepBuilder::new(id, format!("r {part} {out}"))
        .describe(desc)
        .intent(OpIntent::read(
            Role::BootImage,
            Resource::Partition(part.to_string()),
        ))
        .build()
}

/// ZYB "no boot / red AVB text" three-stage recovery.
///
/// Ordering is safety-critical and encoded as step order:
/// 1. read `boot_a` back up (reversible anchor);
/// 2. patch vbmeta to disable verification (`zyb vbmeta 0`) — must not be skipped;
/// 3. erase userdata (factory reset) — irreversible, L3.
///
/// The `doctor`/`fix` advisory layer prints the same sequence; this recipe
/// makes it executable under the transaction engine with explicit authorization.
pub fn zyb_three_stage_recovery() -> Recipe {
    let steps = vec![
        read_partition(
            "backup-boot",
            "boot_a",
            "boot_a.img",
            "Back up boot_a before any change",
        ),
        StepBuilder::new("patch-vbmeta", "zyb vbmeta 0")
            .describe("Disable AVB verification in vbmeta (do not skip)")
            .intent(OpIntent::new(
                Role::BootChain,
                Operation::Write,
                Confidence::High,
                Resource::Partition("vbmeta".into()),
            ))
            // Belt-and-suspenders: the policy already derives Elevated here; the
            // recipe locks that floor so a future policy edit cannot weaken it.
            .min_level(AuthLevel::Elevated)
            .build(),
        StepBuilder::new("erase-data", "zyb erase_data")
            .describe("Factory reset userdata (irreversible, L3 critical)")
            .intent(OpIntent::new(
                Role::UserData,
                Operation::Erase,
                Confidence::High,
                Resource::Partition("userdata".into()),
            ))
            // Lock the authorization floor at Critical independently of policy.
            .min_level(AuthLevel::Critical)
            .warn(
                "PERMANENT DATA LOSS: this erases the userdata partition, including photos, \
                 messages, accounts and apps. It cannot be undone. Do not run it unless the \
                 user has been told and explicitly consented; back up important data first.",
            )
            .build(),
    ];
    Recipe::new(
        "zyb-three-stage",
        "ZYB no-boot / red-AVB recovery: backup boot, disable vbmeta, wipe data (ordered)",
    )
    .with_steps(steps)
}

/// A read-only backup recipe: safe, all-L0, fully reversible (no writes at all).
pub fn backup_boot_and_vbmeta() -> Recipe {
    let steps = vec![
        read_partition(
            "read-boot-a",
            "boot_a",
            "boot_a.img",
            "Read boot_a to a local image",
        ),
        read_partition(
            "read-boot-b",
            "boot_b",
            "boot_b.img",
            "Read boot_b to a local image",
        ),
        StepBuilder::new("read-vbmeta", "r vbmeta vbmeta.img")
            .describe("Read vbmeta for offline inspection")
            .intent(OpIntent::read(
                Role::BootChain,
                Resource::Partition("vbmeta".into()),
            ))
            .build(),
    ];
    Recipe::new(
        "backup-boot",
        "Read boot_a / boot_b / vbmeta into local images (read-only)",
    )
    .with_steps(steps)
}

/// A generic image-update recipe with a reversible backup-prefix: capture the
/// old image first, then write the new one. Undo of the write restores the
/// captured image (the sink is expected to honor `undo` against its backup).
pub fn update_boot_with_backup() -> Recipe {
    let steps = vec![
        read_partition(
            "snapshot-boot",
            "boot_a",
            "boot_a.bak",
            "Snapshot current boot_a",
        ),
        // Make the write reversible by restoring the snapshot on undo, using
        // the builder API so the undo intent stays declarative.
        StepBuilder::new("flash-boot", "w boot_a boot_a.new.img")
            .describe("Write the new boot_a image")
            .intent(OpIntent::new(
                Role::BootImage,
                Operation::Write,
                Confidence::High,
                Resource::Partition("boot_a".into()),
            ))
            .reversible("w boot_a boot_a.bak")
            .build(),
    ];
    Recipe::new(
        "update-boot",
        "Snapshot then update boot_a with an undo path",
    )
    .with_steps(steps)
}

/// All built-in recipes by name (owned clones for registry use).
pub fn all() -> Vec<Recipe> {
    vec![
        zyb_three_stage_recovery(),
        backup_boot_and_vbmeta(),
        update_boot_with_backup(),
    ]
}

/// Resolve a built-in recipe by name (case-insensitive).
pub fn get(name: &str) -> Option<Recipe> {
    let key = name.trim().to_ascii_lowercase();
    all()
        .into_iter()
        .find(|r| r.name.eq_ignore_ascii_case(&key))
}
