//! Unit tests for operation metadata, roles and privilege levels.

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
        let got =
            required_caps(name).unwrap_or_else(|| panic!("{} has no registered capability", name));
        assert_eq!(
            got, want,
            "{} capability table does not match the Op implementation",
            name
        );
        assert_eq!(op_static_name(name), name);
    }
}
