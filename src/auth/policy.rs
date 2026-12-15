//! Three-dimensional authorization policy: level = f(role, operation, confidence).
//!
//! This is the single source of truth for "how much authorization does this
//! action need". It is deliberately pure so it can be mechanically checked
//! against the Lean model in `formal/AuthFormal` and exhaustively unit-tested.
//!
//! Invariants (mirrored by Lean theorems):
//! 1. Monotonic in uncertainty: lower confidence never lowers the requirement.
//! 2. Fail-closed: `Unknown` role performing write/erase/format/poke requires
//!    `Critical`; a write/erase on an unidentifiable resource is never auto.
//! 3. Operation order: `Read <= Write <= Erase/Format <= Poke` for a fixed role
//!    and confidence; `Peek` (arbitrary-address read) is a raw-memory primitive.
//! 4. Override can only tighten or clarify `Unknown`, never downgrade a known
//!    high-risk role.

use super::role::{AuthLevel, Confidence, Operation, Role};

/// Base level for a fully-identified (High confidence) role/operation pair.
/// Derived from the user's explicit grading:
/// - expdb (Durable): read/write Auto, erase Standard
/// - boot/super (BootImage/Dynamic): read Auto, write Standard, erase Elevated
/// - lk/seccfg/preloader-write (BootChain/SecCfg): write Elevated, erase Critical
/// - rpmb / raw memory: Critical
fn base_level(role: Role, op: Operation) -> AuthLevel {
    use AuthLevel::*;
    use Operation::*;
    match (role, op) {
        // Public reads: firmware, logs, boot image and dynamic container.
        (Role::Firmware, Read)
        | (Role::Durable, Read)
        | (Role::Dynamic, Read)
        | (Role::BootImage, Read)
        // Rewritable but non-critical payloads.
        | (Role::Firmware, Write)
        | (Role::Durable, Write) => Auto,
        (Role::Firmware, Erase)
        | (Role::Firmware, Format)
        | (Role::Durable, Erase)
        | (Role::Durable, Format) => Standard,

        // Dynamic (super) / boot image: normal update path.
        (Role::Dynamic, Write) | (Role::BootImage, Write) => Standard,
        (Role::Dynamic, Erase)
        | (Role::Dynamic, Format)
        | (Role::BootImage, Erase)
        | (Role::BootImage, Format) => Elevated,

        // Boot chain / seccfg / rpmb / nvram: bricking or security critical.
        (Role::BootChain, Read) | (Role::SecCfg, Read) | (Role::Nvram, Read) => Standard,
        (Role::BootChain, Write) | (Role::SecCfg, Write) | (Role::Nvram, Write) => Elevated,
        (Role::BootChain, Erase)
        | (Role::BootChain, Format)
        | (Role::SecCfg, Erase)
        | (Role::SecCfg, Format)
        | (Role::Nvram, Erase)
        | (Role::Nvram, Format) => Critical,

        // User data: privacy — reads are Elevated, destructive is Critical.
        (Role::UserData, Read) | (Role::UserData, Write) => Elevated,
        (Role::UserData, Erase) | (Role::UserData, Format) => Critical,

        // RPMB is always critical.
        (Role::Rpmb, _) => Critical,

        // Unknown role: only plain reads stay Elevated (privacy); every other
        // operation — including raw peek — is Critical (fail-closed).
        (Role::Unknown, Read) => Elevated,
        (Role::Unknown, _) => Critical,

        // Any other role's peek/poke is governed solely by `raw_memory_floor`.
        (_, Operation::Peek) | (_, Operation::Poke) => Auto,
    }
    .max(raw_memory_floor(op))
}

/// Arbitrary-address primitives never drop below Elevated (peek) / Critical (poke).
fn raw_memory_floor(op: Operation) -> AuthLevel {
    match op {
        Operation::Peek => AuthLevel::Elevated,
        Operation::Poke => AuthLevel::Critical,
        _ => AuthLevel::Auto,
    }
}

/// Confidence penalty (in level ranks). Lower confidence raises the requirement.
fn confidence_penalty(confidence: Confidence) -> u8 {
    match confidence {
        Confidence::High => 0,
        Confidence::Medium => 1,
        Confidence::Low => 2,
        Confidence::Unknown => 3,
    }
}

/// Required authorization level for a (role, operation, confidence) triple.
///
/// Invariants (mirrored by the Lean model, see formal/AuthFormal):
/// 1. Lower confidence => level never decreases.
/// 2. Unknown role + state-changing/raw op => Critical (fail-closed).
/// 3. Operation partial order: Read <= Write <= Erase/Format <= Poke.
///
/// `Peek` (arbitrary-address read) is treated as a raw-memory primitive.
pub fn required_level(role: Role, op: Operation, confidence: Confidence) -> AuthLevel {
    let base = base_level(role, op).rank();
    // Low confidence tightens, but never past Critical.
    let adjusted = base.saturating_add(confidence_penalty(confidence)).min(3);
    let mut level = AuthLevel::from_rank(adjusted);

    // Fail-closed hard rules, independent of the arithmetic above.
    if confidence == Confidence::Unknown && op != Operation::Read {
        level = level.max(AuthLevel::Critical);
    }
    if role == Role::Unknown && op.is_state_changing() {
        level = level.max(AuthLevel::Critical);
    }
    // Raw memory primitives have an absolute floor.
    level = level.max(raw_memory_floor(op));
    level
}

/// Build a capability from an identification result and an operation.
pub fn capability_for(
    id: &super::identify::Identification,
    resource: super::role::Resource,
    op: Operation,
) -> super::role::Capability {
    let level = required_level(id.role, op, id.confidence);
    super::role::Capability::new(level, resource, op)
}

/// An expert override may tighten or clarify, but must never lower the level
/// that the fused identification already requires (no downgrade backdoor).
pub fn apply_override(base: AuthLevel, override_level: Option<AuthLevel>) -> AuthLevel {
    match override_level {
        Some(l) => base.max(l),
        None => base,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AuthLevel::*;

    #[test]
    fn example_partition_levels_match_spec() {
        // expdb: read/write Auto, erase Standard
        assert_eq!(
            required_level(Role::Durable, Operation::Read, Confidence::High),
            Auto
        );
        assert_eq!(
            required_level(Role::Durable, Operation::Write, Confidence::High),
            Auto
        );
        assert_eq!(
            required_level(Role::Durable, Operation::Erase, Confidence::High),
            Standard
        );
        // boot/super: read Auto, write Standard, erase Elevated
        assert_eq!(
            required_level(Role::BootImage, Operation::Read, Confidence::High),
            Auto
        );
        assert_eq!(
            required_level(Role::BootImage, Operation::Write, Confidence::High),
            Standard
        );
        assert_eq!(
            required_level(Role::BootImage, Operation::Erase, Confidence::High),
            Elevated
        );
        // lk/seccfg: write Elevated, erase Critical
        assert_eq!(
            required_level(Role::BootChain, Operation::Write, Confidence::High),
            Elevated
        );
        assert_eq!(
            required_level(Role::SecCfg, Operation::Erase, Confidence::High),
            Critical
        );
        // rpmb: always Critical
        assert_eq!(
            required_level(Role::Rpmb, Operation::Read, Confidence::High),
            Critical
        );
    }

    #[test]
    fn confidence_lower_never_decreases_level() {
        for role in [
            Role::Firmware,
            Role::BootImage,
            Role::BootChain,
            Role::UserData,
            Role::SecCfg,
        ] {
            for op in [
                Operation::Read,
                Operation::Write,
                Operation::Erase,
                Operation::Poke,
            ] {
                let high = required_level(role, op, Confidence::High).rank();
                let med = required_level(role, op, Confidence::Medium).rank();
                let low = required_level(role, op, Confidence::Low).rank();
                let unk = required_level(role, op, Confidence::Unknown).rank();
                assert!(high <= med, "{role:?} {op:?}");
                assert!(med <= low, "{role:?} {op:?}");
                assert!(low <= unk, "{role:?} {op:?}");
            }
        }
    }

    #[test]
    fn unknown_role_mutating_is_critical() {
        for op in [
            Operation::Write,
            Operation::Erase,
            Operation::Format,
            Operation::Poke,
            Operation::Peek,
        ] {
            assert_eq!(
                required_level(Role::Unknown, op, Confidence::High),
                Critical,
                "{op:?}"
            );
        }
        assert_eq!(
            required_level(Role::Unknown, Operation::Read, Confidence::High),
            Elevated
        );
    }

    #[test]
    fn operation_partial_order_holds_for_all_roles() {
        let roles = [
            Role::Firmware,
            Role::Durable,
            Role::Dynamic,
            Role::BootImage,
            Role::BootChain,
            Role::SecCfg,
            Role::Nvram,
            Role::UserData,
            Role::Rpmb,
            Role::Unknown,
        ];
        for role in roles {
            for conf in [
                Confidence::High,
                Confidence::Medium,
                Confidence::Low,
                Confidence::Unknown,
            ] {
                let read = required_level(role, Operation::Read, conf).rank();
                let write = required_level(role, Operation::Write, conf).rank();
                let erase = required_level(role, Operation::Erase, conf).rank();
                let poke = required_level(role, Operation::Poke, conf).rank();
                assert!(read <= write, "{role:?} {conf:?}");
                assert!(write <= erase, "{role:?} {conf:?}");
                assert!(erase <= poke, "{role:?} {conf:?}");
            }
        }
    }

    #[test]
    fn peek_and_poke_respect_raw_memory_floor() {
        assert_eq!(
            required_level(Role::Firmware, Operation::Poke, Confidence::High),
            Critical
        );
        assert!(required_level(Role::Firmware, Operation::Peek, Confidence::High) >= Elevated);
    }

    #[test]
    fn override_cannot_downgrade() {
        let base = required_level(Role::SecCfg, Operation::Write, Confidence::High);
        assert_eq!(base, Elevated);
        // Attempting to "clarify" with a lower level must not downgrade.
        assert_eq!(apply_override(base, Some(Auto)), Elevated);
        // Tightening is allowed.
        assert_eq!(apply_override(base, Some(Critical)), Critical);
    }

    #[test]
    fn capability_level_is_computed_not_trusted() {
        let id = super::super::identify::Identification {
            role: Role::BootImage,
            confidence: Confidence::Low,
            evidence: vec![],
        };
        let cap = capability_for(
            &id,
            super::super::role::Resource::Partition("loader".into()),
            Operation::Write,
        );
        // BootImage/Write base is Standard(1); Low confidence penalty 2
        // saturates to Critical(3) — an unidentified-context write fails closed.
        assert_eq!(cap.level, Critical);
        assert_eq!(cap.operation, Operation::Write);
    }
}
