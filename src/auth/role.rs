//! Core vocabulary for the authorization sandbox.
//!
//! Authorization is decided by *role*, *operation* and *confidence* — never by
//! partition name alone. Vendors regularly rename or customise partitions (an
//! empty `boot`, a `loader` partition that actually carries the kernel), so a
//! name-only table is both unsafe and unreliable. The types here are the pure,
//! dependency-free vocabulary shared by identification and policy.

/// Functional role of a partition or device resource.
///
/// Roles are intentionally coarse: they describe what a resource *is*, not
/// what it is called. Identification from raw signals lives in `identify.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// Boot chain: preloader / lk / custom loader. Bricking risk is highest.
    BootChain,
    /// A boot/recovery/kernel image whose content magic is `ANDROID!`.
    BootImage,
    /// Security configuration (seccfg) controlling lock state.
    SecCfg,
    /// Replay-protected memory block.
    Rpmb,
    /// User data — privacy sensitive even for reads.
    UserData,
    /// NVRAM / persist / calibration data.
    Nvram,
    /// Dynamic partitions container (`super`).
    Dynamic,
    /// Durable logs: expdb / log / cache. Generally safe to rewrite.
    Durable,
    /// Read-only firmware payloads (system / vendor / product).
    Firmware,
    /// Unrecognised resource. Never granted a low level for state changes.
    Unknown,
}

impl Role {
    /// Short stable label used in audit lines and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::BootChain => "boot-chain",
            Role::BootImage => "boot-image",
            Role::SecCfg => "seccfg",
            Role::Rpmb => "rpmb",
            Role::UserData => "userdata",
            Role::Nvram => "nvram",
            Role::Dynamic => "dynamic",
            Role::Durable => "durable",
            Role::Firmware => "firmware",
            Role::Unknown => "unknown",
        }
    }
}

/// How certain identification is. Drives fail-closed tightening: the lower the
/// confidence, the higher the required authorization level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// No usable signal at all.
    Unknown = 0,
    /// A single weak (name/layout) hint, or conflicting strong signals.
    Low = 1,
    /// Several weak hints agreeing, or one strong hint plus a weak corroboration.
    Medium = 2,
    /// A verified strong signal (magic / GPT type GUID / explicit user override).
    High = 3,
}

impl Confidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Confidence::Unknown => "unknown",
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

/// The kind of operation being authorized.
///
/// The `Ord`-like strength captured by `strength()` is the operation partial
/// order `Read <= Write <= Erase/Format <= Poke`, with `Peek` (arbitrary-address
/// read) treated as a low-level primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    /// Ordinary read of a recognised partition.
    Read,
    /// Ordinary write of a recognised partition.
    Write,
    /// Block erase of a recognised partition.
    Erase,
    /// Filesystem format of a recognised partition.
    Format,
    /// Arbitrary-address read (`peek`) — a low-level primitive.
    Peek,
    /// Arbitrary-address write (`poke`) — a low-level primitive.
    Poke,
}

impl Operation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Operation::Read => "read",
            Operation::Write => "write",
            Operation::Erase => "erase",
            Operation::Format => "format",
            Operation::Peek => "peek",
            Operation::Poke => "poke",
        }
    }

    /// True for operations that mutate device state.
    pub const fn is_state_changing(self) -> bool {
        !matches!(self, Operation::Read | Operation::Peek)
    }

    /// True for arbitrary-address low-level primitives.
    pub const fn is_raw_memory(self) -> bool {
        matches!(self, Operation::Peek | Operation::Poke)
    }

    /// Rank in the operation partial order. Higher means intrinsically riskier.
    pub const fn strength(self) -> u8 {
        match self {
            Operation::Read => 0,
            Operation::Write => 1,
            Operation::Erase | Operation::Format => 2,
            Operation::Peek | Operation::Poke => 3,
        }
    }
}

/// Authorization level. Ordered so that `Critical` is the strictest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthLevel {
    /// L0 — automatic; audit only.
    Auto = 0,
    /// L1 — simple confirmation.
    Standard = 1,
    /// L2 — elevated confirmation (partition name + second confirm / token).
    Elevated = 2,
    /// L3 — strict confirmation (full fingerprint / hardware token).
    Critical = 3,
}

impl AuthLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            AuthLevel::Auto => "L0-auto",
            AuthLevel::Standard => "L1-standard",
            AuthLevel::Elevated => "L2-elevated",
            AuthLevel::Critical => "L3-critical",
        }
    }

    /// Build from a clamped numeric rank (0..=3).
    pub const fn from_rank(rank: u8) -> Self {
        match rank {
            0 => AuthLevel::Auto,
            1 => AuthLevel::Standard,
            2 => AuthLevel::Elevated,
            _ => AuthLevel::Critical,
        }
    }

    pub const fn rank(self) -> u8 {
        self as u8
    }
}

/// The resource an operation targets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Resource {
    /// A named partition.
    Partition(String),
    /// A raw byte address (peek/poke).
    RawAddress(u64),
    /// A slot inside RPMB.
    RpmbSlot(u32),
    /// Direct DA-memory access.
    DaMemory,
}

impl Resource {
    /// Stable audit label.
    pub fn label(&self) -> String {
        match self {
            Resource::Partition(name) => format!("partition:{name}"),
            Resource::RawAddress(addr) => format!("addr:0x{addr:08X}"),
            Resource::RpmbSlot(slot) => format!("rpmb-slot:{slot}"),
            Resource::DaMemory => "da-memory".to_string(),
        }
    }
}

/// A single authorization capability: what level is required to perform which
/// operation on which resource. The `level` is filled by `policy::required_level`
/// and is not trusted input — callers must recompute it before granting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub level: AuthLevel,
    pub resource: Resource,
    pub operation: Operation,
}

impl Capability {
    pub fn new(level: AuthLevel, resource: Resource, operation: Operation) -> Self {
        Self {
            level,
            resource,
            operation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_strength_follows_partial_order() {
        assert!(Operation::Read.strength() < Operation::Write.strength());
        assert!(Operation::Write.strength() < Operation::Erase.strength());
        assert_eq!(Operation::Erase.strength(), Operation::Format.strength());
        assert!(Operation::Format.strength() < Operation::Poke.strength());
    }

    #[test]
    fn state_changing_and_raw_memory_flags() {
        assert!(!Operation::Read.is_state_changing());
        assert!(!Operation::Peek.is_state_changing());
        assert!(Operation::Write.is_state_changing());
        assert!(Operation::Erase.is_state_changing());
        assert!(Operation::Poke.is_state_changing());
        assert!(Operation::Peek.is_raw_memory());
        assert!(Operation::Poke.is_raw_memory());
        assert!(!Operation::Read.is_raw_memory());
    }

    #[test]
    fn auth_level_rank_roundtrip() {
        for rank in 0..=3u8 {
            assert_eq!(AuthLevel::from_rank(rank).rank(), rank);
        }
        assert!(AuthLevel::Auto < AuthLevel::Standard);
        assert!(AuthLevel::Standard < AuthLevel::Elevated);
        assert!(AuthLevel::Elevated < AuthLevel::Critical);
    }

    #[test]
    fn confidence_orders_from_unknown_to_high() {
        assert!(Confidence::Unknown < Confidence::Low);
        assert!(Confidence::Low < Confidence::Medium);
        assert!(Confidence::Medium < Confidence::High);
    }
}
