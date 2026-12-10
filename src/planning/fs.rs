//! FsPlanner — intelligent orchestration of filesystem read / write / erase.
//!
//! The filesystem *primitives* are delegated to `fs_toolkit-rs` through the
//! `fskit::fs_backend::FsBackend` contract (currently an `Unsupported` stub in
//! this crate). This planner does NOT implement any filesystem logic; it only
//! decides, stability-first, **which phase** should be attempted next given the
//! current frame, and with what weighted confidence.
//!
//! Stability-first rules specific to this domain:
//! - read/detect phases are cheap and safe (low process weight) → attempted first;
//! - write/erase phases are high process weight and are only feasible when the
//!   target capability is actually in the gap and a backend is attached;
//! - a missing backend is never fabricated: every candidate is `feasible=false`
//!   with an explicit `unsupported` reason, so `Frame::choose` returns `None`.

use crate::core::capability::{Capability, CapabilitySet};
use crate::fskit::types::FsKind;

use super::StrategyPlanner;
use super::frame::{Candidate, Frame, PlanDomain};
use super::weights::TriWeights;

/// Whether a real filesystem backend is attached. `false` = contract stub only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendMode {
    /// No backend wired (the current crate state): read/write/erase all unsupported.
    ContractOnly,
    /// A real `fs_toolkit-rs` backend is attached and can serve operations.
    Attached,
}

/// Filesystem operations this planner can order, with honest weight metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FsOp {
    Detect,
    Read,
    Write,
    Erase,
}

impl FsOp {
    const fn phase(self) -> &'static str {
        match self {
            Self::Detect => "detect",
            Self::Read => "read",
            Self::Write => "write",
            Self::Erase => "erase",
        }
    }

    /// (trigger, process, est_ms) — derived from safety profile of the operation.
    const fn weights(self) -> (u8, u8, u32) {
        match self {
            // Detection is a pure header read: very reliable, very cheap.
            Self::Detect => (90, 10, 50),
            // Read is non-destructive: reliable, low cost.
            Self::Read => (85, 20, 200),
            // Write mutates an image: needs backend + target in gap.
            Self::Write => (70, 65, 800),
            // Erase is destructive and irreversible: heaviest penalty.
            Self::Erase => (50, 92, 1200),
        }
    }
}

pub struct FsPlanner {
    backend: BackendMode,
}

impl Default for FsPlanner {
    fn default() -> Self {
        Self::new(BackendMode::ContractOnly)
    }
}

impl FsPlanner {
    pub fn new(backend: BackendMode) -> Self {
        Self { backend }
    }

    /// Best-effort filesystem kind hint from the state (name/protocol only). Never fabricates.
    fn kind_hint(frame: &Frame<'_>) -> FsKind {
        let n = frame.state.name.to_ascii_lowercase();
        if n.contains("erofs") {
            FsKind::Erofs
        } else if n.contains("f2fs") {
            FsKind::F2fs
        } else if n.contains("ext4") {
            FsKind::Ext4
        } else {
            FsKind::Unknown
        }
    }

    fn op_feasible(&self, op: FsOp, frame: &Frame<'_>) -> (bool, String) {
        if self.backend == BackendMode::ContractOnly {
            return (
                false,
                "fs_toolkit-rs backend not wired (contract stub); real read/write/erase unsupported".to_string(),
            );
        }
        match op {
            FsOp::Detect => (true, "Backend connected: probe-capable type".to_string()),
            FsOp::Read
                if frame.gap.contains(Capability::StorageRead)
                    || frame.acquired.contains(Capability::StorageRead) =>
            {
                (true, "Backend connected: read-only, non-destructive".to_string())
            }
            FsOp::Read => (false, "Read capability is not in the target gap".to_string()),
            FsOp::Write if frame.gap.contains(Capability::StorageWrite) => {
                (true, "Backend connected: write target is in the gap; user confirmation still required".to_string())
            }
            FsOp::Write => (false, "Write capability is not in the target gap".to_string()),
            FsOp::Erase => (
                false,
                "Erase is irreversible: it must be explicitly requested and safely confirmed; automatic planning never selects it".to_string(),
            ),
        }
    }
}

impl StrategyPlanner for FsPlanner {
    fn domain(&self) -> PlanDomain {
        PlanDomain::Fs
    }

    fn candidates(&self, frame: &Frame<'_>) -> Vec<Candidate> {
        let kind = Self::kind_hint(frame);
        FsOp::ALL
            .iter()
            .copied()
            .map(|op| {
                let (trigger, process, est_ms) = op.weights();
                let (feasible, why) = self.op_feasible(op, frame);
                // Result weight: closer to the goal when the op grants a needed capability.
                let result = match op {
                    FsOp::Detect => 30,
                    FsOp::Read => 55,
                    FsOp::Write => 75,
                    FsOp::Erase => 90,
                };
                Candidate::new(
                    format!("fs:{}:{}", kind.as_str(), op.phase()),
                    PlanDomain::Fs,
                    op.phase(),
                    TriWeights::new(trigger, process, result),
                    est_ms,
                    feasible,
                    format!("{} ({})", why, kind.as_str()),
                )
            })
            .collect()
    }

    fn gain_of(&self, candidate: &Candidate) -> CapabilitySet {
        match candidate.phase {
            "read" | "detect" => CapabilitySet::from(Capability::StorageRead),
            "write" => CapabilitySet::from(Capability::StorageWrite),
            // Erase grants no capability and is never auto-selected.
            _ => CapabilitySet::EMPTY,
        }
    }
}

impl FsOp {
    const ALL: [FsOp; 4] = [FsOp::Detect, FsOp::Read, FsOp::Write, FsOp::Erase];
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::device::DeviceState;

    fn frame() -> Frame<'static> {
        let s = Box::leak(Box::new(DeviceState::default()));
        Frame::new(
            s,
            CapabilitySet::EMPTY,
            CapabilitySet::from(Capability::StorageRead),
            0,
        )
    }

    #[test]
    fn contract_only_returns_no_feasible_step() {
        let f = frame();
        let p = FsPlanner::default();
        let cands = p.candidates(&f);
        assert!(cands.iter().all(|c| !c.feasible));
        assert!(
            f.choose(&cands).is_none(),
            "A contract stub must not fabricate success"
        );
    }

    #[test]
    fn attached_backend_prefers_detect_then_read() {
        let f = frame();
        let p = FsPlanner::new(BackendMode::Attached);
        let cands = p.candidates(&f);
        let choice = f.choose(&cands).unwrap();
        assert_eq!(choice.selected.phase, "detect");
    }

    #[test]
    fn erase_never_auto_feasible_even_when_attached() {
        let f = frame();
        let p = FsPlanner::new(BackendMode::Attached);
        let cands = p.candidates(&f);
        let erase = cands.iter().find(|c| c.phase == "erase").unwrap();
        assert!(!erase.feasible);
        assert!(erase.why.contains("irreversible"));
    }

    #[test]
    fn weight_order_is_read_before_write_before_erase() {
        assert!((FsOp::Read.weights().1) < FsOp::Write.weights().1);
        assert!((FsOp::Write.weights().1) < FsOp::Erase.weights().1);
    }
}
