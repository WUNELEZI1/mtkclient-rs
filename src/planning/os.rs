//! OsAdaptPlanner — adapt strategy to the currently running OS and device.
//!
//! "Current runtime OS" has two layers this planner reasons about:
//! - **host OS** (where this tool runs): `linux` / `windows` / `macos` —
//!   decides USB driver, port naming and shell quoting;
//! - **target OS** (on the device): inferred from protocol/partitions —
//!   Android (Linux kernel) is the common case; decides path separators and
//!   which filesystem conventions apply.
//!
//! The planner emits weighted adaptation steps. All are read-only decisions
//! (no device mutation, no driver installation); the framework picks the most
//! stable adaptation first.

use crate::core::capability::CapabilitySet;
use crate::core::device::{DeviceState, ProtocolVersion};

use super::StrategyPlanner;
use super::frame::{Candidate, Frame, PlanDomain};
use super::weights::TriWeights;

/// Host operating system the tool is running on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    Linux,
    Windows,
    MacOs,
    Unknown,
}

impl HostOs {
    /// Detect from the standard library's compile-time target OS.
    pub fn current() -> Self {
        match std::env::consts::OS {
            "linux" => Self::Linux,
            "windows" => Self::Windows,
            "macos" => Self::MacOs,
            _ => Self::Unknown,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::MacOs => "macos",
            Self::Unknown => "unknown",
        }
    }

    /// USB transport hint (informational; no driver is installed here).
    pub const fn usb_hint(self) -> &'static str {
        match self {
            Self::Linux => "libusb + udev（/dev/ttyACM*）",
            Self::Windows => "WinUSB / libusbK（COM*）",
            Self::MacOs => "libusb（/dev/cu.usbmodem*）",
            Self::Unknown => "Unknown host: using the generic libusb path",
        }
    }
}

/// Target OS inferred from the device snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOs {
    Android,
    Linux,
    Unknown,
}

impl TargetOs {
    pub fn infer(state: &DeviceState) -> Self {
        // A DA/XML (V6) device is Android in practically all MTK cases.
        if state.protocol == ProtocolVersion::V6 || state.da_code != 0 {
            Self::Android
        } else if !state.name.is_empty() {
            Self::Linux
        } else {
            Self::Unknown
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::Linux => "linux",
            Self::Unknown => "unknown",
        }
    }

    pub const fn path_hint(self) -> &'static str {
        match self {
            Self::Android => "Path follows Android FBE (/data, ext4/f2fs/erofs)",
            Self::Linux => "Path follows Linux (/, POSIX separators)",
            Self::Unknown => "Unknown path: no assumption about the partition layout",
        }
    }
}

pub struct OsAdaptPlanner {
    host: HostOs,
}

impl Default for OsAdaptPlanner {
    fn default() -> Self {
        Self::new(HostOs::current())
    }
}

impl OsAdaptPlanner {
    pub fn new(host: HostOs) -> Self {
        Self { host }
    }

    pub fn host(&self) -> HostOs {
        self.host
    }
}

impl StrategyPlanner for OsAdaptPlanner {
    fn domain(&self) -> PlanDomain {
        PlanDomain::OsAdapt
    }

    fn candidates(&self, frame: &Frame<'_>) -> Vec<Candidate> {
        let target = TargetOs::infer(frame.state);
        // Adaptation decisions: identify (cheap/safe) then apply USB + path profile.
        // Trigger is high because these are local facts, not device exploits.
        vec![
            Candidate::new(
                format!("os:{}:identify", self.host.label()),
                PlanDomain::OsAdapt,
                "identify",
                TriWeights::new(95, 10, 30),
                30,
                true,
                format!("host {} / target {}", self.host.label(), target.label()),
            ),
            Candidate::new(
                format!("os:{}:usb", self.host.label()),
                PlanDomain::OsAdapt,
                "usb",
                TriWeights::new(90, 20, 55),
                60,
                true,
                format!("USB adaptation: {}", self.host.usb_hint()),
            ),
            Candidate::new(
                format!("os:{}:path", target.label()),
                PlanDomain::OsAdapt,
                "path",
                TriWeights::new(85, 15, 70),
                80,
                target != TargetOs::Unknown,
                format!("Path adaptation: {}", target.path_hint()),
            ),
        ]
    }

    fn gain_of(&self, _candidate: &Candidate) -> CapabilitySet {
        // OS adaptation informs strategy but grants no device capability.
        CapabilitySet::EMPTY
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_labels_are_stable() {
        assert_eq!(HostOs::Linux.label(), "linux");
        assert_eq!(HostOs::Windows.label(), "windows");
        assert_eq!(HostOs::MacOs.label(), "macos");
        assert!(!HostOs::Windows.usb_hint().is_empty());
    }

    #[test]
    fn target_infer_prefers_protocol() {
        let s = DeviceState {
            protocol: ProtocolVersion::V6,
            ..Default::default()
        };
        assert_eq!(TargetOs::infer(&s), TargetOs::Android);
        let s2 = DeviceState {
            name: "generic".into(),
            ..Default::default()
        };
        assert_eq!(TargetOs::infer(&s2), TargetOs::Linux);
    }

    #[test]
    fn adaptation_candidates_are_read_only() {
        let s = DeviceState {
            protocol: ProtocolVersion::V5,
            da_code: 0x6768,
            ..Default::default()
        };
        let f = Frame::new(&s, CapabilitySet::EMPTY, CapabilitySet::EMPTY, 0);
        let p = OsAdaptPlanner::new(HostOs::Linux);
        let cands = p.candidates(&f);
        assert_eq!(cands.len(), 3);
        assert!(cands.iter().all(|c| p.gain_of(c).is_empty()));
        // Stability-first picks identify over path/usb.
        let choice = f.choose(&cands).unwrap();
        assert_eq!(choice.selected.phase, "identify");
    }

    #[test]
    fn unknown_target_path_is_infeasible() {
        let s = DeviceState::default();
        let f = Frame::new(&s, CapabilitySet::EMPTY, CapabilitySet::EMPTY, 0);
        let p = OsAdaptPlanner::new(HostOs::Unknown);
        let cands = p.candidates(&f);
        let path = cands.iter().find(|c| c.phase == "path").unwrap();
        assert!(!path.feasible);
    }
}
