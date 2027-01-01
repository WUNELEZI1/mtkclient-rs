//! Offline simulation session implementation.
//!
//! Split by responsibility: this file holds the session state and its
//! construction/inspection helpers, `backend` implements the `Session` trait
//! (the capability-driven partition IO path), and `da_ext_tests` covers DA extensions.

mod backend;
#[cfg(test)]
mod chaos_tests;
#[cfg(test)]
#[path = "tests.rs"]
mod da_ext_tests;

use super::DeviceInfo;
use crate::core::capability::CapabilitySet;
use crate::core::device::DeviceState;
use crate::core::device::ProtocolVersion;
use crate::da::engine::{BootToResult, DaEngine, EngineError};
use crate::transport::RetryPolicy;
use mtkvdev::VirtualDevice;

/// Convert the companion emulator's device profile into the host device state.
trait ProfileState {
    fn to_state(&self) -> DeviceState;
}

impl ProfileState for mtkvdev::DeviceProfile {
    fn to_state(&self) -> DeviceState {
        DeviceState {
            hw_code: self.hw_code,
            da_code: self.da_code,
            name: self.name.clone(),
            protocol: if self.v6 {
                ProtocolVersion::V6
            } else {
                ProtocolVersion::V5
            },
            safety: crate::core::safety::SafetyFlags::from_raw(self.safety),
            brom_auth_required: self.brom_auth,
            preloader_patched: self.preloader_patched,
            da_signature_failed: self.da_sig_failed,
            current_slot: self.slot,
            cve_20069_affected: self.cve_20069_affected,
            cve_20069_patched: self.cve_20069_patched,
        }
    }
}

// =============================================================================
// Simulation session
// =============================================================================

/// Offline simulation session.
pub struct SimSession {
    dev: VirtualDevice,
    engine: DaEngine,
    da: Option<Vec<u8>>,
    gpt: Option<Vec<u8>>,
    info: Option<DeviceInfo>,
    state: DeviceState,
    /// Capabilities granted by exploits accepted on the device side (the simulation confirms they took effect)
    granted: CapabilitySet,
    /// Opened storage information (the storage parameter for writes/erases)
    storage: Option<crate::da::engine::StorageInfo>,
    /// Bounded transient-timeout retry policy (kept across reconnects and reloads)
    retry: RetryPolicy,
    /// Whether DA extensions are enabled (decided by the real boot_to + CUSTOM_ACK chain)
    daext: bool,
    /// Protocol result of the most recent boot_to (for diagnostics/test assertions)
    boot_to: Option<BootToResult>,
}

impl SimSession {
    pub fn new(dev: VirtualDevice) -> Self {
        let state = dev.profile.to_state();
        Self {
            dev,
            engine: DaEngine::new(),
            da: None,
            gpt: None,
            info: None,
            state,
            granted: CapabilitySet::EMPTY,
            storage: None,
            retry: RetryPolicy::default(),
            daext: false,
            boot_to: None,
        }
    }

    /// Whether DA extensions are enabled (real state from the simulated chain, not hard-coded).
    /// Diagnostic/test API: the CLI can later hint "extension not enabled -> write performance limited".
    #[allow(dead_code)]
    pub fn daext(&self) -> bool {
        self.daext
    }

    /// Protocol result of the most recent `boot_to(addr=0x4FFF0000, ext_data)`.
    /// Diagnostic/test API: reproduce and locate the status1 error chain.
    #[allow(dead_code)]
    pub fn boot_to_result(&self) -> Option<BootToResult> {
        self.boot_to
    }

    /// Set the transient-timeout retry policy (from `--max-retries`).
    pub fn with_retry(mut self, policy: RetryPolicy) -> Self {
        self.retry = policy;
        self.engine = std::mem::take(&mut self.engine).with_retry(policy);
        self
    }

    /// Inject DA bytes (the simulation skips signature checks but runs the full upload flow).
    pub fn with_da(mut self, da: Vec<u8>) -> Self {
        self.da = Some(da);
        self
    }

    /// Device-side event log (for test assertions / diagnostics).
    pub fn events(&self) -> &[String] {
        &self.dev.events
    }

    /// Save the virtual device flash state (for cross-process resume demos).
    pub fn save_state(&self, path: &str) -> Result<(), String> {
        self.dev.save_state(path)
    }

    /// Load the virtual device flash state.
    pub fn load_state(&mut self, path: &str) -> Result<(), String> {
        self.dev.load_state(path)?;
        self.engine = DaEngine::new().with_retry(self.retry);
        self.gpt = None;
        self.info = None;
        self.storage = None;
        self.daext = false;
        self.boot_to = None;
        Ok(())
    }

    #[cfg(test)]
    /// Simulate a replug: protocol state is reset, flash contents are kept (for resume tests).
    pub fn replug(&mut self) {
        self.dev.replug();
        self.engine = DaEngine::new().with_retry(self.retry);
        self.gpt = None;
        self.info = None;
        self.storage = None;
        self.daext = false;
        self.boot_to = None;
    }

    fn map_err(e: EngineError) -> String {
        e.to_string()
    }
}

impl SimSession {
    fn ensure_storage(&mut self) -> Result<crate::da::engine::StorageInfo, String> {
        if let Some(s) = self.storage {
            return Ok(s);
        }
        let s = self.engine.query_storage(&mut self.dev).unwrap_or_default();
        self.storage = Some(s);
        Ok(s)
    }

    fn storage_type(&self) -> u32 {
        self.storage.map(|s| s.storage_type()).unwrap_or(0)
    }

    fn partition_exists(&self, name: &str) -> bool {
        self.gpt
            .as_ref()
            .and_then(|g| crate::partition::GptInfo::parse(g).ok())
            .map(|i| i.find_partition(name).is_some())
            .unwrap_or(false)
    }
}

impl SimSession {
    fn dev_bypassed(&self) -> bool {
        // VirtualDevice exposes no `bypassed` field, so infer from the event log:
        // this reflects real device-side state, not session-side bookkeeping.
        self.dev
            .events
            .iter()
            .any(|e| e.contains("SIM exploit accepted"))
    }
}
