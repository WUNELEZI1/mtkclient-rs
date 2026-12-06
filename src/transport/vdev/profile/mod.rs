// =============================================================================
// Device profiles
// =============================================================================

mod layout;
mod parse;
mod presets;

/// Storage profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageProfile {
    pub boot1: u64,
    pub boot2: u64,
    pub user: u64,
    pub rpmb: u64,
    pub block: u32,
    /// 0=eMMC 1=UFS 2=SD 3=MMC 6=UFS_CARD
    pub emmc_type: u32,
}

impl Default for StorageProfile {
    fn default() -> Self {
        Self {
            boot1: 0x40_0000,
            boot2: 0x40_0000,
            user: 0x1D1A_00000,
            rpmb: 0x400_0000,
            block: 512,
            emmc_type: 0,
        }
    }
}

/// Fault injection (device side).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceFault {
    /// From host byte N onward the device stops responding (host sees a timeout)
    Silent,
    /// From host byte N onward the device disconnects (host sees Disconnected)
    Dead,
    /// Disconnect once the cumulative written bytes reach N (simulates an unplug mid-write, for resume tests)
    WriteDead(u64),
    /// Go silent once the cumulative written bytes reach N (simulates a stuck write)
    WriteSilent(u64),
}

/// Device profile.
#[derive(Debug, Clone)]
pub struct DeviceProfile {
    pub name: String,
    pub hw_code: u16,
    pub hw_sub: u16,
    pub hw_ver: u16,
    pub sw_ver: u16,
    /// da_code declared in the DA header (0x6768 etc.)
    pub da_code: u16,
    /// true = V6 (XML) platform
    pub v6: bool,
    /// Raw target config bits (security flags)
    pub safety: u32,
    /// SEND_DA returns 0x1D0D (SLA rejected)
    pub sla_required: bool,
    /// BROM requires auth (the BROM path is unreachable without auth)
    pub brom_auth: bool,
    pub preloader_patched: bool,
    pub da_sig_failed: bool,
    pub storage: StorageProfile,
    /// (name, start LBA, byte count)
    pub partitions: Vec<(String, u64, u64)>,
    pub faults: Vec<(usize, DeviceFault)>,
    /// Whether the device supports the eMMC info query
    pub emmc_info: bool,
    /// EXT_CSD health bytes (byte 267 PRE_EOL_INFO / 268 LIFE_EST_A / 269 LIFE_EST_B).
    /// `None` = the device does not report health data → `DeviceInfo.health` stays Unknown
    /// (never guessed as healthy). Values are the raw standard byte encodings.
    pub ext_csd_pre_eol: Option<u8>,
    pub ext_csd_life_a: Option<u8>,
    pub ext_csd_life_b: Option<u8>,
    /// Exploit names accepted by the device side (simulation only)
    pub exploits: Vec<String>,
    /// Current active A/B slot (None = non-A/B device)
    pub slot: Option<char>,
    /// Whether bootctrl is readable (if false and both _a/_b exist → slot undeterminable)
    pub bootctrl: bool,
    /// lock_state of the seccfg partition (1=locked, 3=unlocked)
    pub seccfg_lock_state: u32,
    /// dm_verity_state of seccfg (offset 0x10)
    pub seccfg_dm_verity: u32,
    /// seccfg uses the V3 struct (`AND_SECCFG_v` header + software SEJ) instead of the default V4
    pub seccfg_v3: bool,
    /// Whether DA1 has applied Carbonara hardening (forces DA2 load address 0x40000000)
    pub da1_hardened: bool,
    /// Whether affected by CVE-2022-20069 (Preloader USB OOB write).
    /// Alias: CVE-2022-20435 (a mistaken id; actually an Android system service bug).
    pub cve_20069_affected: bool,
    /// Whether CVE-2022-20069 has been patched.
    pub cve_20069_patched: bool,
    /// Return value of the first status of host-side `boot_to(DA_EXT_BOOT_ADDR, ext_data)`.
    /// `None` = device normally responds 0 (extension accepted); `Some(code)` = return that non-zero status,
    /// to reproduce the real "boot to status1 error -> DA extensions not enabled -> HACC fallback -> write timeout".
    /// On real devices this comes from the DA/protocol implementation; in simulation it is injected explicitly, never guessed.
    pub daext_boot_to_status1: Option<u32>,
    /// Whether the device accepts DA extensions (CUSTOM_ACK returns XFLASH_ACK_MAGIC).
    /// When false, CUSTOM_ACK returns unsupported and extensions cannot be enabled.
    pub daext_accept: bool,
}

impl Default for DeviceProfile {
    fn default() -> Self {
        Self {
            name: "MT6768".into(),
            hw_code: 0x0707,
            hw_sub: 0x8A00,
            hw_ver: 0xCA00,
            sw_ver: 0x0000,
            da_code: 0x6768,
            v6: false,
            safety: 0,
            sla_required: false,
            brom_auth: false,
            preloader_patched: false,
            da_sig_failed: false,
            storage: StorageProfile::default(),
            partitions: Vec::new(),
            faults: Vec::new(),
            emmc_info: true,
            ext_csd_pre_eol: None,
            ext_csd_life_a: None,
            ext_csd_life_b: None,
            exploits: vec![],
            slot: Some('a'),
            bootctrl: true,
            seccfg_lock_state: 1,
            seccfg_dm_verity: 0,
            seccfg_v3: false,
            da1_hardened: false,
            cve_20069_affected: false,
            cve_20069_patched: false,
            daext_boot_to_status1: None,
            daext_accept: true,
        }
    }
}

impl DeviceProfile {
    /// Ensure `storage.user` covers at least the last partition (otherwise GPT partitions exceed
    /// the disk end, which differs from real hardware and hides boundary bugs).
    fn fit_storage(&mut self) {
        let end = self
            .partitions
            .iter()
            .map(|(_, start, size)| (start + size.div_ceil(512)) * 512)
            .max()
            .unwrap_or(0);
        let need = end + 32 * 1024 * 1024;
        if self.storage.user < need {
            self.storage.user = need.next_power_of_two();
        }
        if self.storage.emmc_type != 1 && self.storage.block == 0 {
            self.storage.block = 512;
        }
    }

    /// Convert to the planner-layer device state.
    pub fn to_state(&self) -> crate::core::device::DeviceState {
        use crate::core::device::ProtocolVersion;
        crate::core::device::DeviceState {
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
