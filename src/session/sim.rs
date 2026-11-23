//! Offline simulation session implementation.

use super::{DeviceInfo, PartitionSpan, Session};
use crate::core::capability::{Capability, CapabilitySet};
use crate::core::device::{DeviceState, ProtocolVersion};
use crate::da::engine::{BootToResult, DaEngine, EngineError};
use crate::transport::RetryPolicy;
use crate::transport::vdev::VirtualDevice;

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

impl Session for SimSession {
    fn label(&self) -> &'static str {
        "sim"
    }

    fn state(&self) -> DeviceState {
        self.state.clone()
    }

    fn caps(&self) -> CapabilitySet {
        use crate::da::engine::Phase;
        let mut set = CapabilitySet::EMPTY;
        if matches!(self.engine.phase(), Phase::Da1 | Phase::Ready) {
            set.insert(Capability::DaLoaded);
            set.insert(if self.state.protocol == ProtocolVersion::V6 {
                Capability::DaXml
            } else {
                Capability::DaXFlash
            });
        }
        // A cleared security flag on the device is equivalent to "BROM bypass complete"
        if self.engine.phase() != Phase::Idle && self.dev_bypassed() {
            set.insert(Capability::SafetyBypassed);
            set.insert(Capability::DaAuthBypass);
        }
        if self.engine.phase() == Phase::Ready {
            set.insert(Capability::StorageRead);
            set.insert(Capability::StorageWrite);
        }
        if self.gpt.is_some() {
            set.insert(Capability::GptParsed);
        }
        set.union(self.granted)
    }

    fn da(&self) -> Option<&[u8]> {
        self.da.as_deref()
    }

    fn da_source(&self) -> &'static str {
        if self.da.is_some() {
            "sim-injected"
        } else {
            "none"
        }
    }

    fn apply_exploit(&mut self, name: &'static str) -> Result<(), String> {
        // The handshake must be done first: on real devices the exploit is also a BROM-stage artifact
        if self.engine.phase() == crate::da::engine::Phase::Idle {
            self.engine
                .connect(&mut self.dev)
                .map_err(SimSession::map_err)?;
        }
        self.engine
            .sim_exploit(&mut self.dev, name)
            .map_err(SimSession::map_err)?;
        // The device confirms the exploit → the host gains every capability declared by the registry
        if let Some(meta) = crate::exploit::registry::ExploitRegistry::builtin().get(name) {
            self.granted = self.granted.union(meta.produces);
        }
        Ok(())
    }

    fn load_da(&mut self) -> Result<(), String> {
        let da = self
            .da
            .clone()
            .ok_or_else(|| "未提供 DA 文件（--da / --loader）".to_string())?;
        if self.engine.phase() == crate::da::engine::Phase::Idle {
            self.engine
                .connect(&mut self.dev)
                .map_err(SimSession::map_err)?;
        }
        self.engine
            .load_da(&mut self.dev, &da)
            .map_err(SimSession::map_err)?;
        // Fully reproduce the real DA extensions load chain:
        //   boot_to(0x4FFF0000, ext_data) -> check status1 -> CUSTOM_ACK -> CUSTOM_SET_STORAGE.
        // Earlier simulation sent CUSTOM_ACK directly, bypassing boot_to, so the real "boot to error" could not be reproduced.
        let ext_data = b"SIM-DA-EXTENSIONS";
        let boot = self
            .engine
            .boot_to_extension(
                &mut self.dev,
                crate::da::xflash::protocol::DA_EXT_BOOT_ADDR,
                ext_data,
            )
            .map_err(SimSession::map_err)?;
        self.boot_to = Some(boot);
        self.daext = false;
        if boot.accepted() {
            // Only after boot_to succeeds do we proceed to CUSTOM_ACK; extensions are truly enabled once the magic matches.
            if let Ok(magic) = self.engine.load_da_extensions(&mut self.dev) {
                if magic == crate::transport::wire::XFLASH_ACK_MAGIC {
                    self.daext = true;
                } else {
                    log::warn!(
                        "[sim] DA extensions CUSTOM_ACK magic 不匹配: 0x{:08X}",
                        magic
                    );
                }
            } else {
                log::warn!("[sim] DA extensions CUSTOM_ACK 失败");
            }
        } else {
            log::warn!(
                "[sim] boot_to(extensions) status1=0x{:08X} 非零 → DA extensions 未启用",
                boot.status1
            );
        }
        Ok(())
    }

    fn open_storage(&mut self) -> Result<(), String> {
        if self.engine.phase() == crate::da::engine::Phase::Idle {
            self.engine
                .connect(&mut self.dev)
                .map_err(SimSession::map_err)?;
        }
        // Query failure is non-fatal (older DAs lack support); capacity fields stay 0 and a warning is logged
        let storage = self
            .engine
            .query_storage(&mut self.dev)
            .unwrap_or_else(|_| crate::da::engine::StorageInfo {
                block: 512,
                ..Default::default()
            });
        self.engine
            .open_storage(&mut self.dev)
            .map_err(SimSession::map_err)?;
        self.storage = Some(storage);
        // Phase 1.5.2: assemble a JEDEC EXT_CSD block from the injected fields and feed it
        // through the SAME parser the real CMD8 path will use. Simulation therefore validates
        // the exact production parsing path. Unreported fields stay 0x00 (undefined) — never
        // fabricated as healthy.
        let health = {
            use crate::core::flash_health::FlashHealth;
            let mut ext_csd = vec![0u8; 512];
            if let Some(v) = self.dev.profile.ext_csd_pre_eol {
                ext_csd[267] = v;
            }
            if let Some(v) = self.dev.profile.ext_csd_life_a {
                ext_csd[268] = v;
            }
            if let Some(v) = self.dev.profile.ext_csd_life_b {
                ext_csd[269] = v;
            }
            FlashHealth::from_ext_csd(&ext_csd)
        };
        self.info = Some(DeviceInfo {
            name: self.state.name.clone(),
            hw_code: self.state.hw_code,
            da_code: self.state.da_code,
            protocol: self.state.protocol.label(),
            boot1: storage.boot1,
            boot2: storage.boot2,
            user: storage.user,
            block: storage.block,
            emmc_type: storage.type_name().to_string(),
            cid: Vec::new(),
            slot: self.state.current_slot,
            security: self.state.safety,
            health,
        });
        Ok(())
    }

    fn parse_gpt(&mut self) -> Result<(), String> {
        // Read 32KB first (primary GPT header + entries); expand on demand if that is too small
        let mut data = self
            .engine
            .read_flash(&mut self.dev, 0, 32768)
            .map_err(SimSession::map_err)?;
        let info = crate::partition::GptInfo::parse(&data)?;
        let need = 512 + info.num_part_entries as u64 * info.part_entry_size as u64;
        if need > data.len() as u64 {
            data = self
                .engine
                .read_flash(&mut self.dev, 0, need)
                .map_err(SimSession::map_err)?;
        }
        if &data[512..520] != b"EFI PART" {
            return Err("GPT 签名缺失".into());
        }
        self.gpt = Some(data);
        Ok(())
    }

    fn gpt(&self) -> Option<&[u8]> {
        self.gpt.as_deref()
    }

    fn device_info(&mut self) -> Result<DeviceInfo, String> {
        if let Some(i) = &self.info {
            return Ok(i.clone());
        }
        self.open_storage()?;
        self.info
            .clone()
            .ok_or_else(|| "无法获取设备信息".to_string())
    }

    fn find_partition(&mut self, name: &str) -> Result<PartitionSpan, String> {
        // boot1/boot2 are special partitions (they are not in the GPT)
        let (parttype, special_size) = match name {
            "boot1" | "boot2" => {
                let st = self.ensure_storage()?;
                let size = if name == "boot1" { st.boot1 } else { st.boot2 };
                (if name == "boot1" { 0u32 } else { 1u32 }, size)
            }
            _ => (8u32, 0u64),
        };
        if self.gpt.is_none() {
            self.parse_gpt()?;
        }
        let gpt = self.gpt.clone().ok_or_else(|| "GPT 不可用".to_string())?;
        let info = crate::partition::GptInfo::parse(&gpt)?;
        let entry = info
            .find_partition(name)
            .ok_or_else(|| format!("未找到分区: {}", name))?;
        let size = if special_size > 0 {
            special_size
        } else {
            entry.size
        };
        Ok(PartitionSpan {
            addr: entry.start_addr,
            size,
            parttype,
        })
    }

    fn read_flash(&mut self, addr: u64, size: u64) -> Result<Vec<u8>, String> {
        // A single READ_DATA is capped at 1 MiB (the real DA chunks by packet length too)
        let mut out = Vec::with_capacity(size as usize);
        let mut pos = 0u64;
        while pos < size {
            let take = (size - pos).min(0x10_0000);
            let chunk = self
                .engine
                .read_flash(&mut self.dev, addr + pos, take)
                .map_err(SimSession::map_err)?;
            out.extend_from_slice(&chunk);
            pos += take;
        }
        Ok(out)
    }

    fn write_flash(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
        let storage = self.storage_type();
        self.engine
            .begin_write(&mut self.dev, addr, data.len() as u64, storage, 8)
            .map_err(SimSession::map_err)?;
        let mut pos = 0usize;
        while pos < data.len() {
            let take = (data.len() - pos).min(0x10_0000);
            let mut chunk = data[pos..pos + take].to_vec();
            while !chunk.len().is_multiple_of(512) {
                chunk.push(0);
            }
            self.engine
                .write_chunk(&mut self.dev, &chunk)
                .map_err(SimSession::map_err)?;
            pos += take;
        }
        self.engine
            .end_write(&mut self.dev)
            .map_err(SimSession::map_err)
    }

    fn write_stream(
        &mut self,
        addr: u64,
        src: &mut dyn std::io::Read,
        total: u64,
        start: u64,
        on_progress: &mut dyn FnMut(u64),
    ) -> Result<(), String> {
        let storage = self.storage_type();
        self.engine
            .begin_write(&mut self.dev, addr + start, total - start, storage, 8)
            .map_err(SimSession::map_err)?;
        let mut pos = start;
        let mut buf = vec![0u8; 0x10_0000];
        while pos < total {
            let want = ((total - pos) as usize).min(buf.len());
            let mut n = 0usize;
            while n < want {
                let r = src
                    .read(&mut buf[n..want])
                    .map_err(|e| format!("读取源数据失败: {}", e))?;
                if r == 0 {
                    break;
                }
                n += r;
            }
            if n == 0 {
                return Err(format!("源数据提前结束: 期望 {} 字节", total - pos));
            }
            let mut chunk = buf[..n].to_vec();
            while !chunk.len().is_multiple_of(512) {
                chunk.push(0);
            }
            self.engine
                .write_chunk(&mut self.dev, &chunk)
                .map_err(SimSession::map_err)?;
            pos += n as u64;
            on_progress(pos);
        }
        self.engine
            .end_write(&mut self.dev)
            .map_err(SimSession::map_err)
    }

    fn erase_partition(&mut self, name: &str) -> Result<u64, String> {
        let span = self.find_partition(name)?;
        if span.size == 0 {
            return Err(format!("分区 {} 大小为 0", name));
        }
        self.engine
            .format(&mut self.dev, span.parttype, span.addr, span.size)
            .map_err(SimSession::map_err)?;
        Ok(span.size)
    }

    fn active_slot(&mut self) -> Result<Option<char>, String> {
        if self.gpt.is_none() {
            self.parse_gpt()?;
        }
        let has_a = self.partition_exists("boot_a") || self.partition_exists("vbmeta_a");
        let has_b = self.partition_exists("boot_b") || self.partition_exists("vbmeta_b");
        if !has_a && !has_b {
            return Ok(None);
        }
        // bootctrl readability is profile-driven (on real devices it comes from the misc boot_control struct)
        if self.dev.profile.bootctrl
            && let Some(s) = self.dev.profile.slot
        {
            return Ok(Some(s));
        }
        match (has_a, has_b) {
            (true, true) => Err(
                "无法确定活动 A/B 槽位（bootctrl 读取失败，且 GPT 中 _a/_b 同时存在）".to_string(),
            ),
            (true, false) => Ok(Some('a')),
            _ => Ok(Some('b')),
        }
    }

    fn seccfg_sign(&mut self, digest: &[u8; 32], _hwtype: &str) -> Result<Vec<u8>, String> {
        // The simulated device does not verify the seccfg hash and returns the digest as-is (sim-only; real devices use HACC/SEJ)
        Ok(digest.to_vec())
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
            .any(|e| e.contains("SIM exploit 接受"))
    }
}

#[cfg(test)]
mod da_ext_tests {
    use super::*;
    use crate::transport::vdev::VirtualDevice;

    fn da_bytes() -> Vec<u8> {
        let mut v = vec![0xAAu8; 256];
        v[0..8].copy_from_slice(b"MTK_DA_v");
        v
    }

    #[test]
    fn clean_device_enables_da_extensions() {
        let dev = VirtualDevice::from_preset("v5-clean").unwrap();
        let mut s = SimSession::new(dev).with_da(da_bytes());
        s.load_da().unwrap();
        assert!(s.daext(), "干净设备应启用 DA extensions");
        let r = s.boot_to_result().expect("boot_to 应被记录");
        assert_eq!(r.status1, 0);
    }

    #[test]
    fn boot_to_status1_error_disables_da_extensions() {
        // Reproduce the user's device: boot to status1 error -> extension not enabled (MT6768, no SLA/DAA, eMMC)
        let dev = VirtualDevice::from_preset("v5-daext-reject").unwrap();
        let mut s = SimSession::new(dev).with_da(da_bytes());
        s.load_da().unwrap();
        assert!(!s.daext(), "status1 报错时 DA extensions 不应启用");
        let r = s.boot_to_result().expect("boot_to 应被记录");
        assert_eq!(r.status1, 0xC001_0004);
        assert!(!r.accepted());
    }

    #[test]
    fn custom_ack_reject_disables_da_extensions() {
        let dev = VirtualDevice::from_preset("v5-daext-noack").unwrap();
        let mut s = SimSession::new(dev).with_da(da_bytes());
        s.load_da().unwrap();
        assert!(!s.daext(), "CUSTOM_ACK 拒绝时 DA extensions 不应启用");
        let r = s.boot_to_result().unwrap();
        assert!(r.accepted(), "boot_to 本身成功");
    }
}
