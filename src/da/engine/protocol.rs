//! Connection handshake, DA upload and DA extension handshake.

use log::{debug, trace, warn};

use crate::transport::StreamPort;
use crate::transport::wire;

use super::{BromInfo, DA1_SRAM_ADDR, DaEngine, EngineError, Phase};

/// `boot_to` protocol result aligned with real `DAXFlash::boot_to`.
///
/// On real hardware a non-zero first status after xsend(BOOT_TO) is treated as an error; this struct exposes both
/// statuses verbatim to the caller, avoiding "status semantics" being buried in the engine (see env.rs::boot_to).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootToResult {
    /// First status read after xsend(CMD_BOOT_TO).
    pub status1: u32,
    /// Second status read after sending params and data (0 / SYNC means success).
    pub status2: u32,
}

impl BootToResult {
    /// Like real hardware: first status must be 0 (except Carbonara, which explicitly tolerates it).
    pub fn accepted(&self) -> bool {
        self.status1 == 0
    }
}

impl DaEngine {
    // ── Stage 1: BROM connect ───────────────────────────────

    /// Handshake + chip identification + safety flag read.
    pub fn connect(&mut self, port: &mut dyn StreamPort) -> Result<BromInfo, EngineError> {
        // Wrap the entry in bounded retries: any transient "no byte yet" timeout during
        // the handshake is retried automatically.
        let mut rp = self.retrying(port);
        let port: &mut dyn StreamPort = &mut rp;
        // Handshake: send byte by byte, the device echoes the bitwise complement
        for b in wire::BROM_HANDSHAKE {
            Self::wr(port, &[b])?;
            let mut echo = [0u8; 1];
            Self::rd(port, &mut echo)?;
            if echo[0] != !b {
                return Err(EngineError::Protocol(format!(
                    "Handshake failed: sent 0x{:02X}, expected 0x{:02X}, received 0x{:02X}",
                    b, !b, echo[0]
                )));
            }
        }
        trace!("[engine] handshake complete");

        // BROM sync (FE): the device returns 1 byte; the value is not checked
        Self::wr(port, &[0xFE])?;
        let _ = Self::rd_vec(port, 1)?;

        // Chip identification
        Self::echo1(port, wire::BROM_GET_HW_CODE)?;
        let hw = Self::rd_vec(port, 4)?;
        let hw_code = u16::from_be_bytes([hw[0], hw[1]]);
        let hw_sub = u16::from_be_bytes([hw[2], hw[3]]);

        // Safety flags
        Self::echo1(port, wire::BROM_GET_TARGET_CONFIG)?;
        let cfg = Self::rd_vec(port, 6)?;
        let target_config = u32::from_be_bytes([cfg[0], cfg[1], cfg[2], cfg[3]]);
        let status = u16::from_be_bytes([cfg[4], cfg[5]]);
        if status > 0xFF {
            warn!("[engine] target config status=0x{:04X}", status);
        }

        let info = BromInfo {
            hw_code,
            hw_sub,
            target_config,
        };
        self.info = Some(info);
        self.phase = Phase::Brom;
        debug!(
            "[engine] connected: hw=0x{:04X} sub=0x{:04X} safety=0x{:08X}",
            hw_code, hw_sub, target_config
        );
        Ok(info)
    }

    // ── Stage 2: DA upload ─────────────────────────────────

    /// Uploads DA1 and jumps to it, then waits for the DA's XFlash SYNC.
    pub fn load_da(&mut self, port: &mut dyn StreamPort, da: &[u8]) -> Result<(), EngineError> {
        let mut rp = self.retrying(port);
        let port: &mut dyn StreamPort = &mut rp;
        if self.phase == Phase::Idle {
            return Err(EngineError::OutOfOrder {
                phase: self.phase,
                want: "Connected",
            });
        }
        if da.is_empty() {
            return Err(EngineError::Protocol("DA file is empty".into()));
        }
        self.send_da(port, DA1_SRAM_ADDR, da, 0)?;
        self.jump_da(port, DA1_SRAM_ADDR)?;
        self.wait_sync(port)?;
        self.phase = Phase::Da1;
        debug!("[engine] DA1 running ({} bytes)", da.len());
        Ok(())
    }

    /// BROM SEND_DA。
    fn send_da(
        &mut self,
        port: &mut dyn StreamPort,
        addr: u32,
        data: &[u8],
        sig_len: u32,
    ) -> Result<(), EngineError> {
        Self::echo4(port, wire::BROM_SEND_DA as u32)?;
        Self::echo4(port, addr)?;
        Self::echo4(port, data.len() as u32)?;
        Self::echo4(port, sig_len)?;
        let status = Self::rword_be(port)?;
        if status == wire::BROM_STATUS_SLA_REQUIRED {
            return Err(EngineError::SlaRequired);
        }
        if status > 0xFF {
            return Err(EngineError::Protocol(format!(
                "SEND_DA status error 0x{:04X}",
                status
            )));
        }
        // Data body (chunked at 64 KiB to mimic real fragmentation; the device accumulates byte by byte)
        for chunk in data.chunks(64 * 1024) {
            Self::wr(port, chunk)?;
        }
        // ZLP
        port.flush()?;
        let checksum = Self::rword_be(port)?;
        let status2 = Self::rword_be(port)?;
        trace!(
            "[engine] SEND_DA complete: {} bytes checksum=0x{:04X} status=0x{:04X}",
            data.len(),
            checksum,
            status2
        );
        if status2 > 0xFF {
            return Err(EngineError::Protocol(format!(
                "SEND_DA trailing status error 0x{:04X}",
                status2
            )));
        }
        Ok(())
    }

    /// BROM JUMP_DA。
    fn jump_da(&mut self, port: &mut dyn StreamPort, addr: u32) -> Result<(), EngineError> {
        Self::echo1(port, wire::BROM_JUMP_DA)?;
        Self::echo4(port, addr)?;
        Self::wr(port, &addr.to_be_bytes())?;
        // Wait for 0xC0 (tolerating leading 0x00 padding)
        for _ in 0..8 {
            let b = Self::rd_vec(port, 1)?;
            if b[0] == wire::BROM_JUMP_ACK {
                trace!("[engine] JUMP_DA received 0xC0");
                return Ok(());
            }
            trace!("[engine] JUMP_DA skipped 0x{:02X}", b[0]);
        }
        Err(EngineError::Protocol("JUMP_DA did not receive 0xC0".into()))
    }

    /// Waits for and consumes the DA SYNC signal.
    fn wait_sync(&mut self, port: &mut dyn StreamPort) -> Result<(), EngineError> {
        let word = Self::rd_vec(port, 4)?;
        let val = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        if val != wire::XFLASH_SYNC_SIGNAL {
            return Err(EngineError::Protocol(format!(
                "DA SYNC expected 0x{:08X}, got 0x{:08X}",
                wire::XFLASH_SYNC_SIGNAL,
                val
            )));
        }
        Ok(())
    }

    /// DA extensions handshake (CUSTOM_ACK); returns the magic reported by the device.
    pub fn load_da_extensions(&mut self, port: &mut dyn StreamPort) -> Result<u32, EngineError> {
        let mut rp = self.retrying(port);
        let port: &mut dyn StreamPort = &mut rp;
        Self::send_cmd(port, wire::XFLASH_CMD_DEVICE_CTRL)?;
        Self::expect_status(port, "DEVICE_CTRL")?;
        Self::send_cmd(port, wire::XFLASH_DEVCTRL_ACK)?;
        Self::expect_status(port, "CUSTOM_ACK")?;
        let payload = Self::read_packet(port)?;
        let _ = Self::status(port);
        let magic = if payload.len() >= 4 {
            u32::from_le_bytes(payload[0..4].try_into().unwrap())
        } else {
            0
        };
        Ok(magic)
    }

    /// `boot_to(addr, data)` chain for DA extensions / DA2 loading (aligned with real env.rs::boot_to).
    ///
    /// 1. xsend(CMD_BOOT_TO) → status1
    /// 2. param = pack("<QQ", addr, len) → send_payload
    /// 3. data → send_payload
    /// 4. read status2 (0 / SYNC means the device jumped)
    ///
    /// A non-zero first status is not an error here; return `status1` verbatim for the caller to handle by policy,
    /// so the simulation can reproduce the real "boot to status1 error -> extension not enabled" failure chain.
    pub fn boot_to_extension(
        &mut self,
        port: &mut dyn StreamPort,
        addr: u32,
        data: &[u8],
    ) -> Result<BootToResult, EngineError> {
        let mut rp = self.retrying(port);
        let port: &mut dyn StreamPort = &mut rp;
        Self::send_cmd(port, wire::XFLASH_CMD_BOOT_TO)?;
        let status1 = Self::status(port)?;
        if status1 != 0 {
            // Real hardware does not send params/data when status1 is non-zero; return the raw result for the upper layer.
            self.ev_boot_to(status1, None);
            return Ok(BootToResult {
                status1,
                status2: 0,
            });
        }
        let mut param = Vec::with_capacity(16);
        param.extend_from_slice(&(addr as u64).to_le_bytes());
        param.extend_from_slice(&(data.len() as u64).to_le_bytes());
        Self::send_payload(port, &param)?;
        // Aligned with real hardware: no separate status read after param; status2 is read only after send_data(data).
        Self::send_payload(port, data)?;
        let status2 = Self::status(port)?;
        self.ev_boot_to(status1, Some(status2));
        Ok(BootToResult { status1, status2 })
    }

    fn ev_boot_to(&self, status1: u32, status2: Option<u32>) {
        trace!(
            "[engine] boot_to: status1=0x{:08X} status2={}",
            status1,
            status2
                .map(|s| format!("0x{:08X}", s))
                .unwrap_or_else(|| "—".into())
        );
    }
}

#[cfg(all(test, feature = "vdev"))]
mod boot_to_tests {
    use super::*;
    use mtkvdev::VirtualDevice;

    fn da_bytes() -> Vec<u8> {
        let mut v = vec![0xAAu8; 256];
        v[0..8].copy_from_slice(b"MTK_DA_v");
        v
    }

    fn ready() -> (DaEngine, VirtualDevice) {
        let mut dev = VirtualDevice::from_preset("v5-clean").unwrap();
        let mut e = DaEngine::new();
        e.connect(&mut dev).unwrap();
        e.load_da(&mut dev, &da_bytes()).unwrap();
        (e, dev)
    }

    #[test]
    fn boot_to_extension_succeeds_on_clean_device() {
        let (mut e, mut dev) = ready();
        let r = e
            .boot_to_extension(&mut dev, 0x4FFF0000, b"SIM-EXT")
            .unwrap();
        assert!(r.accepted(), "A clean device should have status1 = 0");
        assert_eq!(r.status2, wire::XFLASH_SYNC_SIGNAL);
        assert!(dev.events.iter().any(|s| s.contains("BOOT_TO param")));
    }

    #[test]
    fn boot_to_extension_reports_status1_error() {
        // Reproduce the real "boot to status1 error -> extension not enabled"
        let mut dev = VirtualDevice::from_preset("v5-daext-reject").unwrap();
        let mut e = DaEngine::new();
        e.connect(&mut dev).unwrap();
        e.load_da(&mut dev, &da_bytes()).unwrap();
        let r = e
            .boot_to_extension(&mut dev, 0x4FFF0000, b"SIM-EXT")
            .unwrap();
        assert!(!r.accepted());
        assert_eq!(r.status1, wire::XFLASH_STATUS_UNSUPPORTED);
        assert!(dev.events.iter().any(|s| s.contains("BOOT_TO: status1")));
    }

    #[test]
    fn boot_to_extension_returns_status2_verbatim() {
        // status2 is returned verbatim by the device (here SYNC); the engine does not misjudge it as an accepted failure
        let (mut e, mut dev) = ready();
        let r = e
            .boot_to_extension(&mut dev, 0x4FFF0000, b"SIM-EXT-NONEMPTY")
            .unwrap();
        assert!(r.accepted());
        assert_eq!(r.status2, wire::XFLASH_SYNC_SIGNAL);
    }
}
