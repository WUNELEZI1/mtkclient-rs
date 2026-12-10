//! DA packet payload handling (BOOT_TO, parameter blocks, WRITE/FORMAT).

use super::super::wire;
use super::super::{PortError, VirtualDevice, WriteSession};

impl VirtualDevice {
    pub(super) fn on_da_payload(&mut self, payload: &[u8]) -> Result<(), PortError> {
        // ── BOOT_TO (DA extensions / DA2 load) handshake ────────────────────────
        // Host flow: CMD_BOOT_TO → status1 → param(addr+len) → status → data → status2(SYNC).
        // Once the device accepted BOOT_TO (status1==0), the next two payloads are the
        // parameter block and the extension/DA2 data; consume them here before the generic
        // command dispatch, otherwise they would desync the state machine.
        if self.boot_to_stage >= 1 {
            match self.boot_to_stage {
                1 => {
                    // param packet: addr(u64 LE) + len(u64 LE). Real send_param does not read status separately.
                    if payload.len() >= 16 {
                        self.boot_to_addr = u64::from_le_bytes(payload[0..8].try_into().unwrap());
                        self.boot_to_len = u64::from_le_bytes(payload[8..16].try_into().unwrap());
                    }
                    self.ev(format!(
                        "BOOT_TO param: addr=0x{:X} len={}",
                        self.boot_to_addr, self.boot_to_len
                    ));
                    self.boot_to_stage = 2;
                }
                2 => {
                    // data packet: extension image / DA2 bytes -> device returns one status2 (SYNC) after jumping
                    self.ev(format!("BOOT_TO data: {} bytes", payload.len()));
                    self.push_status(wire::XFLASH_SYNC_SIGNAL);
                    self.boot_to_stage = 0;
                }
                _ => self.boot_to_stage = 0,
            }
            return Ok(());
        }
        // ── Write transaction: three parameter packets [0u32]`checksum``data` form one block, with one status at block end
        if self.write.is_some() {
            let done = self.on_write_param(payload)?;
            if done {
                return Ok(());
            }
        }
        // ── FORMAT two-step ack
        if self.format_stage > 0 && payload.len() == 4 {
            self.on_format_ack(payload)?;
            return Ok(());
        }
        // Parameter block (length 56, or immediately following a command that expects parameters)
        if let Some(cmd) = self.pending_cmd {
            if payload.len() != 4 || !is_command_word(payload) {
                self.on_da_param(cmd, payload)?;
                self.pending_cmd = None;
                return Ok(());
            }
            // Length 4 and a known command → still handle as a command (drop the pending parameter to avoid getting stuck)
            self.pending_cmd = None;
        }
        if payload.len() != 4 {
            self.ev(format!("DA: unknown payload len={}", payload.len()));
            self.push_status(0);
            return Ok(());
        }
        let cmd = u32::from_le_bytes(payload[0..4].try_into().unwrap());
        self.ev(format!("DA cmd 0x{:06X}", cmd));
        match cmd {
            wire::XFLASH_CMD_BOOT_TO => {
                // First status is host-controllable via the profile (fault injection).
                let st = self.profile.daext_boot_to_status1.unwrap_or(0);
                self.ev(format!("BOOT_TO: status1=0x{:08X}", st));
                self.push_status(st);
                if st == 0 {
                    self.boot_to_stage = 1;
                }
            }
            wire::XFLASH_CMD_READ_DATA => {
                self.pending_cmd = Some(cmd);
                self.push_status(0);
            }
            wire::XFLASH_CMD_DEVICE_CTRL => {
                self.push_status(0);
            }
            wire::XFLASH_CMD_EMMC_INFO => {
                if self.profile.emmc_info {
                    self.push_status(0);
                    let info = self.emmc_info_payload();
                    self.push_packet(wire::XFLASH_TYPE_FLOW, &info);
                    self.push_status(0);
                } else {
                    self.push_status(wire::XFLASH_STATUS_UNSUPPORTED);
                }
            }
            wire::XFLASH_CMD_GET_DA_VER => {
                self.push_status(0);
                self.push_packet(wire::XFLASH_TYPE_FLOW, &0x0000_0107u32.to_le_bytes());
                self.push_status(0);
            }
            wire::XFLASH_DEVCTRL_ACK => {
                if self.profile.daext_accept {
                    self.push_status(0);
                    self.push_packet(
                        wire::XFLASH_TYPE_FLOW,
                        &wire::XFLASH_ACK_MAGIC.to_le_bytes(),
                    );
                    self.push_status(0);
                } else {
                    self.ev("CUSTOM_ACK: device rejected DA extensions");
                    self.push_status(wire::XFLASH_STATUS_UNSUPPORTED);
                }
            }
            wire::XFLASH_DEVCTRL_SET_STORAGE => {
                self.pending_cmd = Some(cmd);
                self.push_status(0);
            }
            wire::XFLASH_CMD_WRITE_DATA => {
                self.pending_cmd = Some(cmd);
                self.push_status(0);
            }
            wire::XFLASH_CMD_FORMAT => {
                self.pending_cmd = Some(cmd);
                self.push_status(0);
            }
            wire::XFLASH_DEVCTRL_CC_OPTIONAL_DOWNLOAD_ACT => {
                self.push_status(0);
            }
            other => {
                self.ev(format!("DA: unsupported command 0x{:06X}", other));
                self.push_status(wire::XFLASH_STATUS_UNSUPPORTED);
            }
        }
        Ok(())
    }

    fn on_da_param(&mut self, cmd: u32, param: &[u8]) -> Result<(), PortError> {
        match cmd {
            wire::XFLASH_CMD_READ_DATA => {
                if param.len() < 24 {
                    self.push_status(1);
                    return Ok(());
                }
                let parttype = u32::from_le_bytes(param[4..8].try_into().unwrap());
                let addr = u64::from_le_bytes(param[8..16].try_into().unwrap());
                let size = u64::from_le_bytes(param[16..24].try_into().unwrap());
                self.pending_read = Some((addr, size));
                self.ev(format!(
                    "READ_DATA: addr=0x{:X} size={} parttype={}",
                    addr, size, parttype
                ));
                self.push_status(0);
                let data = self.read_window(addr, size);
                self.push_packet(wire::XFLASH_TYPE_FLOW, &data);
                self.push_status(0);
            }
            wire::XFLASH_DEVCTRL_SET_STORAGE => {
                let t = if param.len() >= 4 {
                    u32::from_le_bytes(param[0..4].try_into().unwrap())
                } else {
                    0
                };
                self.ev(format!("SET_STORAGE: type={}", t));
                self.push_status(0);
            }
            wire::XFLASH_CMD_WRITE_DATA => {
                if param.len() < 24 {
                    self.push_status(1);
                    return Ok(());
                }
                let parttype = u32::from_le_bytes(param[4..8].try_into().unwrap());
                let addr = u64::from_le_bytes(param[8..16].try_into().unwrap());
                let size = u64::from_le_bytes(param[16..24].try_into().unwrap());
                self.ev(format!(
                    "WRITE_DATA: addr=0x{:X} size={} parttype={}",
                    addr, size, parttype
                ));
                self.write = Some(WriteSession {
                    addr,
                    size,
                    written: 0,
                    stage: 0,
                    checksum: 0,
                });
                self.push_status(0);
            }
            wire::XFLASH_CMD_FORMAT => {
                if param.len() < 24 {
                    self.push_status(1);
                    return Ok(());
                }
                let addr = u64::from_le_bytes(param[8..16].try_into().unwrap());
                let size = u64::from_le_bytes(param[16..24].try_into().unwrap());
                self.erase_range(addr, size);
                self.ev(format!("FORMAT: addr=0x{:X} size={}", addr, size));
                self.push_status(0);
                // Device-side time consumption: CONTINUE + wait milliseconds, then send COMPLETE after host ack
                self.push_status(wire::XFLASH_STATUS_CONTINUE);
                self.push_status(2);
                self.format_stage = 1;
            }
            other => {
                self.ev(format!(
                    "DA: command 0x{:06X} does not accept parameters",
                    other
                ));
                self.push_status(wire::XFLASH_STATUS_UNSUPPORTED);
            }
        }
        Ok(())
    }
}

fn is_command_word(payload: &[u8]) -> bool {
    if payload.len() != 4 {
        return false;
    }
    let cmd = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    matches!(
        cmd,
        wire::XFLASH_CMD_BOOT_TO
            | wire::XFLASH_CMD_READ_DATA
            | wire::XFLASH_CMD_DEVICE_CTRL
            | wire::XFLASH_CMD_EMMC_INFO
            | wire::XFLASH_CMD_GET_DA_VER
            | wire::XFLASH_DEVCTRL_ACK
            | wire::XFLASH_DEVCTRL_SET_STORAGE
            | wire::XFLASH_CMD_WRITE_DATA
            | wire::XFLASH_CMD_FORMAT
            | wire::XFLASH_DEVCTRL_CC_OPTIONAL_DOWNLOAD_ACT
    )
}
