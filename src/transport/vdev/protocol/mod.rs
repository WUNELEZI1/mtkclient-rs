//! BROM / XFlash request parsing: the byte-at-a-time state machine.
//!
//! `feed` advances one byte per call; DA-packet payload handling lives in `da`.

mod da;

use super::wire;
use super::{DeviceFault, PortError, SIM_EXPLOITS, State, VirtualDevice};

impl VirtualDevice {
    pub(super) fn feed(&mut self, b: u8) -> Result<(), PortError> {
        self.host_bytes += 1;
        self.written.push(b);
        if self.dead {
            return Err(PortError::Disconnected);
        }
        // Fault injection: go silent / disconnect at the trigger point
        if self
            .faults
            .iter()
            .any(|(at, kind)| *at == self.host_bytes && *kind == DeviceFault::Dead)
        {
            self.dead = true;
            self.ev(format!("fault: dead at host byte {}", self.host_bytes));
            return Err(PortError::Disconnected);
        }
        if self
            .faults
            .iter()
            .any(|(at, kind)| *at == self.host_bytes && *kind == DeviceFault::Silent)
        {
            self.silent = true;
            self.ev(format!("fault: silent at host byte {}", self.host_bytes));
            return Ok(());
        }
        if self.silent {
            return Ok(());
        }

        let state = std::mem::replace(&mut self.state, State::Brom);
        self.state = match state {
            State::Handshake(i) => {
                let want = wire::BROM_HANDSHAKE[i];
                if b != want {
                    self.ev(format!(
                        "handshake: expected 0x{:02X}, received 0x{:02X}",
                        want, b
                    ));
                    // Echo a wrong byte so the host retries
                    self.push(&[!b]);
                    State::Handshake(0)
                } else {
                    self.push(&[!b]);
                    if i + 1 == wire::BROM_HANDSHAKE.len() {
                        self.ev("handshake: ok");
                        State::Brom
                    } else {
                        State::Handshake(i + 1)
                    }
                }
            }
            State::Brom => {
                // BROM sync FE does not echo the command itself, only a status byte
                if b == 0xFE {
                    self.push(&[wire::BROM_SYNC_FE_ACK]);
                    State::Brom
                } else if b == wire::SIM_EXPLOIT_CMD {
                    // Sim-only handshake: the command itself is not echoed; response is [cmd, id, status]
                    State::ExploitId
                } else if b == 0x00 {
                    // Possibly a 4-byte word command (BE, high byte 0)
                    State::BromWord {
                        buf: [0, 0, 0, 0],
                        n: 1,
                    }
                } else {
                    self.on_brom_cmd(b)?
                }
            }
            State::BromWord { mut buf, n } => {
                buf[n] = b;
                if n + 1 < 4 {
                    State::BromWord { buf, n: n + 1 }
                } else {
                    let word = u32::from_be_bytes(buf);
                    // Echo the whole word
                    self.push(&buf);
                    let cmd = (word & 0xFF) as u8;
                    self.on_brom_cmd_after_echo(cmd)?
                }
            }
            State::SendDaArgs { idx, mut buf, n } => {
                buf[n] = b;
                if n + 1 < 4 {
                    State::SendDaArgs { idx, buf, n: n + 1 }
                } else {
                    // Echo the argument
                    self.push(&buf);
                    let val = u32::from_be_bytes(buf);
                    match idx {
                        0 => {
                            self.send_addr = val;
                            State::SendDaArgs {
                                idx: 1,
                                buf: [0; 4],
                                n: 0,
                            }
                        }
                        1 => {
                            self.send_size = val as usize;
                            State::SendDaArgs {
                                idx: 2,
                                buf: [0; 4],
                                n: 0,
                            }
                        }
                        _ => {
                            self.send_siglen = val;
                            // Reject if SLA has not been bypassed
                            let status = if self.profile.sla_required && !self.bypassed {
                                wire::BROM_STATUS_SLA_REQUIRED
                            } else {
                                0
                            };
                            self.push(&status.to_be_bytes());
                            self.ev(format!(
                                "SEND_DA: addr=0x{:08X} size={} siglen={} status=0x{:04X}",
                                self.send_addr, self.send_size, self.send_siglen, status
                            ));
                            if status != 0 {
                                State::Brom
                            } else {
                                self.da_buf.clear();
                                State::SendDaData
                            }
                        }
                    }
                }
            }
            State::SendDaData => {
                self.da_buf.push(b);
                if self.da_buf.len() >= self.send_size {
                    let sum: u32 = self.da_buf.iter().map(|x| *x as u32).sum::<u32>() & 0xFFFF;
                    self.push(&(sum as u16).to_be_bytes());
                    self.push(&0u16.to_be_bytes());
                    self.ev(format!(
                        "SEND_DA: received {} bytes, checksum=0x{:04X}",
                        self.da_buf.len(),
                        sum
                    ));
                    self.da_stage = self.da_stage.saturating_add(1);
                    State::Brom
                } else {
                    State::SendDaData
                }
            }
            State::JumpEcho { mut buf, n } => {
                buf[n] = b;
                if n + 1 < 4 {
                    State::JumpEcho { buf, n: n + 1 }
                } else {
                    self.push(&buf);
                    State::JumpTrigger { buf: [0; 4], n: 0 }
                }
            }
            State::JumpTrigger { mut buf, n } => {
                buf[n] = b;
                if n + 1 < 4 {
                    State::JumpTrigger { buf, n: n + 1 }
                } else {
                    let addr = u32::from_be_bytes(buf);
                    self.ev(format!("JUMP_DA: 0x{:08X}", addr));
                    self.push(&[wire::BROM_JUMP_ACK]);
                    // DA started → send SYNC
                    self.push(&wire::XFLASH_SYNC_SIGNAL.to_le_bytes());
                    self.ev("DA: SYNC sent");
                    State::DaHeader { buf: [0; 12], n: 0 }
                }
            }
            State::DaHeader { mut buf, n } => {
                buf[n] = b;
                if n + 1 < wire::XFLASH_HEADER_LEN {
                    State::DaHeader { buf, n: n + 1 }
                } else {
                    let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
                    let dtype = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                    let len = u32::from_le_bytes(buf[8..12].try_into().unwrap()) as usize;
                    if magic != wire::XFLASH_MAGIC {
                        self.ev(format!("DA: packet header magic error 0x{:08X}", magic));
                        // Resync: discard until the next magic (simplified: return to header state)
                        return Ok(());
                    }
                    let _ = dtype;
                    if len > 1024 * 1024 {
                        self.ev(format!("DA: abnormal packet length {}", len));
                        return Ok(());
                    }
                    State::DaPayload {
                        len,
                        buf: Vec::with_capacity(len),
                    }
                }
            }
            State::ExploitId => {
                let id = b as usize;
                let accepted = id < SIM_EXPLOITS.len()
                    && self.profile.exploits.iter().any(|n| n == SIM_EXPLOITS[id]);
                let status = if accepted {
                    self.bypassed = true;
                    self.ev(format!("SIM exploit accepted: {}", SIM_EXPLOITS[id]));
                    0u8
                } else {
                    self.ev(format!("SIM exploit rejected: id={}", b));
                    1u8
                };
                self.push(&[wire::SIM_EXPLOIT_CMD, b, status]);
                State::Brom
            }
            State::DaPayload { len, mut buf } => {
                buf.push(b);
                if buf.len() >= len {
                    self.on_da_payload(&buf)?;
                    State::DaHeader { buf: [0; 12], n: 0 }
                } else {
                    State::DaPayload { len, buf }
                }
            }
        };
        Ok(())
    }

    fn on_brom_cmd(&mut self, b: u8) -> Result<State, PortError> {
        // Single-byte command: echo first, then respond
        self.push(&[b]);
        self.on_brom_cmd_after_echo(b)
    }

    fn on_brom_cmd_after_echo(&mut self, cmd: u8) -> Result<State, PortError> {
        Ok(match cmd {
            wire::BROM_GET_HW_CODE => {
                let mut resp = Vec::new();
                resp.extend_from_slice(&self.profile.hw_code.to_be_bytes());
                resp.extend_from_slice(&self.profile.hw_sub.to_be_bytes());
                self.push(&resp);
                self.ev(format!(
                    "GET_HW_CODE: 0x{:04X}/0x{:04X}",
                    self.profile.hw_code, self.profile.hw_sub
                ));
                State::Brom
            }
            wire::BROM_GET_TARGET_CONFIG => {
                let mut resp = Vec::new();
                resp.extend_from_slice(&self.profile.safety.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                self.push(&resp);
                self.ev(format!("GET_TARGET_CONFIG: 0x{:08X}", self.profile.safety));
                State::Brom
            }
            wire::BROM_SYNC => {
                let mut resp = Vec::new();
                resp.extend_from_slice(&self.profile.hw_ver.to_be_bytes());
                resp.extend_from_slice(&self.profile.sw_ver.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&[0x01, 0x00]);
                self.push(&resp);
                self.ev("SYNC(0xFC): ok");
                State::Brom
            }
            0xFE => {
                self.push(&[wire::BROM_SYNC_FE_ACK]);
                State::Brom
            }
            0xFF => State::Brom,
            wire::BROM_SEND_DA => State::SendDaArgs {
                idx: 0,
                buf: [0; 4],
                n: 0,
            },
            wire::BROM_JUMP_DA => State::JumpEcho { buf: [0; 4], n: 0 },
            // SIM: exploit handshake `0x1F <id>`, id agreed between host and device
            0xD6 => {
                self.push(&[0x00, 0x00]);
                self.push(&[0x00, 0x00]);
                State::Brom
            }
            other => {
                self.ev(format!("BROM: unsupported command 0x{:02X}", other));
                State::Brom
            }
        })
    }
}
