//! BROM IO operations: DA load/jump + ME_ID/SOC_ID queries
//!
//! - `send_da`    — send the Download Agent (dynamic EP packet size chunking + retry + ZLP)
//! - `jump_da`    — jump to DA (5 retries, each with clear_halt + flush)
//! - `jump_bl`    — jump to Bootloader
//! - `get_me_id`  — read ME_ID
//! - `get_soc_id` — read SOC_ID

use super::core::Preloader;
use log::{info, trace};
use std::time::{Duration, Instant};

const DA_UPLOAD_TIMEOUT_MS: u64 = 2000;
const DA_UPLOAD_RETRY: u32 = 5;
const DA_UPLOAD_RETRY_DELAY_MS: u64 = 50;
const JUMP_DA_MAX_ATTEMPT: u32 = 5;

impl Preloader {
    /// SEND_DA: send the Download Agent to the device
    /// Matches the Python mtkclient 2.0.1 implementation
    pub fn send_da(
        &mut self,
        address: u32,
        size: u32,
        sig_len: u32,
        dadata: &[u8],
    ) -> Result<bool, String> {
        trace!(
            "SEND_DA: addr=0x{:08X}, size={}, sig_len={}",
            address, size, sig_len
        );

        // 1. echo(0xD7) command
        // Matches Python mtk_preloader.py: echo() converts the int via pack(">I") and sends 4 bytes.
        // In Preloader serial mode the device expects a 4-byte command; 1 byte causes a timeout.
        if !self.echo_4byte(0xD7)? {
            return Err("SEND_DA: echo 0xD7 mismatch".into());
        }

        // 2. Send parameters
        if !self.echo_4byte(address)? {
            return Err("SEND_DA: echo addr mismatch".into());
        }
        if !self.echo_4byte(size)? {
            return Err("SEND_DA: echo size mismatch".into());
        }
        if !self.echo_4byte(sig_len)? {
            return Err("SEND_DA: echo sig_len mismatch".into());
        }

        // 3. rword() reads status
        let status = self.rword()?;
        trace!("SEND_DA status: {:04X}", status);
        if status > 0xFF {
            return Err(format!("SEND_DA status error: {:04X}", status));
        }
        if status == 0x1D0D {
            return Err("SLA required".into());
        }

        // 4. Upload data
        let upload_start = Instant::now();
        // mtkclient 2.1.4.1 optimization: use dynamic EP_OUT.wMaxPacketSize instead of fixed 64B.
        // Keep a minimum of 64 in case the endpoint reports an abnormal value.
        let chunk_size = (self.device.out_ep_max_packet_size() as usize).max(64);
        trace!(
            "[UPLOAD] sending {} bytes, chunk={}",
            dadata.len(),
            chunk_size
        );

        // 4a. Set timeout
        let orig_timeout = self.device.get_timeout();
        self.device
            .set_timeout(Duration::from_millis(DA_UPLOAD_TIMEOUT_MS));

        // 4b. Send data (dynamic chunk, tail auto-fitted)
        let mut pos = 0;
        while pos < dadata.len() {
            let end = (pos + chunk_size).min(dadata.len());
            let mut attempt = 0;
            loop {
                attempt += 1;
                match self.device.write(&dadata[pos..end]) {
                    Ok(_) => break,
                    Err(e) => {
                        if attempt >= DA_UPLOAD_RETRY {
                            self.device.set_timeout(orig_timeout);
                            return Err(format!("upload_data write (pos={}): {}", pos, e));
                        }
                        trace!(
                            "[UPLOAD] write fail at pos={} (attempt {}): {}, retrying",
                            pos, attempt, e
                        );
                        std::thread::sleep(Duration::from_millis(DA_UPLOAD_RETRY_DELAY_MS));
                    }
                }
            }
            pos = end;
        }

        // 4c. ZLP
        trace!("[UPLOAD] sending ZLP");
        self.device
            .write(&[])
            .map_err(|e| format!("upload_data ZLP: {}", e))?;

        // 4d. Match Python: 35ms delay after ZLP to let the device process data
        std::thread::sleep(Duration::from_millis(35));

        // 4e. Restore timeout
        self.device.set_timeout(orig_timeout);

        // 5. Read checksum + status
        let checksum = self.rword()?;
        let status2 = self.rword()?;
        trace!(
            "SEND_DA checksum: {:04X}, status2: {:04X}",
            checksum, status2
        );
        let upload_elapsed = upload_start.elapsed();
        info!(
            "SEND_DA upload complete: {} bytes, took {:.1}ms",
            dadata.len(),
            upload_elapsed.as_secs_f64() * 1000.0
        );

        Ok(true)
    }

    /// JUMP_DA: jump to the Download Agent
    /// Protocol: echo(0xD5) → echo(addr) → write(addr) → [0x00...] → 0xC0
    /// The second addr triggers the jump; BROM may send 0~2 0x00 padding bytes, then DA sends 0xC0 to sync
    pub fn jump_da(&mut self, addr: u32) -> Result<bool, String> {
        let mut last_err = String::new();
        for attempt in 1..=JUMP_DA_MAX_ATTEMPT {
            self.flush_input_poll(Duration::from_millis(5), 40).ok();

            if !self.echo_1byte(0xD5)? {
                last_err = "jump_da: echo 0xD5 mismatch".to_string();
                trace!(
                    "[JUMP_DA] attempt {}: echo 0xD5 mismatch, retrying",
                    attempt
                );
                continue;
            }
            // First addr: BROM echoes it back normally
            if !self.echo_4byte(addr)? {
                last_err = "jump_da echo addr(1): mismatch".to_string();
                trace!(
                    "[JUMP_DA] attempt {}: first echo addr mismatch, retrying",
                    attempt
                );
                self.flush_input();
                continue;
            }
            // Second addr: triggers the jump
            self.device
                .write(&addr.to_be_bytes())
                .map_err(|e| format!("jump_da write addr(2): {}", e))?;

            // Wait for the DA's 0xC0 sync byte (skip 0x00 padding bytes)
            let orig_timeout = self.device.get_timeout();
            self.device.set_timeout(Duration::from_millis(5000));
            let mut found = false;
            loop {
                let mut byte = [0u8; 1];
                match self.device.read_exact(&mut byte) {
                    Ok(_) => {
                        if byte[0] == 0xC0 {
                            found = true;
                            break;
                        }
                        trace!("[JUMP_DA] skip 0x{:02X}, waiting for 0xC0", byte[0]);
                    }
                    Err(e) => {
                        trace!("[JUMP_DA] read error waiting for 0xC0: {}", e);
                        break;
                    }
                }
            }
            self.device.set_timeout(orig_timeout);

            if found {
                info!(
                    "jump_da succeeded: addr=0x{:08X}, attempt={}",
                    addr, attempt
                );
                return Ok(true);
            }

            last_err = "jump_da: no 0xC0 received".to_string();
            trace!("[JUMP_DA] attempt {}: no 0xC0 received, retrying", attempt);
        }
        Err(last_err)
    }

    /// JUMP_BL: jump to Bootloader
    /// Python: echo(JUMP_BL) → rword() → if <=0xFF → rword() → if <=0xFF → True
    ///
    /// Used by the system reboot/jump path: falls back when the watchdog reset
    /// (trigger_meta_reboot's WRITE32 flow) fails, commanding BROM to jump straight to
    /// the Bootloader so the device enters Preloader.
    pub fn jump_bl(&mut self) -> Result<bool, String> {
        if !self.echo_1byte(0xD6)? {
            return Err("jump_bl: echo 0xD6 mismatch".into());
        }
        let status = self.rword()?;
        trace!("jump_bl status: {:04X}", status);
        if status <= 0xFF {
            let status2 = self.rword()?;
            trace!("jump_bl status2: {:04X}", status2);
            Ok(status2 <= 0xFF)
        } else {
            Ok(false)
        }
    }

    /// Probe whether the current session is BROM or Preloader.
    ///
    /// Mirrors mtkclient: writing `GET_BL_VER` (0xFE) returns 0xFE in BROM, while
    /// Preloader answers with a version byte greater than 2. The `is_preloader_mode`
    /// flag is updated according to the answer.
    fn probe_brom_or_preloader(&mut self) -> Result<(), String> {
        self.device
            .write(&[0xFE])
            .map_err(|e| format!("probe mode write 0xFE: {e}"))?;
        let resp = self
            .device
            .read_exact_vec(1)
            .map_err(|e| format!("probe mode read: {e}"))?;
        if resp[0] == 0xFE {
            self.is_preloader_mode = false;
            Ok(())
        } else if resp[0] > 2 {
            self.is_preloader_mode = true;
            Ok(())
        } else {
            Err(format!(
                "unexpected GET_BL_VER response 0x{:02X} (neither BROM nor Preloader)",
                resp[0]
            ))
        }
    }

    /// Send a BROM/Preloader ID query and read the length-prefixed response.
    ///
    /// Wire format (same for ME_ID 0xE1 and SOC_ID 0xE7):
    /// write cmd -> read 1 byte echo -> read 4-byte BE length -> read data ->
    /// read 2-byte little-endian status.
    fn query_id(&mut self, cmd: u8, what: &str) -> Result<Vec<u8>, String> {
        /// Upper bound on the response length to avoid a hostile/corrupted length
        /// field driving an unbounded allocation.
        const MAX_ID_RESPONSE_LEN: usize = 4096;

        self.probe_brom_or_preloader()?;
        self.device
            .write(&[cmd])
            .map_err(|e| format!("{what}: write cmd 0x{cmd:02X}: {e}"))?;
        let echo = self
            .device
            .read_exact_vec(1)
            .map_err(|e| format!("{what}: read echo: {e}"))?;
        if echo[0] != cmd {
            return Err(format!(
                "{what}: echo mismatch (sent 0x{cmd:02X}, got 0x{:02X})",
                echo[0]
            ));
        }
        let len_bytes = self
            .device
            .read_exact_vec(4)
            .map_err(|e| format!("{what}: read length: {e}"))?;
        let length =
            u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
        if length > MAX_ID_RESPONSE_LEN {
            return Err(format!(
                "{what}: response length {length} exceeds limit {MAX_ID_RESPONSE_LEN}"
            ));
        }
        let data = self
            .device
            .read_exact_vec(length)
            .map_err(|e| format!("{what}: read data: {e}"))?;
        let status_bytes = self
            .device
            .read_exact_vec(2)
            .map_err(|e| format!("{what}: read status: {e}"))?;
        let status = u16::from_le_bytes([status_bytes[0], status_bytes[1]]);
        if status != 0 {
            return Err(format!("{what}: status error 0x{status:04X}"));
        }
        Ok(data)
    }

    /// GET_ME_ID (0xE1): read the device ME_ID.
    pub fn get_me_id(&mut self) -> Result<Vec<u8>, String> {
        self.query_id(0xE1, "GET_ME_ID")
    }

    /// GET_SOC_ID (0xE7): read the device SoC ID.
    pub fn get_soc_id(&mut self) -> Result<Vec<u8>, String> {
        self.query_id(0xE7, "GET_SOC_ID")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preloader::transport::BromTransport;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;

    struct IdMockTransport {
        read_buf: Vec<u8>,
        pos: usize,
        written: Rc<RefCell<Vec<u8>>>,
        timeout: Duration,
    }

    impl IdMockTransport {
        fn new(read_buf: Vec<u8>) -> Self {
            Self {
                read_buf,
                pos: 0,
                written: Rc::new(RefCell::new(Vec::new())),
                timeout: Duration::from_millis(1000),
            }
        }
    }

    impl BromTransport for IdMockTransport {
        fn write(&mut self, data: &[u8]) -> Result<usize, String> {
            self.written.borrow_mut().extend_from_slice(data);
            Ok(data.len())
        }
        fn read_exact(&mut self, buf: &mut [u8]) -> Result<usize, String> {
            if self.pos + buf.len() > self.read_buf.len() {
                return Err("mock: timeout".to_string());
            }
            buf.copy_from_slice(&self.read_buf[self.pos..self.pos + buf.len()]);
            self.pos += buf.len();
            Ok(buf.len())
        }
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, String> {
            let n = buf.len().min(self.read_buf.len() - self.pos);
            buf[..n].copy_from_slice(&self.read_buf[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
        fn set_timeout(&mut self, duration: Duration) {
            self.timeout = duration;
        }
        fn get_timeout(&self) -> Duration {
            self.timeout
        }
        fn do_handshake(&mut self) -> Result<bool, String> {
            Ok(true)
        }
        fn is_libusb(&self) -> bool {
            false
        }
    }

    fn id_reply(probe: u8, cmd: u8, data: &[u8], status: u16) -> Vec<u8> {
        let mut v = vec![probe, cmd];
        v.extend_from_slice(&(data.len() as u32).to_be_bytes());
        v.extend_from_slice(data);
        v.extend_from_slice(&status.to_le_bytes());
        v
    }

    #[test]
    fn get_me_id_in_brom_mode() {
        let data = [0xAAu8; 16];
        let transport = IdMockTransport::new(id_reply(0xFE, 0xE1, &data, 0));
        let written = Rc::clone(&transport.written);
        let mut p = Preloader::new(Box::new(transport));
        let got = p.get_me_id().unwrap();
        assert_eq!(got, data);
        assert!(!p.is_preloader_mode);
        assert_eq!(&*written.borrow(), &[0xFE, 0xE1]);
    }

    #[test]
    fn get_soc_id_in_preloader_mode() {
        let data = [0x55u8; 32];
        let transport = IdMockTransport::new(id_reply(0x05, 0xE7, &data, 0));
        let written = Rc::clone(&transport.written);
        let mut p = Preloader::new(Box::new(transport));
        p.is_preloader_mode = false;
        let got = p.get_soc_id().unwrap();
        assert_eq!(got, data);
        assert!(p.is_preloader_mode);
        assert_eq!(&*written.borrow(), &[0xFE, 0xE7]);
    }

    #[test]
    fn id_query_rejects_non_zero_status() {
        let transport = IdMockTransport::new(id_reply(0xFE, 0xE1, &[], 0x0101));
        let mut p = Preloader::new(Box::new(transport));
        let err = p.get_me_id().unwrap_err();
        assert!(err.contains("0x0101"), "unexpected error: {err}");
    }

    #[test]
    fn id_query_rejects_oversized_length_before_allocating() {
        let mut buf = vec![0xFE, 0xE7];
        buf.extend_from_slice(&u32::MAX.to_be_bytes());
        let transport = IdMockTransport::new(buf);
        let mut p = Preloader::new(Box::new(transport));
        let err = p.get_soc_id().unwrap_err();
        assert!(err.contains("exceeds limit"), "unexpected error: {err}");
    }

    #[test]
    fn id_query_rejects_echo_mismatch_and_bad_probe() {
        let transport = IdMockTransport::new(vec![0xFE, 0x55]);
        let mut p = Preloader::new(Box::new(transport));
        assert!(p.get_me_id().unwrap_err().contains("echo mismatch"));

        let transport = IdMockTransport::new(vec![0x01]);
        let mut p = Preloader::new(Box::new(transport));
        assert!(p.get_me_id().unwrap_err().contains("unexpected GET_BL_VER"));
    }
}
