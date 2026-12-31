//! BROM sync/version sequence (FE / FF / FC), matching mtkclient
//! `get_blver`, `get_bromver` and `get_hw_sw_ver` (big-endian `>HHHH` fields).

use super::super::core::Preloader;
use log::trace;

impl Preloader {
    /// BROM sync sequence (FE, FF, FC)
    /// Brings the device to a ready state after a handshake or exploit
    pub fn sync_brom(&mut self) -> Result<(), String> {
        trace!("Starting the BROM sync sequence...");

        // 1. BROM sync: FE is not echoed verbatim (reference log: write FE → read 0x03)
        self.device
            .write(&[0xFE])
            .map_err(|e| format!("BROM sync FE write: {}", e))?;
        let mut fe_resp = [0u8; 1];
        self.device
            .read_exact(&mut fe_resp)
            .map_err(|e| format!("BROM sync FE read: {}", e))?;
        self.bl_ver = Some(fe_resp[0]);
        trace!("BROM sync FE response (GET_BL_VER): 0x{:02X}", fe_resp[0]);

        // 2. BROM FF: echo(0xFF) -> read the response
        self.device
            .write(&[0xFF])
            .map_err(|e| format!("BROM FF write: {}", e))?;
        let mut ff_resp = [0u8; 1];
        self.device
            .read_exact(&mut ff_resp)
            .map_err(|e| format!("BROM FF read: {}", e))?;
        self.brom_ver = Some(ff_resp[0]);
        trace!("BROM FF response (GET_VERSION): 0x{:02X}", ff_resp[0]);

        // 3. BROM FC: echo(0xFC) -> read 8 bytes of HW info
        if !self.echo_1byte(0xFC)? {
            return Err("BROM FC echo mismatch".into());
        }
        let mut hw_info = [0u8; 8];
        self.device
            .read_exact(&mut hw_info)
            .map_err(|e| format!("BROM read hw_info: {}", e))?;
        // GeekFlashTool / mtkclient `get_hw_sw_ver`: four big-endian u16 fields
        // (hw_sub_code, hw_ver, sw_ver, extra).
        let words = [
            u16::from_be_bytes([hw_info[0], hw_info[1]]),
            u16::from_be_bytes([hw_info[2], hw_info[3]]),
            u16::from_be_bytes([hw_info[4], hw_info[5]]),
            u16::from_be_bytes([hw_info[6], hw_info[7]]),
        ];
        self.hw_sw_ver = Some(words);
        trace!(
            "BROM HW/SW ver (FC): hw_sub={:04X} hw_ver={:04X} sw_ver={:04X} extra={:04X}",
            words[0], words[1], words[2], words[3]
        );

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preloader::transport::BromTransport;
    use std::collections::VecDeque;
    use std::time::Duration;

    struct SyncMock {
        written: Vec<u8>,
        replies: VecDeque<u8>,
    }

    impl BromTransport for SyncMock {
        fn write(&mut self, data: &[u8]) -> Result<usize, String> {
            self.written.extend_from_slice(data);
            Ok(data.len())
        }
        fn read_exact(&mut self, buf: &mut [u8]) -> Result<usize, String> {
            for b in buf.iter_mut() {
                *b = self.replies.pop_front().ok_or("mock: no reply")?;
            }
            Ok(buf.len())
        }
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, String> {
            if self.replies.is_empty() {
                return Err("mock: empty".into());
            }
            let n = buf.len().min(self.replies.len());
            for b in buf.iter_mut().take(n) {
                *b = self.replies.pop_front().unwrap();
            }
            Ok(n)
        }
        fn set_timeout(&mut self, _d: Duration) {}
        fn get_timeout(&self) -> Duration {
            Duration::ZERO
        }
        fn do_handshake(&mut self) -> Result<bool, String> {
            Ok(true)
        }
        fn is_libusb(&self) -> bool {
            true
        }
    }

    #[test]
    fn sync_brom_parses_fe_ff_fc_big_endian_fields() {
        // FE -> 0xFE (BROM blver), FF -> 0x05, FC echo 0xFC then 8 bytes >HHHH.
        let mut replies = VecDeque::new();
        replies.push_back(0xFE);
        replies.push_back(0x05);
        replies.push_back(0xFC); // echo of FC
        replies.extend([0x8A, 0x00, 0xCB, 0x01, 0x35, 0xC0, 0x00, 0x01]);
        let transport = SyncMock {
            written: Vec::new(),
            replies,
        };
        let mut p = Preloader::new(Box::new(transport));
        p.sync_brom().unwrap();
        assert_eq!(p.bl_ver, Some(0xFE));
        assert_eq!(p.brom_ver, Some(0x05));
        assert_eq!(p.hw_sw_ver, Some([0x8A00, 0xCB01, 0x35C0, 0x0001]));
    }
}
