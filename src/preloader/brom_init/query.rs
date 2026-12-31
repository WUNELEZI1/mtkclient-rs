//! Target-configuration query (BROM echo 0xD8).

use super::*;

impl Preloader {
    /// Read the target device security config
    /// Python mtk_preloader.py:517-542: echo(0xD8) → rbyte(6) → unpack(">IH")
    pub fn get_target_config(&mut self) -> Result<TargetConfig, String> {
        if !self.sendcmd(0xD8)? {
            return Err("Failed to get the target config: echo 0xD8 mismatch".into());
        }

        let mut buf = [0u8; 6];
        self.device
            .read_exact(&mut buf)
            .map_err(|e| format!("read target config: {}", e))?;
        let target_config = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let status = u16::from_be_bytes([buf[4], buf[5]]);
        trace!(
            "Target config: {:08X}, status: {:04X}",
            target_config, status
        );
        if status > 0xFF {
            return Err(format!("Get Target Config Error: status=0x{:04X}", status));
        }

        // chip is already set in init() step 2, so do not call it again
        let cfg = TargetConfig::from_raw(target_config);
        self.target_config = Some(cfg);
        Ok(cfg)
    }
}
