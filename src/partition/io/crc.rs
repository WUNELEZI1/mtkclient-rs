//! GPT CRC verification report logging

use crate::partition::GptInfo;
use log::{debug, warn};

pub(crate) fn log_gpt_crc_report(gpt_info: &GptInfo<'_>) {
    match gpt_info.crc_report() {
        Ok(report) => {
            if report.header_ok() {
                debug!(
                    "GPT header CRC check passed: 0x{:08X}",
                    report.stored_header_crc32
                );
            } else {
                warn!(
                    "GPT header CRC check failed: stored=0x{:08X}, computed=0x{:08X}",
                    report.stored_header_crc32, report.calculated_header_crc32
                );
            }

            if report.partition_entries_ok() {
                debug!(
                    "GPT partition entry CRC check passed: 0x{:08X}",
                    report.stored_partition_entries_crc32
                );
            } else {
                warn!(
                    "GPT partition entry CRC check failed: stored=0x{:08X}, computed=0x{:08X}",
                    report.stored_partition_entries_crc32,
                    report.calculated_partition_entries_crc32
                );
            }
        }
        Err(e) => warn!("GPT CRC check skipped: {}", e),
    }
}
