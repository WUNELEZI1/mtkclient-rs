//! `read`: dump partition contents into an image file.
//!
//! Only declares `StorageRead`; it does not care how the DA was obtained or
//! whether bypass was needed.
//!
//! On-disk strategy: write `<out>.part` first, then rename to `<out>` only after
//! everything succeeds, so an interrupted transfer never leaves a half image to
//! fool later flashing/verification steps.

use std::io::Write;

use log::info;

use super::{Op, OpCtx, OpOutcome};
use crate::core::capability::{Capability, CapabilitySet};

/// Chunk size (1 MiB): matches the per-call READ_DATA limit of the on-device DA.
const CHUNK: u64 = 0x10_0000;

/// Reads a partition into a file.
pub struct ReadOp {
    pub part: String,
    pub out: String,
}

impl Op for ReadOp {
    fn name(&self) -> &'static str {
        "read"
    }

    fn required_caps(&self) -> CapabilitySet {
        CapabilitySet::EMPTY
            .with(Capability::StorageRead)
            .with(Capability::GptParsed)
    }

    fn run(&self, ctx: &mut OpCtx<'_>) -> Result<OpOutcome, String> {
        let span = ctx.session.find_partition(&self.part)?;
        if span.size == 0 {
            return Err(format!(
                "Partition {} has size 0; refusing to read",
                self.part
            ));
        }
        info!(
            "Reading {} @ 0x{:X} ({} bytes) -> {}",
            self.part, span.addr, span.size, self.out
        );

        let tmp = format!("{}.part", self.out);
        let mut file = std::fs::File::create(&tmp)
            .map_err(|e| format!("Failed to create temp file {}: {}", tmp, e))?;
        let progress = crate::progress::ProgressBar::new(span.size);
        progress.set_message(format!("reading {} @ 0x{:X}", self.part, span.addr));

        let mut done = 0u64;
        let mut next_report = 64 * 1024 * 1024;
        while done < span.size {
            let take = (span.size - done).min(CHUNK);
            let chunk = ctx.session.read_flash(span.addr + done, take)?;
            if chunk.len() as u64 != take {
                progress.abandon_with_message(format!("read {} length mismatch", self.part));
                let _ = std::fs::remove_file(&tmp);
                return Err(format!(
                    "Read length mismatch: expected {} got {} (@0x{:X})",
                    take,
                    chunk.len(),
                    span.addr + done
                ));
            }
            file.write_all(&chunk)
                .map_err(|e| format!("Failed to write {}: {}", tmp, e))?;
            done += take;
            progress.set_position(done);
            if done >= next_report && done < span.size {
                info!(
                    "  Read {:.1} MiB / {:.1} MiB",
                    done as f64 / 1048576.0,
                    span.size as f64 / 1048576.0
                );
                next_report += 64 * 1024 * 1024;
            }
        }
        file.flush().ok();
        drop(file);
        std::fs::rename(&tmp, &self.out)
            .map_err(|e| format!("Failed to commit target file {}: {}", self.out, e))?;
        progress.finish_with_message(format!("read {} ({} bytes)", self.out, done));
        info!("Done: {} ({} bytes)", self.out, done);

        Ok(OpOutcome {
            summary: format!("{} -> {} ({} bytes)", self.part, self.out, done),
            artifacts: vec![self.out.clone()],
            facts: vec![
                ("bytes".into(), done.to_string()),
                ("addr".into(), format!("0x{:X}", span.addr)),
            ],
        })
    }
}
