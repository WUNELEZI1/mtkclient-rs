//! `delta_write`: write only the changed blocks of an image into a partition.
//!
//! The span list comes from an offline `twin plan` (or any JSON with the same
//! `{spans:[{offset,length}]}` shape). Every span must be 512-byte aligned and
//! inside both the image and the partition; authorization and read-back
//! verification apply exactly as for a full `WriteOp`.

use std::io::{Read, Seek, SeekFrom};

use log::{info, warn};

use super::checkpoint::Crc32;
use super::{Op, OpCtx, OpOutcome};
use crate::auth::Operation;
use crate::core::capability::{Capability, CapabilitySet};
use crate::jsonparse::{Value, parse};
use crate::planning::twin::Span;

/// Maximum bytes sent in one `write_flash` call.
const WRITE_CHUNK: u64 = 64 * 1024;
/// Alignment required by DA storage writes.
const BLOCK: u64 = 512;

/// Write only given byte ranges from `file` into `part`.
pub struct DeltaWriteOp {
    pub part: String,
    pub file: String,
    pub spans: Vec<Span>,
    pub verify: bool,
}

/// Parse a twin spans JSON file (strict: rejects unknown/malformed fields).
pub fn parse_spans_json(text: &str) -> Result<Vec<Span>, String> {
    let v = parse(text).map_err(|e| format!("invalid spans JSON: {e}"))?;
    let arr = v
        .get("spans")
        .and_then(Value::as_array)
        .ok_or("spans JSON: missing `spans` array")?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let offset = item
            .get("offset")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("spans[{i}]: missing numeric `offset`"))?;
        let length = item
            .get("length")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("spans[{i}]: missing numeric `length`"))?;
        if length == 0 || offset % BLOCK != 0 || length % BLOCK != 0 {
            return Err(format!(
                "spans[{i}]: offset/length must be positive 512-byte multiples (got {offset}/{length})"
            ));
        }
        out.push(Span { offset, length });
    }
    if out.is_empty() {
        return Err("spans JSON: empty span list".into());
    }
    Ok(out)
}

impl Op for DeltaWriteOp {
    fn name(&self) -> &'static str {
        "delta_write"
    }

    fn required_caps(&self) -> CapabilitySet {
        CapabilitySet::EMPTY
            .with(Capability::StorageWrite)
            .with(Capability::GptParsed)
    }

    fn run(&self, ctx: &mut OpCtx<'_>) -> Result<OpOutcome, String> {
        if self.spans.is_empty() {
            return Err("delta write: no changed spans (nothing to do)".into());
        }
        let meta = std::fs::metadata(&self.file)
            .map_err(|e| format!("Cannot read image {}: {}", self.file, e))?;
        let file_size = meta.len();
        let padded_size = file_size.div_ceil(BLOCK) * BLOCK;
        let span = ctx.session.find_partition(&self.part)?;

        let mut total = 0u64;
        for (i, s) in self.spans.iter().enumerate() {
            if s.offset % BLOCK != 0 || s.length % BLOCK != 0 || s.length == 0 {
                return Err(format!(
                    "span[{i}] is not a positive 512-byte aligned range ({}/{})",
                    s.offset, s.length
                ));
            }
            if s.offset
                .checked_add(s.length)
                .is_none_or(|end| end > padded_size || end > span.size)
            {
                return Err(format!(
                    "span[{i}] 0x{:X}+0x{:X} exceeds image/partition bounds",
                    s.offset, s.length
                ));
            }
            total = total
                .checked_add(s.length)
                .ok_or("delta write: total span length overflow")?;
        }

        // Same authorization gate as a full write.
        ctx.authorize_partition(&self.part, Operation::Write)?;

        let mut file = std::fs::File::open(&self.file)
            .map_err(|e| format!("Cannot open image {}: {}", self.file, e))?;
        let progress = crate::progress::ProgressBar::new(total);
        progress.set_message(format!(
            "delta writing {} ({} spans)",
            self.part,
            self.spans.len()
        ));
        let mut done = 0u64;
        let mut buf = vec![0u8; WRITE_CHUNK as usize];

        for s in &self.spans {
            file.seek(SeekFrom::Start(s.offset))
                .map_err(|e| format!("seek {}: {e}", self.file))?;
            let mut remaining = s.length;
            let mut off = s.offset;
            while remaining > 0 {
                let take = remaining.min(WRITE_CHUNK);
                let want = take as usize;
                buf[..want].fill(0);
                // Only the image's real bytes are read; the tail of a short final
                // block stays zero-padded, matching WriteOp's PaddedReader.
                let avail = file_size.saturating_sub(off).min(take) as usize;
                if avail > 0 {
                    file.read_exact(&mut buf[..avail])
                        .map_err(|e| format!("read {} @0x{:X}: {e}", self.file, off))?;
                }
                let addr = span.addr + off;
                ctx.session.write_flash(addr, &buf[..want])?;
                if self.verify {
                    let got = ctx.session.read_flash(addr, take)?;
                    if got.len() as u64 != take || got != buf[..want] {
                        return Err(format!(
                            "delta write read-back mismatch in {} @0x{:X} ({} bytes)",
                            self.part, off, take
                        ));
                    }
                }
                off += take;
                remaining -= take;
                done += take;
                progress.set_position(done);
            }
        }
        progress.finish_with_message(format!(
            "delta wrote {} ({} bytes, {} spans)",
            self.part,
            done,
            self.spans.len()
        ));
        info!(
            "Delta write complete: {} spans, {} bytes written{}",
            self.spans.len(),
            done,
            if self.verify { ", verified" } else { "" }
        );
        if !self.verify {
            warn!("Delta write verification disabled (--no-verify)");
        }
        Ok(OpOutcome {
            summary: format!(
                "delta wrote {} ({} bytes in {} spans)",
                self.part,
                done,
                self.spans.len()
            ),
            artifacts: Vec::new(),
            facts: vec![
                ("bytes_written".into(), done.to_string()),
                ("spans".into(), self.spans.len().to_string()),
                ("verified".into(), self.verify.to_string()),
                ("image_crc32".into(), {
                    let mut f = std::fs::File::open(&self.file)
                        .map_err(|e| format!("reopen {}: {e}", self.file))?;
                    let mut crc = Crc32::new();
                    let mut b = vec![0u8; 1 << 20];
                    loop {
                        let n = f.read(&mut b).map_err(|e| e.to_string())?;
                        if n == 0 {
                            break;
                        }
                        crc.update(&b[..n]);
                    }
                    format!("{:08x}", crc.finalize())
                }),
            ],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates_span_json() {
        let spans = parse_spans_json(
            "{\"part\":\"boot_a\",\"spans\":[{\"offset\":512,\"length\":1024},{\"offset\":4096,\"length\":512}]}",
        )
        .unwrap();
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].offset, 512);
        assert_eq!(spans[1].length, 512);
        assert!(parse_spans_json("{\"spans\":[]}").is_err());
        assert!(parse_spans_json("{\"spans\":[{\"offset\":1,\"length\":512}]}").is_err());
        assert!(parse_spans_json("{\"spans\":[{\"offset\":0,\"length\":0}]}").is_err());
    }
}
