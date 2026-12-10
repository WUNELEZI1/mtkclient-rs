//! Pure-Rust xz container parsing + LZMA2 decompression, with no external dependencies.
//!
//! xz stream: 12-byte stream header → zero or more Blocks → Index → 12-byte stream footer.
//! The Block header carries the filter chain; the boot ramdisk only uses LZMA2 (filter id 0x21).
//! LZMA2 chunk: 0x00 terminates; 0x01/0x02 are uncompressed chunks; 0x80..=0xFF are LZMA-compressed chunks.
//!
//! Current implementation: full xz container parsing plus LZMA2 uncompressed chunks; LZMA-compressed
//! chunks are decoded by `lzma2_lzma_chunk` (see the LZMA decoder in this file).

use crate::compress::{Error, Result};

const STREAM_MAGIC: &[u8; 6] = &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
#[allow(dead_code)] // Reserved: stream footer check (parsing currently stops at the Index, footer is not read)
const FOOTER_MAGIC: &[u8; 2] = b"YZ";

/// Decompress an xz stream, returning all block data concatenated.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 24 {
        return Err(Error::msg("xz: data too short"));
    }
    if &data[0..6] != STREAM_MAGIC {
        return Err(Error::msg("xz: stream header magic error"));
    }
    // Stream flags CRC check (CRC32 over the 2-byte flags field)
    let flags = &data[6..8];
    let want_flag_crc = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let mut fc = crate::compress::Crc32::new();
    fc.feed(flags);
    if fc.finalize() != want_flag_crc {
        return Err(Error::msg("xz: stream header flags CRC error"));
    }
    let check_type = flags[1] & 0x0F;

    let mut pos = 12usize;
    let mut out = Vec::new();
    // Parse blocks one by one until the Index is reached (its first byte is 0x00).
    while pos < data.len() {
        if data[pos] == 0x00 {
            break; // Index starts here
        }
        let (filters, hdr_end) = parse_block_header(data, pos)?;
        pos = hdr_end;

        let mut dict_size = 1u32 << 23; // Default 8 MiB; overridden by the LZMA2 props
        for f in &filters {
            if f.id == 0x21 {
                dict_size = lzma2_dict_size(f.props.first().copied().unwrap_or(22));
            } else {
                return Err(Error::msg(format!(
                    "xz: unsupported filter id 0x{:X}",
                    f.id
                )));
            }
        }
        if filters.is_empty() {
            return Err(Error::msg("xz: block has no filters"));
        }

        // Compressed data runs up to the padding/check; the boundary comes from the size field
        // in the block header or from the Index.
        // Simplest path for xz uncompressed blocks: parse LZMA2 chunks one by one until the 0x00 end marker.
        let (decoded, consumed) = lzma2_decompress(&data[pos..], dict_size)?;
        out.extend_from_slice(&decoded);
        pos += consumed;

        // Block padding up to 4-byte alignment + check field
        pos = align4(pos);
        pos += check_size(check_type);
        if pos > data.len() {
            return Err(Error::msg("xz: block out of bounds"));
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct Filter {
    id: u32,
    props: Vec<u8>,
}

/// Parse the Block Header, returning (filter list, offset just past the header).
fn parse_block_header(data: &[u8], pos: usize) -> Result<(Vec<Filter>, usize)> {
    let hsize = ((data[pos] as usize) + 1) * 4;
    if pos + hsize > data.len() {
        return Err(Error::msg("xz: block header out of bounds"));
    }
    let hdr = &data[pos..pos + hsize];
    let flags = hdr[1];
    let nfilters = (flags & 0x03) as usize + 1;
    let mut p = 2usize;
    // Optional size fields (unused by this implementation, skipped)
    if flags & 0x40 != 0 {
        p = skip_varint(hdr, p)?;
    }
    if flags & 0x80 != 0 {
        p = skip_varint(hdr, p)?;
    }
    let mut filters = Vec::with_capacity(nfilters);
    for _ in 0..nfilters {
        let (id, np) = read_varint(hdr, p)?;
        p = np;
        let (psize, np2) = read_varint(hdr, p)?;
        p = np2;
        let end = p + psize as usize;
        if end > hsize - 4 {
            return Err(Error::msg("xz: filter props out of bounds"));
        }
        filters.push(Filter {
            id,
            props: hdr[p..end].to_vec(),
        });
        p = end;
    }
    // Before the 4-byte CRC32 at the end of the header there is padding
    // (this implementation does not verify the header CRC).
    Ok((filters, pos + hsize))
}

fn read_varint(data: &[u8], mut p: usize) -> Result<(u32, usize)> {
    let mut v = 0u32;
    let mut shift = 0;
    loop {
        let b = *data
            .get(p)
            .ok_or_else(|| Error::msg("xz: varint truncated"))?;
        p += 1;
        v |= ((b & 0x7F) as u32) << shift;
        if b & 0x80 == 0 {
            return Ok((v, p));
        }
        shift += 7;
        if shift >= 28 {
            return Err(Error::msg("xz: varint overflow"));
        }
    }
}

fn skip_varint(data: &[u8], p: usize) -> Result<usize> {
    Ok(read_varint(data, p)?.1)
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn check_size(check_type: u8) -> usize {
    match check_type {
        0x00 => 0,
        0x01 => 4,  // CRC32
        0x04 => 8,  // CRC64
        0x0A => 32, // SHA256
        _ => 0,
    }
}

/// LZMA2 props byte → dictionary size.
fn lzma2_dict_size(prop: u8) -> u32 {
    if prop >= 40 {
        return 0xFFFF_FFFF;
    }
    (2 | (prop & 1) as u32) << (prop / 2 + 11)
}

/// Decode LZMA2 data (up to the 0x00 end marker), returning (output, bytes consumed).
///
/// LZMA2 chunk semantics (AOSP/xz spec):
/// - 0x00: end; 0x01: uncompressed chunk; 0x02: uncompressed chunk + dictionary reset;
/// - 0x80..=0xFF: LZMA-compressed chunk, where `(ctrl >> 5) & 3` is the reset mode:
///   0=continue, 1=reset state, 2=reset state + properties, 3=reset dictionary as well.
///
/// The probability state carries over across chunks (unless reset); a dictionary reset does not
/// clear the history output in this implementation, because after a reset the encoder never
/// emits a match pointing at pre-reset data, so keeping the history does not affect correctness.
fn lzma2_decompress(data: &[u8], _dict_size: u32) -> Result<(Vec<u8>, usize)> {
    use crate::compress::lzma::LzmaState;

    let mut pos = 0usize;
    let mut out = Vec::new();
    // Default properties lc=3 lp=0 pb=2; the first compressed chunk usually overrides them with a props reset.
    let mut state = LzmaState::new(3, 0, 2)?;

    loop {
        let ctrl = *data
            .get(pos)
            .ok_or_else(|| Error::msg("xz: LZMA2 data missing the end marker"))?;
        pos += 1;
        if ctrl == 0x00 {
            break;
        }
        if ctrl == 0x01 || ctrl == 0x02 {
            // Uncompressed chunk: 2-byte big-endian (size-1)
            let n = u16::from_be_bytes(
                data.get(pos..pos + 2)
                    .ok_or_else(|| Error::msg("xz: LZMA2 uncompressed block length truncated"))?
                    .try_into()
                    .unwrap(),
            ) as usize
                + 1;
            pos += 2;
            let end = pos
                .checked_add(n)
                .ok_or_else(|| Error::msg("xz: length overflow"))?;
            if end > data.len() {
                return Err(Error::msg("xz: LZMA2 uncompressed block out of bounds"));
            }
            out.extend_from_slice(&data[pos..end]);
            pos = end;
            continue;
        }
        if ctrl < 0x80 {
            return Err(Error::msg(format!(
                "xz: invalid LZMA2 control byte 0x{ctrl:02X}"
            )));
        }

        let reset_mode = (ctrl >> 5) & 0x3;
        let size_lo = u16::from_be_bytes(
            data.get(pos..pos + 2)
                .ok_or_else(|| Error::msg("xz: LZMA2 size field truncated"))?
                .try_into()
                .unwrap(),
        ) as usize;
        // unpacked_size = ((ctrl & 0x1F) << 16 | size_lo) + 1 (the +1 applies to the whole combined value).
        let unpacked_size = ((((ctrl & 0x1F) as usize) << 16) | size_lo) + 1;
        pos += 2;

        // Field order (LZMA2 spec): ctrl → unpacked_size(2) → packed_size(2)
        // → props byte (only when reset_mode>=2) → compressed data.
        let csize = u16::from_be_bytes(
            data.get(pos..pos + 2)
                .ok_or_else(|| Error::msg("xz: LZMA2 compressed block length truncated"))?
                .try_into()
                .unwrap(),
        ) as usize
            + 1;
        pos += 2;

        // reset_mode>=1 resets the probability state; >=2 additionally carries a new properties
        // byte (located after packed_size).
        if reset_mode >= 1 {
            let (lc, lp, pb) = if reset_mode >= 2 {
                let props = *data
                    .get(pos)
                    .ok_or_else(|| Error::msg("xz: LZMA2 props truncated"))?
                    as u32;
                pos += 1;
                if props >= 9 * 5 * 5 {
                    return Err(Error::msg("xz: invalid LZMA2 props"));
                }
                let lc = props % 9;
                let lp = (props / 9) % 5;
                let pb = props / (9 * 5);
                if lc + lp > 4 {
                    return Err(Error::msg(format!("xz: invalid LZMA2 lc+lp ({lc}+{lp})")));
                }
                (lc, lp, pb)
            } else {
                state.props()
            };
            state.reset(lc, lp, pb)?;
        }

        let cend = pos
            .checked_add(csize)
            .ok_or_else(|| Error::msg("xz: length overflow"))?;
        if cend > data.len() {
            return Err(Error::msg("xz: LZMA2 compressed block out of bounds"));
        }

        let target = out
            .len()
            .checked_add(unpacked_size)
            .ok_or_else(|| Error::msg("xz: decompression target length overflow"))?;
        state.decode(&data[pos..cend], target, &mut out)?;
        pos = cend;
    }
    Ok((out, pos))
}
