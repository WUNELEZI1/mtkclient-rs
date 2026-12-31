//! Unit tests for block-index diff planning.

use super::*;

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + i / 7) & 0xFF) as u8).collect()
}

#[test]
fn full_index_roundtrip() {
    let data = pattern(4096);
    let idx = BlockIndex::build_full(&data, 512).unwrap();
    assert_eq!(idx.valid_blocks(), 8);
    let bytes = idx.to_bytes();
    let parsed = BlockIndex::from_bytes(&bytes).unwrap();
    assert_eq!(parsed, idx);
}

#[test]
fn from_bytes_rejects_corruption() {
    let data = pattern(1024);
    let mut bytes = BlockIndex::build_full(&data, 256).unwrap().to_bytes();
    bytes[20] ^= 0xFF; // flip a payload byte
    assert!(BlockIndex::from_bytes(&bytes).is_err());
}

#[test]
fn from_bytes_rejects_bad_magic() {
    let mut bytes = BlockIndex::build_full(&pattern(512), 256)
        .unwrap()
        .to_bytes();
    bytes[0] = b'X';
    assert!(BlockIndex::from_bytes(&bytes).is_err());
}

#[test]
fn stale_fingerprint_is_refused() {
    let old = pattern(1024);
    let idx = BlockIndex::build_full(&old, 256).unwrap();
    let mut drifted = old.clone();
    drifted[100] ^= 0xFF; // device content changed since index was built
    let target = pattern(2048);
    assert!(idx.verify(&drifted).is_err());
    // A stale device baseline must be refused even though target is valid.
    assert!(diff_against(&idx, &drifted, &target).is_err());
}

#[test]
fn identical_image_needs_no_writes() {
    let data = pattern(1024);
    let idx = BlockIndex::build_full(&data, 256).unwrap();
    let plan = diff_against(&idx, &data, &data).unwrap();
    assert!(plan.write_spans.is_empty());
    assert_eq!(plan.kept_blocks, 4);
    assert_eq!(plan.skip_ratio(), 1.0);
}

#[test]
fn changed_block_is_isolated_then_coalesced() {
    // `baseline` = what is currently on the device, `target` = new image.
    let baseline = pattern(2048);
    let idx = BlockIndex::build_full(&baseline, 256).unwrap();
    let mut target = baseline.clone();
    target[256..512].fill(0); // block 1 changed
    target[1536..1792].fill(0); // block 6 changed
    let plan = diff_against(&idx, &baseline, &target).unwrap();
    assert_eq!(plan.write_spans.len(), 2);
    assert_eq!(
        plan.write_spans[0],
        WriteSpan {
            offset: 256,
            length: 256
        }
    );
    assert_eq!(
        plan.write_spans[1],
        WriteSpan {
            offset: 1536,
            length: 256
        }
    );
}

#[test]
fn adjacent_changed_blocks_are_merged() {
    let baseline = pattern(2048);
    let idx = BlockIndex::build_full(&baseline, 256).unwrap();
    let mut target = baseline.clone();
    target[256..1024].fill(0); // blocks 1,2,3 changed
    let plan = diff_against(&idx, &baseline, &target).unwrap();
    assert_eq!(
        plan.write_spans,
        vec![WriteSpan {
            offset: 256,
            length: 768
        }]
    );
}

#[test]
fn sparse_ranges_dump_only_valid_blocks() {
    let data = pattern(1024);
    let idx = BlockIndex::from_ranges(&data, 256, &[(0, 256), (512, 256)]).unwrap();
    assert_eq!(idx.valid_blocks(), 2);
    assert_eq!(
        idx.dump_spans(),
        vec![
            WriteSpan {
                offset: 0,
                length: 256
            },
            WriteSpan {
                offset: 512,
                length: 256
            },
        ]
    );
}

#[test]
fn coalesce_merges_overlaps() {
    let spans = vec![
        WriteSpan {
            offset: 0,
            length: 100,
        },
        WriteSpan {
            offset: 80,
            length: 100,
        },
        WriteSpan {
            offset: 300,
            length: 50,
        },
    ];
    assert_eq!(
        coalesce_spans(spans.into_iter()),
        vec![
            WriteSpan {
                offset: 0,
                length: 180
            },
            WriteSpan {
                offset: 300,
                length: 50
            },
        ]
    );
}

#[test]
fn bmap_minimal_parse() {
    let xml = r#"<?xml version="1.0"?>
<bmap version="1.2">
  <BlockSize>4096</BlockSize>
  <BlockCount>8</BlockCount>
  <Map>
    <BlockRange start="0" end="2"/>
    <BlockRange start="5" end="8"/>
  </Map>
</bmap>"#;
    assert_eq!(parse_bmap_block_size(xml), Some(4096));
    assert_eq!(
        parse_bmap_ranges(xml, 4096),
        vec![(0, 8192), (20480, 12288)]
    );
}

#[test]
fn parallel_build_matches_serial_and_keeps_order() {
    // Determinism contract for M9 Step 1: the parallel CRC map must produce
    // exactly the same spans (start + crc, in order) as a serial reference.
    let data = pattern(64 * 1024 + 137); // many blocks + a partial tail
    let bs = 512usize;
    let idx = BlockIndex::build_full(&data, bs as u64).unwrap();
    let mut serial = Vec::new();
    for (i, chunk) in data.chunks(bs).enumerate() {
        serial.push(BlockSpan {
            start: i as u64,
            blocks: 1,
            crc: crc32(chunk),
        });
    }
    assert_eq!(idx.spans, serial, "parallel spans must equal serial order");

    // from_ranges (parallel filter+CRC) must also match the serial subset.
    let ranges = [(0u64, 2048u64), (10_000, 5000), (60_000, 9000)];
    let sparse = BlockIndex::from_ranges(&data, bs as u64, &ranges).unwrap();
    let mut nblocks = vec![false; data.len().div_ceil(bs)];
    for &(start, len) in &ranges {
        if len == 0 {
            continue;
        }
        let first = start / bs as u64;
        let last = (start + len - 1) / bs as u64;
        for b in first..=last.min(nblocks.len() as u64 - 1) {
            nblocks[b as usize] = true;
        }
    }
    let mut serial_sparse = Vec::new();
    for (i, chunk) in data.chunks(bs).enumerate() {
        if nblocks.get(i).copied().unwrap_or(false) {
            serial_sparse.push(BlockSpan {
                start: i as u64,
                blocks: 1,
                crc: crc32(chunk),
            });
        }
    }
    assert_eq!(sparse.spans, serial_sparse, "sparse spans must be ordered");
}
