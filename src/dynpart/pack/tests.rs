//! Tests for `lpack`: replacement images written back across original extents.

use super::*;
use crate::fskit::capability::FsToolkit;
use crate::fskit::toolkit::FsToolkitApi;

const TOTAL: u64 = 16 * 1024 * 1024;
const PART_SIZE: u64 = 4 * 1024 * 1024;

fn super_spec() -> Vec<u8> {
    let mut out = b"SUPS".to_vec();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&TOTAL.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&("system".len() as u32).to_le_bytes());
    out.extend_from_slice(b"system");
    out.extend_from_slice(&PART_SIZE.to_le_bytes());
    out
}

fn build_super() -> Vec<u8> {
    FsToolkitApi
        .write_super_metadata(&super_spec())
        .expect("build super")
}

#[test]
fn pack_roundtrips_replacement() {
    let image = build_super();
    let payload = vec![0xABu8; 1024 * 1024];
    let packed = super::pack(&image, &[("system", &payload)]).unwrap();

    let back = crate::dynpart::unpack::unpack(&packed, "system").unwrap();
    assert_eq!(back.len() as u64, PART_SIZE);
    assert_eq!(&back[..payload.len()], &payload[..]);
    // Everything past the payload must be zeroed, not stale metadata-era bytes.
    assert!(back[payload.len()..].iter().all(|&b| b == 0));
}

#[test]
fn pack_rejects_oversized_replacement() {
    let image = build_super();
    let payload = vec![0u8; PART_SIZE as usize + 4096];
    let err = super::pack(&image, &[("system", &payload)]).unwrap_err();
    assert!(matches!(err, DynPartError::InvalidImage(_)), "{err:?}");
}

#[test]
fn pack_rejects_unknown_partition() {
    let image = build_super();
    let err = super::pack(&image, &[("vendor", &[0u8; 16])]).unwrap_err();
    assert!(matches!(err, DynPartError::InvalidImage(_)), "{err:?}");
}

#[test]
fn pack_leaves_input_untouched() {
    let image = build_super();
    let before = image.clone();
    let _ = super::pack(&image, &[("system", &[0x5Au8; 4096])]).unwrap();
    assert_eq!(image, before);
}
