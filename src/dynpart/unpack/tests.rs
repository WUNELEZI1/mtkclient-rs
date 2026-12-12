//! Tests for `lunpack`: real LP metadata produced by the vendored toolkit.

use super::*;
use crate::fskit::capability::FsToolkit;
use crate::fskit::toolkit::FsToolkitApi;

const TOTAL: u64 = 16 * 1024 * 1024;
const DATA_START: usize = 1024 * 1024;
const PART_SIZE: u64 = 4 * 1024 * 1024;

fn super_spec(parts: &[(&str, u64)]) -> Vec<u8> {
    let mut out = b"SUPS".to_vec();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&TOTAL.to_le_bytes());
    out.extend_from_slice(&(parts.len() as u32).to_le_bytes());
    for (name, size) in parts {
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&size.to_le_bytes());
    }
    out
}

fn build_super() -> Vec<u8> {
    FsToolkitApi
        .write_super_metadata(&super_spec(&[("system", PART_SIZE)]))
        .expect("build super")
}

#[test]
fn unpack_reads_extent_bytes() {
    let mut image = build_super();
    let marker = b"MTK-DYNPART-TEST";
    image[DATA_START..DATA_START + marker.len()].copy_from_slice(marker);

    let data = super::unpack(&image, "system").unwrap();
    assert_eq!(data.len() as u64, PART_SIZE);
    assert_eq!(&data[..marker.len()], marker);
}

#[test]
fn unpack_rejects_unknown_partition() {
    let image = build_super();
    let err = super::unpack(&image, "vendor").unwrap_err();
    assert!(matches!(err, DynPartError::InvalidImage(_)), "{err:?}");
}

#[test]
fn unpack_rejects_non_super_image() {
    let err = super::unpack(&[0u8; 4096], "system").unwrap_err();
    assert!(matches!(err, DynPartError::InvalidImage(_)), "{err:?}");
}
