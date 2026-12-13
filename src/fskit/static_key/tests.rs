//! Tests for the static key provider.

use super::*;

const META_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const CE_HEX: &str = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";

#[test]
fn from_hex_parses_both_keys() {
    let p = StaticKeyProvider::from_hex(META_HEX, CE_HEX).unwrap();
    assert_eq!(p.label(), "static");
    let meta = p.unwrap_metadata_key(&[]).unwrap();
    assert_eq!(meta[0], 0x00);
    assert_eq!(meta[31], 0x1f);
    let ce = p.unwrap_ce_key(&[]).unwrap();
    assert_eq!(ce[0], 0x1f);
}

#[test]
fn from_hex_accepts_0x_prefix() {
    let p = StaticKeyProvider::from_hex(&format!("0x{META_HEX}"), &format!("0X{CE_HEX}")).unwrap();
    assert_eq!(p.metadata_key()[0], 0x00);
}

#[test]
fn from_hex_rejects_wrong_length() {
    let err = StaticKeyProvider::from_hex("0011", CE_HEX).unwrap_err();
    assert!(matches!(err, FsError::LengthMismatch { .. }), "{err:?}");
    let err = StaticKeyProvider::from_hex(META_HEX, &format!("{CE_HEX}00")).unwrap_err();
    assert!(matches!(err, FsError::LengthMismatch { .. }), "{err:?}");
}

#[test]
fn from_hex_rejects_non_hex() {
    let err = StaticKeyProvider::from_hex("zz", CE_HEX).unwrap_err();
    assert!(matches!(err, FsError::InvalidInput(_)), "{err:?}");
}

#[test]
fn unwrap_rejects_oversized_blob() {
    let p = StaticKeyProvider::new([1u8; KEY_LEN], [2u8; KEY_LEN]);
    let err = p
        .unwrap_metadata_key(&vec![0u8; 64 * 1024 + 1])
        .unwrap_err();
    assert!(matches!(err, FsError::TooLarge { .. }), "{err:?}");
    let err = p.unwrap_ce_key(&vec![0u8; 64 * 1024 + 1]).unwrap_err();
    assert!(matches!(err, FsError::TooLarge { .. }), "{err:?}");
}

#[test]
fn unwrap_returns_configured_keys() {
    let p = StaticKeyProvider::new([7u8; KEY_LEN], [9u8; KEY_LEN]);
    assert_eq!(p.unwrap_metadata_key(&[0xAA; 32]).unwrap(), [7u8; KEY_LEN]);
    assert_eq!(p.unwrap_ce_key(&[0xAA; 32]).unwrap(), [9u8; KEY_LEN]);
}

#[test]
fn empty_password_derivation_stays_unsupported() {
    let p = StaticKeyProvider::new([1u8; KEY_LEN], [2u8; KEY_LEN]);
    let err = p
        .derive_from_empty_password(&[0; 16], &[0; 16])
        .unwrap_err();
    assert!(matches!(err, FsError::Unsupported(_)), "{err:?}");
}

#[test]
fn weaver_detection_reports_unknown() {
    let p = StaticKeyProvider::new([1u8; KEY_LEN], [2u8; KEY_LEN]);
    assert_eq!(p.detect_weaver(&[]).unwrap(), WeaverPresence::Unknown);
}
