//! Cross-file invariant tests for the fskit contract layer.
//!
//! These catch the classic drift where a capability token is added to the
//! inventory but no stub arm (or vice versa) — the same failure mode already
//! guarded for CLI commands in `crate::cmd::validate`.

use super::capability::FsToolkit;
use super::stub::UnimplementedToolkit;
use super::types::{CAPABILITIES, CompressionKind};

/// Every advertised capability token must be reachable through the stub and
/// must report `Unsupported` with that exact token — no silent success.
#[test]
fn every_advertised_capability_has_a_stub_arm() {
    let t = UnimplementedToolkit;
    let reported: Vec<&str> = vec![
        err_token(t.parse_gpt(&[])),
        err_token(t.write_gpt(&[])),
        err_token(t.expand_sparse(&[])),
        err_token(t.extract_ota_payload(&[], "system")),
        err_token(t.decompress(CompressionKind::Gzip, &[])),
        err_token(t.read_fs_file(&[], "/x")),
        err_token(t.write_super_metadata(&[])),
        err_token(t.extract_cpio(&[])),
        err_token(t.list_zip_entries(&[])),
    ];
    assert_eq!(reported.len(), CAPABILITIES.len());
    for (token, expected) in reported.iter().zip(CAPABILITIES.iter()) {
        assert_eq!(
            token, expected,
            "stub arm drifted from capability inventory"
        );
    }
}

/// Extract the `Unsupported(token)` value; panic with a clear message otherwise.
fn err_token<T>(result: Result<T, super::error::FsError>) -> &'static str {
    match result {
        Err(super::error::FsError::Unsupported(token)) => token,
        Err(other) => panic!("stub must report Unsupported, got {other:?}"),
        Ok(_) => panic!("stub must not fabricate success"),
    }
}

/// Stub is a zero-sized, copyable type — cheap to instantiate in the simulator.
#[test]
fn stub_is_zero_sized() {
    assert_eq!(std::mem::size_of::<UnimplementedToolkit>(), 0);
}
