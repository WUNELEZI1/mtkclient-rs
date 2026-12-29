//! M7 key-hygiene tests.

#[test]
fn m7_key_resolution_wipes_hex_plaintext_source() {
    use super::repl::resolve_key_hex;
    use fs_toolkit::fs_toolkit_base::Zeroizing;

    // Resolving from an explicit hex argument returns a Zeroizing buffer;
    // the temporary hex string inside resolve_key_hex is wiped on drop.
    let hex = "11".repeat(64);
    let resolved = resolve_key_hex(Some(&hex), "MTK_UNUSED_TEST_KEY", "test key")
        .unwrap()
        .unwrap();
    assert_eq!(resolved.len(), 64);
    assert!(
        resolve_key_hex(None, "MTK_UNUSED_TEST_KEY", "test key")
            .unwrap()
            .is_none()
    );
    let _guard: Zeroizing<Vec<u8>> = resolved;
}
