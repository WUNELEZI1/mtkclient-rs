//! Raw SHA-512 digest helper — delegated to `fs_toolkit::sha512`.

/// Raw SHA-512 digest (FIPS 180-4). Used by fscrypt identifier derivation.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    fs_toolkit::sha512::digest(data)
}
