//! Raw SHA-512 digest helper (used by fscrypt identifier derivation).

use sha2::{Digest, Sha512};

/// Raw SHA-512 digest (FIPS 180-4). Used by fscrypt identifier derivation.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    let out = h.finalize();
    let mut key = [0u8; 64];
    key.copy_from_slice(&out);
    key
}
