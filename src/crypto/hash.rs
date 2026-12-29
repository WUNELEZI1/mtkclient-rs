//! Thin SHA-256 wrapper over `fs_toolkit::sha256` (FIPS 180-4).
//!
//! This module only adapts `fs_toolkit::sha256::Sha256` to the project's fixed
//! `[u8; 32]` return convention. There is no cryptographic logic here — all
//! hashing is done by fs_toolkit.

use fs_toolkit::sha256::Sha256 as TkSha256;

/// SHA-256 hasher producing fixed `[u8; 32]` digests (delegates to fs_toolkit).
pub struct Sha256(TkSha256);

impl Sha256 {
    /// Create a new hasher.
    pub fn new() -> Self {
        Self(TkSha256::new())
    }

    /// Absorb more data into the hash state.
    pub fn update(&mut self, data: impl AsRef<[u8]>) {
        self.0.update(data.as_ref());
    }

    /// Finish hashing and return the 32-byte digest.
    pub fn finalize(self) -> [u8; 32] {
        self.0.finalize()
    }

    /// One-shot digest over any `AsRef<[u8]>` input.
    pub fn digest(data: impl AsRef<[u8]>) -> [u8; 32] {
        TkSha256::digest(data.as_ref())
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::Sha256;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn fips_180_4_vectors() {
        // FIPS 180-4 Appendix C — same vectors the old in-house implementation used.
        assert_eq!(
            hex(&Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&Sha256::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn streaming_matches_one_shot() {
        // Non-64-aligned length straddles SHA-256 block boundaries.
        let data = vec![0xABu8; 1000];
        let mut h = Sha256::new();
        h.update(&data[..500]);
        h.update(&data[500..]);
        let streamed = h.finalize();
        assert_eq!(streamed, Sha256::digest(&data[..]));
        assert_eq!(streamed.len(), 32);
    }

    #[test]
    fn update_accepts_vec_and_slice() {
        let mut h = Sha256::new();
        h.update(vec![1u8, 2, 3]);
        h.update(&[4u8, 5][..]);
        let expected = Sha256::digest([1u8, 2, 3, 4, 5]);
        assert_eq!(h.finalize(), expected);
    }

    #[test]
    fn long_multi_block_input_matches_known_digest() {
        // Multi-block (10,000-byte) input with a fixed SHA-256 digest.
        let data: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
        let via_wrapper = Sha256::digest(&data);
        assert_eq!(
            hex(&via_wrapper),
            "0cd0bf930677960951dda8588edcb6b293c0c3b26ef3ba72cddff4ddfc6822c7"
        );
    }
}
