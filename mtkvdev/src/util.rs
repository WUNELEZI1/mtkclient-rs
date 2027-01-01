//! Small helpers (hex prefix stripping, CRC32, SHA-256).

use fs_toolkit::crc32::Crc32;

/// Strip a single leading `0x` / `0X` prefix, if present.
pub fn strip_hex_prefix(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

/// CRC-32 (IEEE 802.3, reflected, init 0xFFFFFFFF, xorout 0xFFFFFFFF).
pub fn crc32(data: &[u8]) -> u32 {
    {
        let mut crc = Crc32::new();
        crc.feed(data);
        crc.finalize()
    }
}

/// One-shot SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    fs_toolkit::sha256::Sha256::digest(data)
}
