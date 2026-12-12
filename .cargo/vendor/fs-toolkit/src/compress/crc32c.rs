//! CRC32C（Castagnoli，反射多项式 0x82F63B78），erofs superblock checksum 用。
//!
//! 与标准 CRC32（0xEDB88320）不同，不可混用。初值按调用方传入（erofs 用 `~0`）。
//! 零依赖、逐位实现（erofs-utils `erofs_crc32c` 同算法）。

/// 更新 CRC32C。`crc` 为当前值（erofs 初值 `u32::MAX`），返回更新后的值。
pub fn update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0x82F6_3B78 } else { 0 };
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_known_vector() {
        // CRC32C("123456789") 标准检查值 = 0xE3069283（含 final xor）。
        // 本实现（erofs 风格）不做 final xor，故结果为其按位取反。
        assert_eq!(update(u32::MAX, b"123456789"), !0xE306_9283u32);
    }

    #[test]
    fn crc32c_empty() {
        assert_eq!(update(u32::MAX, b""), u32::MAX);
    }
}
