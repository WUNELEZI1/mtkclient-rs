//! 零依赖 XXH64（seed=0），用于 zstd Frame Content_Checksum（取低 32bit）。
//! 算法：XXH64 官方参考实现，32 字节分块 + 尾部按长度分支。

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline]
fn round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1)
}

/// XXH64 64bit 摘要。
pub fn xxh64(data: &[u8]) -> u64 {
    let len = data.len() as u64;
    let mut p = 0usize;
    let mut h: u64;
    if len >= 32 {
        let mut v1 = P1.wrapping_add(P2); // seed=0
        let mut v2 = P2;
        let mut v3 = 0u64;
        let mut v4 = 0u64.wrapping_sub(P1);
        while p + 32 <= data.len() {
            v1 = round(v1, u64::from_le_bytes(data[p..p + 8].try_into().unwrap()));
            v2 = round(v2, u64::from_le_bytes(data[p + 8..p + 16].try_into().unwrap()));
            v3 = round(v3, u64::from_le_bytes(data[p + 16..p + 24].try_into().unwrap()));
            v4 = round(v4, u64::from_le_bytes(data[p + 24..p + 32].try_into().unwrap()));
            p += 32;
        }
        h = v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        for v in [v1, v2, v3, v4] {
            h ^= round(0, v);
            h = h.wrapping_mul(P1).wrapping_add(P4);
        }
    } else {
        h = P5; // seed=0，len 在下方统一加
    }
    h = h.wrapping_add(len);
    // 尾部
    while p + 8 <= data.len() {
        let k1 = round(0, u64::from_le_bytes(data[p..p + 8].try_into().unwrap()));
        h ^= k1;
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        p += 8;
    }
    if p + 4 <= data.len() {
        h ^= (u32::from_le_bytes(data[p..p + 4].try_into().unwrap()) as u64).wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        p += 4;
    }
    while p < data.len() {
        h ^= (data[p] as u64).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
        p += 1;
    }
    // avalanche
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^= h >> 32;
    h
}

/// zstd Content_Checksum：XXH64 低 32bit。
pub fn content_checksum(data: &[u8]) -> u32 {
    xxh64(data) as u32
}

// ---------------------------------------------------------------------------
// XXH32（LZ4 frame 头校验）
// ---------------------------------------------------------------------------

const P1_32: u32 = 0x9E37_79B1;
const P2_32: u32 = 0x85EB_CA77;
const P3_32: u32 = 0xC2B2_AE3D;
const P4_32: u32 = 0x27D4_EB2F;
const P5_32: u32 = 0x1656_67B1;

#[inline]
fn round32(acc: u32, input: u32) -> u32 {
    acc.wrapping_add(input.wrapping_mul(P2_32))
        .rotate_left(13)
        .wrapping_mul(P1_32)
}

/// XXH32 32bit 摘要（seed=0）。
pub fn xxh32(data: &[u8]) -> u32 {
    let len = data.len();
    let mut p = 0usize;
    let mut h: u32;
    if len >= 16 {
        let mut v1 = P1_32.wrapping_add(P2_32);
        let mut v2 = P2_32;
        let mut v3 = 0u32;
        let mut v4 = 0u32.wrapping_sub(P1_32);
        while p + 16 <= len {
            v1 = round32(v1, u32::from_le_bytes(data[p..p + 4].try_into().unwrap()));
            v2 = round32(v2, u32::from_le_bytes(data[p + 4..p + 8].try_into().unwrap()));
            v3 = round32(v3, u32::from_le_bytes(data[p + 8..p + 12].try_into().unwrap()));
            v4 = round32(v4, u32::from_le_bytes(data[p + 12..p + 16].try_into().unwrap()));
            p += 16;
        }
        h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
    } else {
        h = P5_32;
    }
    h = h.wrapping_add(len as u32);
    while p + 4 <= len {
        h = h.wrapping_add(
            u32::from_le_bytes(data[p..p + 4].try_into().unwrap()).wrapping_mul(P3_32),
        );
        h = h.rotate_left(17).wrapping_mul(P4_32);
        p += 4;
    }
    while p < len {
        h = h.wrapping_add((data[p] as u32).wrapping_mul(P5_32));
        h = h.rotate_left(11).wrapping_mul(P1_32);
        p += 1;
    }
    h ^= h >> 15;
    h = h.wrapping_mul(P2_32);
    h ^= h >> 13;
    h = h.wrapping_mul(P3_32);
    h ^= h >> 16;
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_vectors() {
        // Python xxhash 4.1.0 oracle
        assert_eq!(xxh64(b""), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxh64(b"hello"), 0x26C7_827D_889F_6DA3);
        assert_eq!(xxh64(b"a"), 0xD24E_C4F1_A98C_6E5B);
        assert_eq!(xxh64(b"0123456789abcdef0123456789abcdef"), 0x642A_9495_8E71_E6C5);
    }
}
