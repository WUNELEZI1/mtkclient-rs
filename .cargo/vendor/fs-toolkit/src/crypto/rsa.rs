//! 零依赖 RSASSA-PKCS1-v1_5 / SHA-256 验签（AOSP OTA payload metadata 签名标准）。
//!
//! 用途：验证 OTA payload 的 metadata_signature（AOSP update_engine 用
//! RSA-2048/4096 + PKCS#1 v1.5 + SHA-256 对 header+manifest 签名）。
//!
//! 全部自研：
//! - 多精度无符号整数（Vec<u32> little-endian limbs）：比较/减/左移/乘/模约减/模幂。
//! - X.509 SubjectPublicKeyInfo DER 解析（rsaEncryption → n, e）。
//! - PKCS#1 v1.5 编码校验：EM = 00 01 FF..FF 00 || DigestInfo(SHA-256)。
//!
//! 只做公钥验签，不做私钥运算/密钥生成。大端字节进出。

use crate::error::{Error, Result};
use crate::image::sha256::digest as sha256;

// ---- 多精度整数（little-endian u32 limbs） --------------------------------

fn trim(v: &mut Vec<u32>) {
    while v.last() == Some(&0) {
        v.pop();
    }
}

/// 大端字节 → limbs（小端）。
fn from_be(bytes: &[u8]) -> Vec<u32> {
    if bytes.is_empty() {
        return vec![];
    }
    let n = bytes.len().div_ceil(4);
    let mut limbs = vec![0u32; n];
    // 大端：最右字节是最低位。用「距右端的位置」定位 limb 与字节偏移。
    for (i, &b) in bytes.iter().enumerate() {
        let from_right = bytes.len() - 1 - i;
        limbs[from_right / 4] |= (b as u32) << ((from_right % 4) * 8);
    }
    trim(&mut limbs);
    limbs
}

/// limbs → 定长大端字节（长度不足左补 0，超出截高位）。
fn to_be(limbs: &[u32], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, &limb) in limbs.iter().enumerate() {
        for j in 0..4 {
            let p = len as isize - 1 - (i * 4 + j) as isize;
            if p >= 0 && (p as usize) < len {
                out[p as usize] = ((limb >> (j * 8)) & 0xFF) as u8;
            }
        }
    }
    out
}

fn cmp_big(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let al = a.iter().rposition(|&x| x != 0).map(|i| i + 1).unwrap_or(0);
    let bl = b.iter().rposition(|&x| x != 0).map(|i| i + 1).unwrap_or(0);
    if al != bl {
        return al.cmp(&bl);
    }
    for i in (0..al).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    std::cmp::Ordering::Equal
}

/// a -= b（要求 a >= b）。
fn sub_big(a: &mut [u32], b: &[u32]) {
    let mut borrow = 0i64;
    for i in 0..a.len() {
        let bv = if i < b.len() { b[i] as i64 } else { 0 };
        let av = a[i] as i64 - bv - borrow;
        if av < 0 {
            a[i] = (av + (1i64 << 32)) as u32;
            borrow = 1;
        } else {
            a[i] = av as u32;
            borrow = 0;
        }
    }
}

/// schoolbook 乘法。
fn mul_big(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return vec![];
    }
    let mut out = vec![0u32; a.len() + b.len()];
    for i in 0..a.len() {
        let mut carry = 0u64;
        for j in 0..b.len() {
            // (2^32-1)^2 + 2*(2^32-1) == 2^64-1，不溢出 u64。
            let t = a[i] as u64 * b[j] as u64 + out[i + j] as u64 + carry;
            out[i + j] = t as u32;
            carry = t >> 32;
        }
        let mut k = i + b.len();
        while carry > 0 && k < out.len() {
            let t = out[k] as u64 + carry;
            out[k] = t as u32;
            carry = t >> 32;
            k += 1;
        }
    }
    trim(&mut out);
    out
}

/// 模约减：从 product 最高位逐位 shift-and-subtract（O(bits * limbs)）。
/// RSA 验签指数 e 通常很小（65537），模幂只需约 18 次模乘，性能可接受。
fn mod_reduce(product: &[u32], n: &[u32]) -> Vec<u32> {
    if product.is_empty() || n.is_empty() {
        return vec![];
    }
    let nl = n.len();
    let mut rem = vec![0u32; nl + 1];
    for i in (0..product.len() * 32).rev() {
        // rem <<= 1（rem 多一位，不会溢出）
        let mut carry = 0u32;
        for v in rem.iter_mut() {
            let old = *v;
            *v = (old << 1) | carry;
            carry = old >> 31;
        }
        rem[0] |= (product[i / 32] >> (i % 32)) & 1;
        if cmp_big(&rem, n) != std::cmp::Ordering::Less {
            sub_big(&mut rem, n);
        }
    }
    rem.truncate(nl);
    trim(&mut rem);
    rem
}

/// 模幂：base^exp mod n（二进制平方乘，从高位到低位）。
fn mod_pow(base: &[u32], exp: &[u32], n: &[u32]) -> Result<Vec<u32>> {
    if n.is_empty() || n[0] & 1 == 0 {
        return Err(Error::msg("RSA 模数非法"));
    }
    let mut result = from_be(&[1u8]);
    let bits = exp.len() * 32 - exp.last().copied().unwrap_or(0).leading_zeros() as usize;
    if bits == 0 {
        return Ok(result);
    }
    for i in (0..bits).rev() {
        let sq = mul_big(&result, &result);
        result = mod_reduce(&sq, n);
        if (exp[i / 32] >> (i % 32)) & 1 != 0 {
            let m = mul_big(&result, base);
            result = mod_reduce(&m, n);
        }
    }
    Ok(result)
}

// ---- X.509 SubjectPublicKeyInfo DER 解析 ---------------------------------

fn read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Result<(u8, &'a [u8])> {
    if *pos + 2 > data.len() {
        return Err(Error::msg("DER TLV 截断"));
    }
    let tag = data[*pos];
    *pos += 1;
    let lb = data[*pos];
    *pos += 1;
    let len = if lb & 0x80 == 0 {
        lb as usize
    } else {
        let n = (lb & 0x7F) as usize;
        if n == 0 || n > 4 || *pos + n > data.len() {
            return Err(Error::msg("DER 长度字段非法"));
        }
        let mut l = 0usize;
        for _ in 0..n {
            l = (l << 8) | data[*pos] as usize;
            *pos += 1;
        }
        l
    };
    if *pos + len > data.len() {
        return Err(Error::msg("DER 内容截断"));
    }
    let content = &data[*pos..*pos + len];
    *pos += len;
    Ok((tag, content))
}

fn strip_zero(mut b: &[u8]) -> &[u8] {
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    b
}

/// 从完整 X.509 证书 DER 中提取 SubjectPublicKeyInfo（完整 TLV 字节）。
///
/// 真机 OTA 的 `otacert` 是完整证书，而 [`parse_rsa_public_key_der`] 只接受 SPKI；
/// 本函数桥接两者：解析 Certificate → tbsCertificate，顺序跳过
/// version[0](可选)/serial/signature/issuer/validity/subject 后，剩余第一个
/// SEQUENCE 即 subjectPublicKeyInfo，返回其完整 DER（含 tag+len+content）。
pub fn extract_spki_from_cert(cert: &[u8]) -> Result<Vec<u8>> {
    let mut p = 0;
    let (tag, outer) = read_tlv(cert, &mut p)?;
    if tag != 0x30 {
        return Err(Error::msg("X.509 证书顶层非 SEQUENCE"));
    }
    let mut q = 0;
    let (tag, tbs) = read_tlv(outer, &mut q)?;
    if tag != 0x30 {
        return Err(Error::msg("X.509 tbsCertificate 非 SEQUENCE"));
    }
    // read_tlv 返回时 pos 已在该 TLV 的 content 末端，无需额外推进。
    let mut r = 0usize;
    // X.509 v2/v3: version 是 [0] EXPLICIT（tag 0xA0），可选；v1 无此字段。
    let (first_tag, _) = read_tlv(tbs, &mut r)?;
    if first_tag != 0xA0 {
        r = 0; // 无 version，从头开始
    }
    // 依次跳过 serial(INTEGER) / signature(SEQ) / issuer(SEQ) / validity(SEQ) / subject(SEQ)
    let skip_tags = [
        (0x02u8, "serialNumber"),
        (0x30, "signature"),
        (0x30, "issuer"),
        (0x30, "validity"),
        (0x30, "subject"),
    ];
    for (want, name) in skip_tags {
        let (got, _) = read_tlv(tbs, &mut r)?;
        if got != want {
            return Err(Error::msg(format!(
                "X.509 {name} 字段 tag 异常: {got:#04x}"
            )));
        }
    }
    // 下一个即 subjectPublicKeyInfo（完整 SEQUENCE TLV）。
    let start = r;
    let (tag, _) = read_tlv(tbs, &mut r)?;
    if tag != 0x30 {
        return Err(Error::msg("X.509 subjectPublicKeyInfo 非 SEQUENCE"));
    }
    Ok(tbs[start..r].to_vec())
}

/// 从 SubjectPublicKeyInfo DER 提取 RSA (modulus n, exponent e)，均为大端无前导 0。
pub fn parse_rsa_public_key_der(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut p = 0;
    let (tag, spki) = read_tlv(der, &mut p)?;
    if tag != 0x30 {
        return Err(Error::msg("DER 顶层非 SEQUENCE"));
    }
    let mut q = 0;
    let (t, _alg) = read_tlv(spki, &mut q)?;
    if t != 0x30 {
        return Err(Error::msg("DER AlgorithmIdentifier 非 SEQUENCE"));
    }
    let (t, bits) = read_tlv(spki, &mut q)?;
    if t != 0x03 {
        return Err(Error::msg("DER SubjectPublicKey 非 BIT STRING"));
    }
    if bits.is_empty() || bits[0] != 0 {
        return Err(Error::msg("DER BIT STRING unused bits 非法"));
    }
    let mut r = 0;
    let (t, rsa) = read_tlv(&bits[1..], &mut r)?;
    if t != 0x30 {
        return Err(Error::msg("DER RSAPublicKey 非 SEQUENCE"));
    }
    let mut s = 0;
    let (t, n) = read_tlv(rsa, &mut s)?;
    if t != 0x02 {
        return Err(Error::msg("DER modulus 非 INTEGER"));
    }
    let (t, e) = read_tlv(rsa, &mut s)?;
    if t != 0x02 {
        return Err(Error::msg("DER exponent 非 INTEGER"));
    }
    Ok((strip_zero(n).to_vec(), strip_zero(e).to_vec()))
}

// ---- PKCS#1 v1.5 验签 -----------------------------------------------------

/// SHA-256 的 PKCS#1 v1.5 DigestInfo DER 前缀（19 字节）。
const SHA256_DIGEST_INFO_PREFIX: &[u8; 19] = &[
    0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x05, 0x00, 0x04, 0x20,
];

/// 验证 RSASSA-PKCS1-v1_5 SHA-256 签名。
///
/// - `message`：被签名消息（OTA 里是 header+manifest 原始字节）。
/// - `signature`：原始签名大端字节，长度须等于 modulus 字节数。
/// - `modulus` / `exponent`：DER 提取的大端 n/e。
pub fn verify_pkcs1_sha256(
    message: &[u8],
    signature: &[u8],
    modulus: &[u8],
    exponent: &[u8],
) -> Result<()> {
    let n_bytes = modulus.len();
    if signature.len() != n_bytes {
        return Err(Error::msg(format!(
            "RSA 签名长度 {} != 模数长度 {}",
            signature.len(),
            n_bytes
        )));
    }
    if n_bytes < 64 {
        return Err(Error::msg("RSA 模数过短（< 512 bit）"));
    }
    let n = from_be(modulus);
    let e = from_be(exponent);
    let s = from_be(signature);
    if cmp_big(&s, &n) != std::cmp::Ordering::Less {
        return Err(Error::msg("RSA 签名 >= 模数"));
    }
    let m = mod_pow(&s, &e, &n)?;
    let em = to_be(&m, n_bytes);

    // EM = 0x00 0x01 0xFF.. 0x00 || DigestInfo
    if em[0] != 0x00 || em[1] != 0x01 {
        return Err(Error::msg("PKCS#1 v1.5 块头错误"));
    }
    let mut i = 2;
    while i < em.len() && em[i] == 0xFF {
        i += 1;
    }
    if i < 2 || i >= em.len() || em[i] != 0x00 {
        return Err(Error::msg("PKCS#1 v1.5 分隔符错误"));
    }
    let di = &em[i + 1..];
    if di.len() != SHA256_DIGEST_INFO_PREFIX.len() + 32
        || &di[..SHA256_DIGEST_INFO_PREFIX.len()] != SHA256_DIGEST_INFO_PREFIX
    {
        return Err(Error::msg("PKCS#1 v1.5 DigestInfo 错误（非 SHA-256）"));
    }
    let hash = sha256(message);
    if di[SHA256_DIGEST_INFO_PREFIX.len()..] != hash[..] {
        return Err(Error::msg("RSA 签名摘要不匹配"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bigint_ops() {
        // 0x123456789ABCDEF0 * 0x2 = 0x2468ACF13579BDE0
        let a = from_be(&[
            0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0,
        ]);
        let b = from_be(&[0x02]);
        let p = mul_big(&a, &b);
        assert_eq!(to_be(&p, 9), vec![0x00, 0x24, 0x68, 0xAC, 0xF1, 0x35, 0x79, 0xBD, 0xE0]);
    }

    #[test]
    fn mod_pow_small() {
        // 3^13 mod 17 = 12
        let base = from_be(&[3]);
        let exp = from_be(&[13]);
        let n = from_be(&[17]);
        let r = mod_pow(&base, &exp, &n).unwrap();
        assert_eq!(r, vec![12]);
    }

    #[test]
    fn der_strip_zero() {
        assert_eq!(strip_zero(&[0x00, 0x01]), &[0x01]);
        assert_eq!(strip_zero(&[0x00]), &[0x00]);
    }

    #[test]
    fn invalid_signature_length() {
        let n = vec![0x80u8; 256];
        assert!(verify_pkcs1_sha256(b"msg", &[0u8; 128], &n, &[1, 0, 1]).is_err());
    }
}
