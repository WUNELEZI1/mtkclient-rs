//! 统一扩展属性处理：安全标签（security.selinux）的规范化与映射。

use std::collections::BTreeMap;

/// SELinux xattr 名称。
pub const SELINUX: &str = "security.selinux";
pub const CAPABILITY: &str = "security.capability";

/// 去掉 xattr 值末尾的 NUL（SELinux 标签常以 `\0` 结尾）。
pub fn trim_nul(v: &[u8]) -> &[u8] {
    v.strip_suffix(&[0]).unwrap_or(v)
}

/// 取 SELinux 标签（字符串形式）。
pub fn selinux_str(xattrs: &BTreeMap<String, Vec<u8>>) -> Option<&str> {
    let raw = xattrs.get(SELINUX).map(|v| trim_nul(v))?;
    std::str::from_utf8(raw).ok()
}

/// 构造规范化的 SELinux xattr 值（保证单个末尾 NUL）。
pub fn make_selinux(label: &str) -> Vec<u8> {
    let mut v = label.as_bytes().to_vec();
    if !v.ends_with(&[0]) {
        v.push(0);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selinux_roundtrip() {
        let mut m = BTreeMap::new();
        m.insert(SELINUX.to_string(), make_selinux("u:object_r:system_file:s0"));
        assert_eq!(selinux_str(&m), Some("u:object_r:system_file:s0"));
    }
}
