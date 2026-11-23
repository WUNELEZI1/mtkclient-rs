//! `genkey`：离线生成随机 RPMB 密钥（对齐上游 `generatekeys`，纯离线无需设备）。
//!
//! 现状缺陷修复：原 `genkey` 走 dispatch，必须先连接设备，但其实际逻辑
//! （`da::xflash::protocol::rpmb::generate_key`）本就是纯离线的熵读取。
//! 本模块把该能力前置为离线命令，并支持 `--seed` 生成可复现密钥（测试/脚本用）。
//!
//! 注意：生成的密钥**仅用于烧录**，RPMB key 一旦写入不可读回、不可更改（见 rpmb.rs）。

use crate::da::xflash::protocol::rpmb::RPMB_KEY_LEN;

/// 用可注入种子生成 `count` 个 32 字节密钥（xorshift64*，纯函数、可复现、可单测）。
///
/// 不用于生产安全场景（种子可预测时密钥可推导）；仅用于测试与脚本复现。
/// 生产默认路径走 `generate_random_keys()`（系统熵源）。
pub fn generate_keys_from_seed(mut seed: u64, count: usize) -> Vec<[u8; RPMB_KEY_LEN]> {
    if seed == 0 {
        seed = 0x9E37_79B9_7F4A_7C15; // 避免全零种子导致退化
    }
    (0..count)
        .map(|_| {
            let mut key = [0u8; RPMB_KEY_LEN];
            for b in key.iter_mut() {
                // xorshift64
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *b = (seed >> 24) as u8;
            }
            key
        })
        .collect()
}

/// 从系统熵源生成 `count` 个密钥（复用已验证的 RPMB 密钥生成器）。
pub fn generate_random_keys(count: usize) -> Vec<[u8; RPMB_KEY_LEN]> {
    (0..count)
        .map(|_| crate::da::xflash::protocol::rpmb::generate_key())
        .collect()
}

/// 格式化为 hex 行（纯函数，可单测）。
pub fn format_keys(keys: &[[u8; RPMB_KEY_LEN]]) -> String {
    let mut out = String::new();
    for (i, key) in keys.iter().enumerate() {
        let hex: String = key.iter().map(|b| format!("{:02X}", b)).collect();
        out.push_str(&format!("key[{}] = {}\n", i, hex));
    }
    out
}

/// 解析 genkey 参数为 `(count, seed)`（纯函数，可单测）。
///
/// 语义：第一个非选项参数作数量（缺省 1）；`--seed N` 的值始终归 seed，绝不当数量。
pub fn parse_genkey_args(args: &[String]) -> Result<(usize, Option<u64>), String> {
    let mut count: Option<usize> = None;
    let mut seed: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--seed" {
            let v = args.get(i + 1).ok_or("--seed 缺少数值")?;
            seed = Some(
                v.parse::<u64>()
                    .map_err(|_| format!("无效的 seed: {}", v))?,
            );
            i += 2;
            continue;
        }
        if args[i].starts_with('-') {
            return Err(format!("未知选项: {}", args[i]));
        }
        if count.is_none() {
            let n: usize = args[i]
                .parse()
                .map_err(|_| format!("无效的数量: {}", args[i]))?;
            if n == 0 || n > 16 {
                return Err(format!("数量必须在 1-16 之间，实际 {}", n));
            }
            count = Some(n);
        }
        i += 1;
    }
    Ok((count.unwrap_or(1), seed))
}

/// 命令入口。`args` 形如 `["3"]`、`["3", "--seed", "12345"]`、`["--seed", "12345"]`。
pub fn cmd_genkey(args: &[String]) -> Result<(), String> {
    let (count, seed) = parse_genkey_args(args)?;
    let keys = match seed {
        Some(s) => generate_keys_from_seed(s, count),
        None => generate_random_keys(count),
    };
    print!("{}", format_keys(&keys));
    if seed.is_some() {
        eprintln!("[genkey] 使用 --seed，密钥可复现，仅用于测试/脚本，请勿用于生产。");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_is_deterministic() {
        let a = generate_keys_from_seed(12345, 3);
        let b = generate_keys_from_seed(12345, 3);
        assert_eq!(a, b);
        assert_ne!(a, generate_keys_from_seed(54321, 3));
    }

    #[test]
    fn zero_seed_does_not_degenerate() {
        let keys = generate_keys_from_seed(0, 2);
        assert!(keys.iter().all(|k| k.iter().any(|b| *b != 0)));
    }

    #[test]
    fn key_length_is_32() {
        let keys = generate_keys_from_seed(1, 4);
        assert_eq!(keys.len(), 4);
        assert!(keys.iter().all(|k| k.len() == RPMB_KEY_LEN));
    }

    #[test]
    fn format_keys_emits_64_hex_chars() {
        let keys = generate_keys_from_seed(1, 1);
        let text = format_keys(&keys);
        assert!(text.starts_with("key[0] = "));
        assert_eq!(text.trim_end().len(), "key[0] = ".len() + 64);
    }

    #[test]
    fn parse_args_defaults_and_bounds() {
        assert_eq!(parse_genkey_args(&[]).unwrap(), (1, None));
        assert_eq!(parse_genkey_args(&["3".into()]).unwrap(), (3, None));
        assert!(parse_genkey_args(&["0".into()]).is_err());
        assert!(parse_genkey_args(&["17".into()]).is_err());
    }

    #[test]
    fn seed_value_never_mistaken_for_count() {
        // 关键回归：--seed 的值不能被当作数量（历史上 parse_count 会误判）
        assert_eq!(
            parse_genkey_args(&["--seed".into(), "12345".into()]).unwrap(),
            (1, Some(12345))
        );
        assert_eq!(
            parse_genkey_args(&["3".into(), "--seed".into(), "999".into()]).unwrap(),
            (3, Some(999))
        );
        assert!(parse_genkey_args(&["--seed".into()]).is_err());
        assert!(parse_genkey_args(&["--seed".into(), "abc".into()]).is_err());
        assert!(parse_genkey_args(&["--bogus".into()]).is_err());
    }
}
