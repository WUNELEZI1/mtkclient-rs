//! `genkey`: generate random RPMB keys offline (aligned with upstream `generatekeys`, no device).
//!
//! Fix: the old `genkey` went through dispatch and required a device, but its actual logic
//! (`da::xflash::protocol::rpmb::generate_key`) is pure offline entropy reading.
//! This module moves it to an offline command and supports `--seed` for reproducible keys (tests/scripts).
//!
//! Note: generated keys are **for programming only**; once written, an RPMB key cannot be read back or changed (see rpmb.rs).

use crate::da::xflash::protocol::rpmb::RPMB_KEY_LEN;

/// Generate `count` 32-byte keys from an injectable seed (xorshift64*, pure, reproducible, testable).
///
/// Not for production security (predictable seed -> derivable keys); only for tests and script reproducibility.
/// Production uses `generate_random_keys()` (system entropy source) by default.
pub fn generate_keys_from_seed(mut seed: u64, count: usize) -> Vec<[u8; RPMB_KEY_LEN]> {
    if seed == 0 {
        seed = 0x9E37_79B9_7F4A_7C15; // avoid all-zero seed degeneracy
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

/// Generate `count` keys from the system entropy source (reuses the verified RPMB key generator).
pub fn generate_random_keys(count: usize) -> Vec<[u8; RPMB_KEY_LEN]> {
    (0..count)
        .map(|_| crate::da::xflash::protocol::rpmb::generate_key())
        .collect()
}

/// Format as hex lines (pure function, unit-testable).
pub fn format_keys(keys: &[[u8; RPMB_KEY_LEN]]) -> String {
    let mut out = String::new();
    for (i, key) in keys.iter().enumerate() {
        let hex: String = key.iter().map(|b| format!("{:02X}", b)).collect();
        out.push_str(&format!("key[{}] = {}\n", i, hex));
    }
    out
}

/// Parse genkey args into `(count, seed)` (pure function, unit-testable).
///
/// Semantics: first non-option arg is count (default 1); the `--seed N` value is always seed, never count.
pub fn parse_genkey_args(args: &[String]) -> Result<(usize, Option<u64>), String> {
    let mut count: Option<usize> = None;
    let mut seed: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--seed" {
            let v = args.get(i + 1).ok_or("--seed is missing a value")?;
            seed = Some(
                v.parse::<u64>()
                    .map_err(|_| format!("Invalid seed: {}", v))?,
            );
            i += 2;
            continue;
        }
        if args[i].starts_with('-') {
            return Err(format!("Unknown option: {}", args[i]));
        }
        if count.is_none() {
            let n: usize = args[i]
                .parse()
                .map_err(|_| format!("Invalid count: {}", args[i]))?;
            if n == 0 || n > 16 {
                return Err(format!("Count must be between 1 and 16; got {}", n));
            }
            count = Some(n);
        }
        i += 1;
    }
    Ok((count.unwrap_or(1), seed))
}

/// Command entry. `args` looks like `["3"]`, `["3", "--seed", "12345"]`, `["--seed", "12345"]`.
pub fn cmd_genkey(args: &[String]) -> Result<(), String> {
    let (count, seed) = parse_genkey_args(args)?;
    let keys = match seed {
        Some(s) => generate_keys_from_seed(s, count),
        None => generate_random_keys(count),
    };
    print!("{}", format_keys(&keys));
    if seed.is_some() {
        eprintln!(
            "[genkey] with --seed the key is reproducible; for testing/scripts only, not for production."
        );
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
        // Key regression: the --seed value must not be treated as count (historical parse_count bug)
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
