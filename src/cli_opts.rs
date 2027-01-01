//! Shared option parser for offline commands.
//!
//! Several offline commands parse their trailing argv slice themselves (global
//! flags are consumed before the command). This module centralizes the
//! `--key value` / `--key=value` / positional handling so every command agrees
//! on syntax and never treats a flag's value as a positional argument.

/// Lightweight view over an offline command's argument slice.
pub struct OptArgs<'a> {
    args: &'a [String],
}

impl<'a> OptArgs<'a> {
    pub fn new(args: &'a [String]) -> Self {
        Self { args }
    }

    /// First occurrence of `--key value` or `--key=value`.
    pub fn opt(&self, key: &str) -> Option<String> {
        let eq = format!("{key}=");
        let mut i = 0;
        while i < self.args.len() {
            if self.args[i] == key {
                return self.args.get(i + 1).cloned();
            }
            if let Some(v) = self.args[i].strip_prefix(&eq) {
                return Some(v.to_string());
            }
            i += 1;
        }
        None
    }

    /// Positional tokens, skipping switches and the values of `value_keys`.
    pub fn positionals(&self, value_keys: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.args.len() {
            let a = &self.args[i];
            if let Some((k, _)) = a.split_once('=')
                && value_keys.contains(&k)
            {
                i += 1;
                continue;
            }
            if value_keys.contains(&a.as_str()) {
                i += 2;
                continue;
            }
            if a.starts_with('-') {
                i += 1;
                continue;
            }
            out.push(a.clone());
            i += 1;
        }
        out
    }

    /// Parse a numeric option with a default; errors are stable and caller-facing.
    pub fn parse_u64(&self, key: &str, default: u64) -> Result<u64, String> {
        match self.opt(key) {
            Some(v) => v
                .parse::<u64>()
                .map_err(|_| format!("{key}: expected an unsigned integer, got `{v}`")),
            None => Ok(default),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_both_forms_and_positionals() {
        let a = argv(&[
            "create",
            "boot.img",
            "--out=/tmp/b",
            "--block-size",
            "512",
            "--json",
        ]);
        let o = OptArgs::new(&a);
        assert_eq!(o.opt("--out").as_deref(), Some("/tmp/b"));
        assert_eq!(o.parse_u64("--block-size", 4096).unwrap(), 512);
        assert_eq!(
            o.positionals(&["--out", "--block-size", "--format"]),
            vec!["create", "boot.img"]
        );
    }

    #[test]
    fn numeric_errors_are_descriptive() {
        let a = argv(&["--block-size", "nope"]);
        assert!(OptArgs::new(&a).parse_u64("--block-size", 512).is_err());
    }
}
