//! Lookup, alias canonicalization and typo suggestion over the registry.

#![allow(dead_code)]

use super::registry::COMMANDS;
use super::schema::{CommandGroup, CommandSpec};

/// Find the spec whose canonical name or alias matches `token` (case-insensitive).
pub fn lookup(token: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|spec| spec.accepts(token))
}

/// Resolve any accepted alias to its canonical dispatcher token.
/// Returns `None` for unknown tokens; callers decide how to report that.
pub fn canonicalize(token: &str) -> Option<&'static str> {
    lookup(token).map(|spec| spec.name)
}

/// Borrow-friendly wrapper: maps a known alias to its canonical token while
/// preserving the caller's lifetime, and returns unknown tokens unchanged.
/// This lets command-entry code normalize in place without allocating.
pub fn canonicalize_ref(token: &str) -> &str {
    canonicalize(token).unwrap_or(token)
}

/// Whether the token names a known top-level command or alias.
pub fn is_known(token: &str) -> bool {
    lookup(token).is_some()
}

/// All specs in one group, in declaration order.
pub fn by_group(group: CommandGroup) -> Vec<&'static CommandSpec> {
    COMMANDS.iter().filter(|s| s.group == group).collect()
}

/// Close canonical names for a mistyped token, for an actionable error message.
/// Uses a small Levenshtein distance (<= 2) plus prefix matching; no dependency.
pub fn suggest(token: &str) -> Vec<&'static str> {
    let needle = token.to_ascii_lowercase();
    let mut scored: Vec<(usize, &'static str)> = COMMANDS
        .iter()
        .filter_map(|spec| {
            let name = spec.name.to_ascii_lowercase();
            let d = levenshtein(&needle, &name);
            if d <= 2 || name.starts_with(&needle) {
                Some((d, spec.name))
            } else {
                None
            }
        })
        .collect();
    scored.sort_by_key(|(d, n)| (*d, *n));
    scored.into_iter().map(|(_, n)| n).take(5).collect()
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            cur[j + 1] = (cur[j] + 1).min(prev[j + 1] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}
