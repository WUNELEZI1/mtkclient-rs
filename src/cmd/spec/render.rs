//! Rendering: strict-JSON serialization and the human-readable command table.

#![allow(dead_code)]

use super::parse::by_group;
use super::registry::COMMANDS;
use super::schema::{Audience, CommandGroup, CommandSpec, RiskTier};

/// Escape a string for strict JSON output (no serde dependency).
pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Serialize all commands (or one group) as a JSON array for scripts/tooling.
/// Fields: name, aliases, group, risk, audience, summary.
pub fn to_json(group: Option<CommandGroup>) -> String {
    let specs: Vec<&CommandSpec> = match group {
        Some(g) => by_group(g),
        None => COMMANDS.iter().collect(),
    };
    let mut out = String::from("[\n");
    for (i, spec) in specs.iter().enumerate() {
        let aliases: Vec<String> = spec
            .aliases
            .iter()
            .map(|a| format!("\"{}\"", json_escape(a)))
            .collect();
        out.push_str(&format!(
            "  {{\"name\":\"{}\",\"aliases\":[{}],\"group\":\"{}\",\"risk\":\"{}\",\"audience\":\"{}\",\"summary\":\"{}\"}}{}\n",
            json_escape(spec.name),
            aliases.join(","),
            spec.group.token(),
            spec.risk.token(),
            audience_token(spec.audience),
            json_escape(spec.summary),
            if i + 1 == specs.len() { "" } else { "," }
        ));
    }
    out.push_str("]\n");
    out
}

/// Audience token for JSON output.
pub fn audience_token(a: Audience) -> &'static str {
    match a {
        Audience::Developer => "developer",
        Audience::Novice => "novice",
        Audience::Both => "both",
    }
}

/// Render a human-readable command table (English) for one group or all groups.
pub fn format_table(group: Option<CommandGroup>, show_group: bool) -> String {
    let groups: Vec<CommandGroup> = match group {
        Some(g) => vec![g],
        None => CommandGroup::ALL.to_vec(),
    };
    let mut out = String::new();
    for g in groups {
        let specs = by_group(g);
        out.push_str(&format!("[{}] {}\n", g.token(), g.label()));
        for spec in specs {
            let alias_hint = if spec.aliases.is_empty() {
                String::new()
            } else {
                format!("  (alias: {})", spec.aliases.join(", "))
            };
            let prefix = if show_group {
                format!("{:<12}", format!("{} {}", g.token(), spec.name))
            } else {
                format!("{:<12}", spec.name)
            };
            out.push_str(&format!(
                "  {}{}  {}{}\n",
                prefix,
                if spec.risk == RiskTier::Danger {
                    "(!) "
                } else {
                    "    "
                },
                spec.summary,
                alias_hint
            ));
        }
        out.push('\n');
    }
    out
}
