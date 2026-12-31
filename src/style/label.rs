//! Semantic status labels and the color/TTY policy behind them.

use std::sync::atomic::{AtomicU8, Ordering};

/// Global color mode override. 0 = auto (env + TTY), 1 = force on, 2 = force off.
static COLOR_MODE: AtomicU8 = AtomicU8::new(0);

/// A semantic status label. Every diagnostic uses one vocabulary, so the tag
/// a user sees for an error/warning never drifts between commands (M3).
// The full semantic vocabulary is kept even if a variant is not yet emitted
// by a command; it is the shared status API for the whole CLI.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    /// Successful operation.
    Ok,
    /// Non-fatal warning (e.g. impending data loss).
    Warn,
    /// Hard failure.
    Error,
    /// Neutral information / progress.
    Info,
    /// Advisory hint for the next action.
    Hint,
}

impl Label {
    /// Stable lowercase tag, independent of color. Used in JSON envelopes and
    /// stderr diagnostics where ANSI and glyphs are undesirable.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Info => "info",
            Self::Hint => "hint",
        }
    }

    /// Uppercase tag for audit/check lines (`PASS`/`FAIL` style). Kept here so
    /// the whole CLI shares one vocabulary for status words.
    pub const fn tag_upper(self) -> &'static str {
        match self {
            Self::Ok => "PASS",
            Self::Warn => "WARN",
            Self::Error => "FAIL",
            Self::Info => "INFO",
            Self::Hint => "HINT",
        }
    }

    /// Render without color: `[tag] message`. Deterministic, ANSI-free, safe
    /// for logs, JSON envelopes and GUI stderr captures.
    pub fn plain(self, message: &str) -> String {
        format!("[{}] {}", self.tag(), message)
    }
}

/// Force a global color mode (test-only hook; `None` restores env+TTY behavior).
#[cfg(test)]
pub fn set_force_color(on: Option<bool>) {
    set_color_mode(on);
}

/// Set the global color mode: `Some(true/false)` forces on/off, `None` = auto.
pub fn set_color_mode(on: Option<bool>) {
    let v = match on {
        None => 0,
        Some(true) => 1,
        Some(false) => 2,
    };
    COLOR_MODE.store(v, Ordering::Relaxed);
}

/// Force colors off for the rest of the process (`--no-color` / `MTK_NO_COLOR`).
pub fn disable_colors() {
    set_color_mode(Some(false));
}

/// Whether ANSI colors should be emitted right now.
///
/// - Explicit override wins (see `set_force_color`).
/// - `NO_COLOR` set to a non-empty value disables colors (NO_COLOR spec).
/// - A non-TTY stdout disables colors, so redirected / piped / GUI output is
///   always clean text.
pub fn colors_enabled() -> bool {
    match COLOR_MODE.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let no_color = std::env::var("NO_COLOR")
                .map(|v| !v.is_empty())
                .unwrap_or(false);
            if no_color {
                false
            } else {
                std::io::IsTerminal::is_terminal(&std::io::stdout())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_tags_are_stable() {
        assert_eq!(Label::Ok.plain("done"), "[ok] done");
        assert_eq!(Label::Warn.plain("careful"), "[warn] careful");
        assert_eq!(Label::Error.plain("bad"), "[error] bad");
        assert_eq!(Label::Info.plain("note"), "[info] note");
        assert_eq!(Label::Hint.plain("try x"), "[hint] try x");
    }

    #[test]
    fn tags_are_distinct_and_lowercase() {
        let tags = [
            Label::Ok.tag(),
            Label::Warn.tag(),
            Label::Error.tag(),
            Label::Info.tag(),
            Label::Hint.tag(),
        ];
        for t in tags {
            assert_eq!(t, t.to_ascii_lowercase());
        }
        for i in 0..tags.len() {
            for j in (i + 1)..tags.len() {
                assert_ne!(tags[i], tags[j]);
            }
        }
    }

    #[test]
    fn uppercase_audit_tags() {
        assert_eq!(Label::Ok.tag_upper(), "PASS");
        assert_eq!(Label::Error.tag_upper(), "FAIL");
        assert_eq!(Label::Warn.tag_upper(), "WARN");
    }

    #[test]
    fn forced_mode_controls_colors_enabled() {
        set_force_color(Some(false));
        assert!(!colors_enabled());
        set_force_color(Some(true));
        assert!(colors_enabled());
        // Restore auto so other tests are unaffected.
        set_force_color(None);
    }

    #[test]
    fn plain_is_always_ansi_free() {
        for label in [
            Label::Ok,
            Label::Warn,
            Label::Error,
            Label::Info,
            Label::Hint,
        ] {
            assert!(!label.plain("x").contains('\x1b'));
        }
    }
}
