//! Startup version banner (version, copyright, update link, free-tool notice).

use crate::color::Colorize;

/// Print the version banner.
///
/// `to_stderr` is set in machine-readable mode (`--format json`): the banner is
/// human decoration and must never pollute the strict-JSON stdout stream that a
/// GUI parses with a single `from_str`. Bump the cargo.toml version +0.0.1 on
/// every code update.
pub(crate) fn print_banner(to_stderr: bool) {
    macro_rules! line {
        ($($arg:tt)*) => {
            if to_stderr {
                eprintln!($($arg)*);
            } else {
                println!($($arg)*);
            }
        };
    }
    line!(
        "{} {}",
        "mtkclient-rs".cyan().bold(),
        format!("v{}", env!("CARGO_PKG_VERSION")).yellow().bold()
    );
    line!(
        "{}",
        "Copyright (c) wunelezi | Licensed under GPL-3.0-or-later".dimmed()
    );
    line!(
        "{} {}",
        crate::i18n::t("get_updates").dimmed(),
        "https://github.com/WUNELEZI1/mtkclient-rs/releases"
            .blue()
            .underline()
    );
    line!("{}", crate::i18n::t("free_tool_notice").red().dimmed());
    line!("");
}
