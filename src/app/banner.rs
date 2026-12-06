//! Startup version banner (version, copyright, update link, free-tool notice).

use crate::color::Colorize;

/// Print the version banner.
/// Bump the cargo.toml version +0.0.1 on every code update.
pub(crate) fn print_banner() {
    println!(
        "{} {}",
        "mtkclient-rs".cyan().bold(),
        format!("v{}", env!("CARGO_PKG_VERSION")).yellow().bold()
    );
    println!(
        "{}",
        "Copyright (c) 无能乐子(wunelezi) | Licensed under GPL-3.0-or-later".dimmed()
    );
    println!(
        "{} {}",
        crate::i18n::t("get_updates").dimmed(),
        "https://github.com/WUNELEZI1/mtkclient-rs/releases"
            .blue()
            .underline()
    );
    println!("{}", crate::i18n::t("free_tool_notice").red().dimmed());
    println!();
}
