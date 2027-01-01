//! Thin CLI entry point: all logic lives in the `mtkclient-rs` library crate.

fn main() {
    if let Err(e) = mtkclient_rs::startup::run() {
        let msg = e.to_string();
        eprintln!("{}", mtkclient_rs::style::Label::Error.plain(&msg));
        std::process::exit(mtkclient_rs::output::exit::classify_dyn(e.as_ref()).exit);
    }
}
