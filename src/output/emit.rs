//! The only stdout/stderr I/O points of the output contract (M2).
//!
//! Contract:
//! - JSON mode: **stdout carries exactly one strict-JSON envelope** (via
//!   [`data`]). Every progress line, notice and diagnostic goes to stderr, so a
//!   GUI can parse stdout with a single `serde_json::from_str`.
//! - Text mode: human output stays on stdout; notices still go to stderr so
//!   redirecting stdout never mixes warnings into captured data.

use super::{Envelope, OutputFormat, Warning};
use crate::style::Label;

/// Emit the machine-readable result. In JSON mode this writes the envelope to
/// stdout (and nothing else). In text mode it writes the pre-rendered human
/// text to stdout; callers pass that text in `text_rendered`.
pub fn data(envelope: &Envelope, format: OutputFormat, text_rendered: &str) {
    match format {
        OutputFormat::Json => print!("{}", envelope.render_json()),
        OutputFormat::Text => print!("{text_rendered}"),
    }
}

/// Emit an error result. JSON mode writes an error envelope to stdout plus a
/// short line on stderr; text mode writes the message on stderr only.
///
/// The stderr diagnostic uses the unified `Label::Error` prefix so every error
/// across the CLI shares one visual language (M3). It is rendered plain (no
/// ANSI) so redirected logs and GUI stderr captures stay clean.
pub fn error(command: &str, message: &str, format: OutputFormat) {
    let diagnostic = Label::Error.plain(message);
    match format {
        OutputFormat::Json => {
            print!("{}", Envelope::err(command, message).render_json());
            eprintln!("{diagnostic}");
        }
        OutputFormat::Text => eprintln!("{diagnostic}"),
    }
}

/// Emit a fatal startup/argument error in the active output format and exit
/// with the mapped process exit code (JSON envelope on stdout in JSON mode).
pub fn fatal(command: &str, message: &str, argv: &[String]) -> ! {
    fatal_with(
        command,
        message,
        crate::output::exit::classify(message),
        argv,
    )
}

/// Emit a fatal error whose failure class is already known (typed `ToolError`).
pub fn fatal_err(command: &str, error: &(dyn std::error::Error + 'static), argv: &[String]) -> ! {
    let info = crate::output::exit::classify_dyn(error);
    fatal_with(command, &error.to_string(), info, argv)
}

fn fatal_with(
    command: &str,
    message: &str,
    info: &'static crate::output::exit::FailureInfo,
    argv: &[String],
) -> ! {
    let json = crate::output::OutputFormat::requested_json(argv);
    if json {
        print!(
            "{}",
            Envelope::err_with_info(command, message, info).render_json()
        );
    }
    eprintln!("{}", Label::Error.plain(message));
    std::process::exit(info.exit);
}

/// Progress / informational line. Never corrupts the JSON stdout stream.
pub fn progress(message: &str, format: OutputFormat) {
    match format {
        OutputFormat::Json => eprintln!("{message}"),
        OutputFormat::Text => println!("{message}"),
    }
}

/// A warning (e.g. impending data loss). Always surfaced on stderr for humans;
/// in JSON mode it is also present structurally in the envelope's `warnings`.
/// The prefix is the unified `Label::Warn` (M3); rendered plain for clean logs.
pub fn warning(w: &Warning, format: OutputFormat) {
    eprintln!("{}", Label::Warn.plain(&format!("[{}] {}", w.step, w.text)));
    let _ = format; // warnings are always on stderr; JSON also embeds them.
}

/// Emit all explicit warnings to stderr before an action is authorized.
pub fn warnings(ws: &[Warning], format: OutputFormat) {
    for w in ws {
        warning(w, format);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // I/O functions are intentionally not asserted against captured stdout here
    // (that requires process-level harnesses); the pure renderers in `mod.rs`
    // carry the testable contract. These only assert the helpers are callable.
    #[test]
    fn emit_helpers_callable() {
        let fmt = OutputFormat::Json;
        let env = Envelope::ok("test");
        // Do not call `data`/`error` here: they would write to the test harness
        // stdout. progress/warning write to stderr and are safe to exercise.
        let _ = env.render_json();
        let w = Warning::new("s", "t");
        warning(&w, fmt);
        warnings(&[w], OutputFormat::Text);
    }
}
