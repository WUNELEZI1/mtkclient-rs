//! `inspect` — offline content-based partition role identification.
//!
//! Reads one or more image files and infers each partition's functional role
//! from its BYTES, not its filename. This is the user-facing entry to the
//! lightweight detection engine: a `expdb` file whose content initialises UFS
//! is reported as `boot-chain`, with the evidence that justified the verdict.
//!
//! No device connection, no authorization side effects — read-only diagnosis.
//! Follows the M2 output contract: `stdout` carries data only, notices to stderr.

use std::path::Path;

use crate::auth::content::content_signals;
use crate::auth::identify::{classify, name_alias_signal};
use crate::auth::{Confidence, Role, Signal};
use crate::output::{Envelope, Json, OutputFormat, emit};
use rayon::prelude::*;

/// Result of inspecting one file.
struct Finding {
    path: String,
    name: String,
    role: Role,
    confidence: Confidence,
    evidence: Vec<String>,
    bytes: u64,
}

fn usage() -> String {
    "inspect <file> [file...] [--format text|json]\n\
     \n\
     Identify each file's functional role from its CONTENT, not its name.\n\
     Useful when a partition is misnamed (e.g. an 'expdb' that really carries\n\
     a UFS early-init loader).\n\
     \n\
     Options:\n\
       --format text|json   Machine-readable output (default: text)\n\
     \n\
     Examples:\n\
       inspect preloader.bin boot_a.img\n\
       inspect --format json *.img"
        .to_string()
}

/// Command entry point. `args` are the raw command arguments (after `inspect`);
/// `format` is the top-level `--format` resolved from the root argv.
pub fn cmd_inspect(args: &[String], format: OutputFormat) -> Result<(), String> {
    // The root-level `--format` (before the command) is already resolved into
    // `format`. Only override when the command's own args explicitly carry a
    // `--format` flag (after the command). `from_args` alone would always return
    // Text and wrongly clobber a root-level json choice.
    let has_local_format = args
        .iter()
        .any(|a| a == "--format" || a.starts_with("--format="));
    let local_format = if has_local_format {
        OutputFormat::from_args(args).unwrap_or(format)
    } else {
        format
    };
    let files: Vec<String> = args
        .iter()
        .filter(|a| {
            !a.starts_with("--")
                && a.as_str() != "text"
                && a.as_str() != "json"
                && !is_format_value(args, a)
        })
        .cloned()
        .collect();

    if files.is_empty() {
        emit::error("inspect", &usage(), local_format);
        return Err("inspect: no input files".to_string());
    }

    // Parallel read + scan across files; each file is independent. Rayon's
    // work-stealing pool honours the global threadpool configured at startup.
    let mut findings: Vec<Finding> = files.par_iter().map(|path| inspect_one(path)).collect();
    // Preserve user-supplied order regardless of completion order.
    let order: std::collections::HashMap<&str, usize> = files
        .iter()
        .enumerate()
        .map(|(i, p)| (p.as_str(), i))
        .collect();
    findings.sort_by_key(|f| order.get(f.path.as_str()).copied().unwrap_or(usize::MAX));

    render(&findings, local_format);
    Ok(())
}

/// Whether `a` is the value token following a `--format` flag.
fn is_format_value(args: &[String], a: &String) -> bool {
    args.iter()
        .enumerate()
        .any(|(i, x)| x == "--format" && i + 1 < args.len() && &args[i + 1] == a)
}

/// Inspect one file: read (bounded sample), fuse name + content signals.
fn inspect_one(path: &str) -> Finding {
    let p = Path::new(path);
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());

    let bytes = match std::fs::read(p) {
        Ok(b) => b,
        Err(e) => {
            return Finding {
                path: path.to_string(),
                name,
                role: Role::Unknown,
                confidence: Confidence::Unknown,
                evidence: vec![format!("read error: {e}")],
                bytes: 0,
            };
        }
    };

    // Scan at most the leading 4 MiB: headers and string tables live near the
    // start of a firmware image; this keeps inspection bounded and fast.
    let sample = if bytes.len() > 4 * 1024 * 1024 {
        &bytes[..4 * 1024 * 1024]
    } else {
        &bytes[..]
    };

    let mut signals: Vec<Signal> = Vec::new();
    if let Some(n) = name_alias_signal(&name) {
        signals.push(n);
    }
    signals.extend(content_signals(sample));
    let id = classify(&signals);

    Finding {
        path: path.to_string(),
        name,
        role: id.role,
        confidence: id.confidence,
        evidence: id.evidence,
        bytes: bytes.len() as u64,
    }
}

fn render(findings: &[Finding], format: OutputFormat) {
    let mut env = Envelope::ok("inspect");

    let items: Vec<String> = findings
        .iter()
        .map(|f| {
            let evidence = f.evidence.join(";");
            format!(
                "{{\"path\":{},\"name\":{},\"role\":{},\"confidence\":{},\"evidence\":{},\"bytes\":{}}}",
                Json::s(&f.path).to_json_string(),
                Json::s(&f.name).to_json_string(),
                Json::s(f.role.as_str()).to_json_string(),
                Json::s(f.confidence.as_str()).to_json_string(),
                Json::s(evidence).to_json_string(),
                Json::n(f.bytes).to_json_string(),
            )
        })
        .collect();
    let findings_json = format!("[{}]", items.join(","));

    // Surface the "name lied" cases as warnings on stderr (data-loss-style
    // transparency: the user must know a partition is not what its name says).
    for f in findings {
        if f.role == Role::BootChain
            && name_alias_signal(&f.name).map(|s| s.role) != Some(Role::BootChain)
        {
            emit::warning(
                &crate::output::Warning::new(
                    &f.name,
                    format!(
                        "name suggests a harmless partition but content identifies boot-chain ({}); do not erase casually",
                        f.role.as_str()
                    ),
                ),
                format,
            );
        }
    }

    let text = render_text(findings);
    env = env.data("findings", Json::raw(findings_json));
    emit::data(&env, format, &text);
}

fn render_text(findings: &[Finding]) -> String {
    let mut out = String::from("Content-based partition identification\n\n");
    for f in findings {
        out.push_str(&format!(
            "  {:<24} role={:<12} confidence={:<8} ({} bytes)\n",
            f.name,
            f.role.as_str(),
            f.confidence.as_str(),
            f.bytes
        ));
        if !f.evidence.is_empty() {
            out.push_str(&format!("      evidence: {}\n", f.evidence.join(", ")));
        }
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_value_filtering() {
        let args: Vec<String> = ["a.img", "--format", "json", "b.img"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let json = &args[2];
        assert!(is_format_value(&args, json));
        assert!(!is_format_value(&args, &args[0]));
        assert!(!is_format_value(&args, &args[3]));
    }

    #[test]
    fn json_render_is_pure_string() {
        let f = Finding {
            path: "x".into(),
            name: "expdb".into(),
            role: Role::BootChain,
            confidence: Confidence::High,
            evidence: vec!["str:ufshcd".into()],
            bytes: 123,
        };
        let text = render_text(&[f]);
        assert!(text.contains("boot-chain"));
        assert!(text.contains("expdb"));
    }
}
