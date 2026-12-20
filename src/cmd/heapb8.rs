//! `heapb8 <da1> <da2> [--addr 0x...] [--uart 0x...] [--hw-code 0x...]`：
//! Build a heapb8 exploit plan offline and print the decision summary (Phase E1).
//!
//! No device needed: read local DA1/DA2 files -> orchestrate -> summary / structured error.
//! Hardware execution (`XmlSession::run_heapbait`) must be triggered in a device environment; this command only plans and diagnoses.
//! The success path needs a real DA2 binary (analyzer requires string xref / register values); synthetic DA2 is correctly rejected.

use crate::cmd::cli::ExploitKind;
use crate::exploit::heapbait::orchestrate::{OrchestrateError, orchestrate};

/// Parse `--flag value` / `--flag=value` (pure function, unit-testable).
fn arg_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let eq = format!("{}=", flag);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == flag {
            return it.next().map(|s| s.as_str());
        }
        if let Some(v) = a.strip_prefix(&eq) {
            return Some(v);
        }
    }
    None
}

/// Parse hex or decimal u32 (pure function, unit-testable).
fn parse_u32(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()
    } else {
        t.parse().ok()
    }
}

/// Command entry.
pub fn cmd_heapb8(args: &[String], exploit_hint: Option<ExploitKind>) -> Result<(), String> {
    let da1_path = args.first().ok_or(
        "Usage: heapb8 <da1-file> <da2-file> [--addr 0x...] [--uart 0x...] [--hw-code 0x...]",
    )?;
    let da2_path = args.get(1).ok_or("Missing DA2 file path")?;

    let da1 =
        std::fs::read(da1_path).map_err(|e| format!("Failed to read DA1 {}: {}", da1_path, e))?;
    let da2 =
        std::fs::read(da2_path).map_err(|e| format!("Failed to read DA2 {}: {}", da2_path, e))?;

    // Default DA2 load address 0x40000000 (common on MT6768); overridable via --addr.
    let da2_addr = arg_value(args, "--addr")
        .and_then(parse_u32)
        .unwrap_or(0x4000_0000);
    let uart = arg_value(args, "--uart").and_then(parse_u32);
    let hw_code = arg_value(args, "--hw-code")
        .and_then(parse_u32)
        .unwrap_or(0x6768) as u16;

    match orchestrate(&da1, &da2, da2_addr, hw_code, uart, exploit_hint) {
        Ok(result) => {
            println!("{}", result.summary);
            println!("Decision rationale: {}", result.reason);
            println!(
                "shellcode {} B / overflow header {} B",
                result.plan.shellcode.len(),
                result.plan.overflow_header.len()
            );
            for w in &result.warnings {
                println!("{}", crate::style::Label::Warn.plain(w));
            }
            println!(
                "\nPlan generated. For on-device execution use XmlSession::run_heapbait(plan); this offline command sends no device commands."
            );
            Ok(())
        }
        Err(e) => {
            let extra = match e {
                OrchestrateError::Protected => {
                    "\nTip: DA2 already contains the hardened pattern; heapb8 does not apply (absolute-defense abort)."
                }
                OrchestrateError::ExploitMismatch { .. } => {
                    "\nTip: this command needs --exploit heapb8 or no exploit specified."
                }
                _ => "",
            };
            Err(format!("heapb8 orchestration failed: {}{}", e, extra))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arg_value_parses_both_forms() {
        let args = vec![
            "a".to_string(),
            "b".to_string(),
            "--addr".to_string(),
            "0x1234".to_string(),
            "--uart=0x5678".to_string(),
        ];
        assert_eq!(arg_value(&args, "--addr"), Some("0x1234"));
        assert_eq!(arg_value(&args, "--uart"), Some("0x5678"));
        assert_eq!(arg_value(&args, "--missing"), None);
    }

    #[test]
    fn parse_u32_hex_and_dec() {
        assert_eq!(parse_u32("0x40000000"), Some(0x4000_0000));
        assert_eq!(parse_u32("1024"), Some(1024));
        assert_eq!(parse_u32("garbage"), None);
    }
}
