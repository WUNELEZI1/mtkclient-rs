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
        "用法: heapb8 <da1文件> <da2文件> [--addr 0x...] [--uart 0x...] [--hw-code 0x...]",
    )?;
    let da2_path = args.get(1).ok_or("缺少 DA2 文件路径")?;

    let da1 = std::fs::read(da1_path).map_err(|e| format!("读取 DA1 {} 失败: {}", da1_path, e))?;
    let da2 = std::fs::read(da2_path).map_err(|e| format!("读取 DA2 {} 失败: {}", da2_path, e))?;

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
            println!("决策理由: {}", result.reason);
            println!(
                "shellcode {} B / overflow 头 {} B",
                result.plan.shellcode.len(),
                result.plan.overflow_header.len()
            );
            for w in &result.warnings {
                println!("警告: {}", w);
            }
            println!(
                "\n计划已生成。真机执行请用 XmlSession::run_heapbait(plan)；本离线命令不下发设备命令。"
            );
            Ok(())
        }
        Err(e) => {
            let extra = match e {
                OrchestrateError::Protected => {
                    "\n提示：DA2 已含加固 pattern，heapb8 不适用（绝对防御中止）。"
                }
                OrchestrateError::ExploitMismatch { .. } => {
                    "\n提示：本命令需 --exploit heapb8 或不指定 exploit。"
                }
                _ => "",
            };
            Err(format!("heapb8 编排失败: {}{}", e, extra))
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
