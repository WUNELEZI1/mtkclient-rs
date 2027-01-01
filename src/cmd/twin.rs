//! `twin` — offline digital-twin preview and incremental-flash planning.
//!
//! ```text
//! twin plan --new <dir> [--base <dir>] [--block-size N] [--throughput MBps]
//!           [--only p1,p2] [--format text|json]
//! twin apply --new <file> [--base <file>] --out <file> [--block-size N]
//! ```
//!
//! `plan` compares the current device dump (`--base`, optional) with a target
//! firmware directory (`--new`) and reports changed byte spans, estimated
//! write time and per-partition risk. `apply` materialises the incremental
//! result offline and verifies it byte-for-byte against `--new`.

use crate::output::{Envelope, Json, OutputFormat, emit, json_object, json_string_array};
use crate::planning::twin::{TwinPlan, apply_files, plan_dirs, validate_block_size};
use std::fmt::Write as _;
use std::path::PathBuf;

fn opt(args: &[String], key: &str) -> Option<String> {
    crate::cli_opts::OptArgs::new(args).opt(key)
}

fn usage() -> String {
    "Usage:\n  twin plan --new <dir> [--base <dir>] [--block-size N] [--throughput MBps] [--only p1,p2] [--format json]\n  twin apply --new <file> [--base <file>] --out <file> [--block-size N]".to_string()
}

fn spans_json(plan: &TwinPlan, p: &crate::planning::twin::PartitionPlan) -> String {
    let items: Vec<String> = p
        .spans
        .iter()
        .map(|s| format!("{{\"offset\":{},\"length\":{}}}", s.offset, s.length))
        .collect();
    let _ = plan;
    format!("[{}]", items.join(","))
}

fn plan_json(plan: &TwinPlan) -> String {
    let mut parts = String::from("[");
    for (i, p) in plan.partitions.iter().enumerate() {
        if i > 0 {
            parts.push(',');
        }
        let _ = write!(
            parts,
            "{{\"name\":\"{}\",\"action\":\"{}\",\"old_size\":{},\"new_size\":{},\"changed_bytes\":{},\"changed_blocks\":{},\"total_blocks\":{},\"spans\":{},\"sha256\":\"{}\",\"risk\":\"{}\",\"requires_confirmation\":{},\"warnings\":{}}}",
            crate::output::json_escape(&p.name),
            p.action,
            p.old_size,
            p.new_size,
            p.changed_bytes,
            p.changed_blocks,
            p.total_blocks,
            spans_json(plan, p),
            p.sha256,
            p.risk.token(),
            p.requires_confirmation,
            json_string_array(&p.warnings),
        );
    }
    parts.push(']');
    let fields = vec![
        ("block_size".to_string(), Json::n(plan.block_size)),
        (
            "throughput_mib_s".to_string(),
            Json::n(plan.throughput_mib_s),
        ),
        (
            "changed_bytes".to_string(),
            Json::n(plan.total_changed_bytes),
        ),
        (
            "estimated_seconds".to_string(),
            Json::n(format!("{:.2}", plan.estimated_seconds)),
        ),
        ("partitions".to_string(), Json::raw(parts)),
        (
            "warnings".to_string(),
            Json::raw(json_string_array(&plan.warnings)),
        ),
    ];
    json_object(&fields)
}

fn plan_text(plan: &TwinPlan) -> String {
    let mut s = format!(
        "[twin] {} partition(s): {} changed byte(s), ~{:.1}s at {:.1} MiB/s\n",
        plan.partitions.len(),
        plan.total_changed_bytes,
        plan.estimated_seconds,
        plan.throughput_mib_s
    );
    for p in &plan.partitions {
        let _ = writeln!(
            s,
            "  {:<18} {:<12} changed={:<10} risk={:<12} confirm={}  {}->{} B",
            p.name,
            p.action,
            p.changed_bytes,
            p.risk.token(),
            if p.requires_confirmation { "yes" } else { "no" },
            p.old_size,
            p.new_size
        );
        for sp in &p.spans {
            let _ = writeln!(
                s,
                "      span offset=0x{:X} length={}",
                sp.offset, sp.length
            );
        }
        for w in &p.warnings {
            let _ = writeln!(s, "      warning: {w}");
        }
    }
    for w in &plan.warnings {
        let _ = writeln!(s, "  warning: {w}");
    }
    s
}

/// Command entry point (offline).
pub fn cmd_twin(args: &[String], root_format: OutputFormat) -> Result<(), String> {
    let fmt = OutputFormat::resolve_local(args, root_format)?;
    let sub = args.first().map(|s| s.as_str()).unwrap_or("plan");
    match sub {
        "plan" => run_plan(args, fmt),
        "apply" => run_apply(args, fmt),
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err(format!("twin: unknown subcommand '{other}'\n{}", usage())),
    }
}

fn run_plan(args: &[String], fmt: OutputFormat) -> Result<(), String> {
    let new_dir = PathBuf::from(opt(args, "--new").ok_or("twin plan: missing --new <dir>")?);
    let base_dir = opt(args, "--base").map(PathBuf::from);
    let block_size = crate::cli_opts::OptArgs::new(args)
        .parse_u64("--block-size", 64 * 1024)
        .map_err(|_| "twin plan: invalid --block-size")?;
    let throughput = match opt(args, "--throughput") {
        Some(v) => v
            .parse::<f64>()
            .map_err(|_| "twin plan: invalid --throughput (MiB/s)")?,
        None => 25.0,
    };
    let only: Option<Vec<String>> =
        opt(args, "--only").map(|v| v.split(',').map(|s| s.trim().to_string()).collect());
    let empty = PathBuf::new();
    let base = match base_dir.as_deref() {
        Some(p) => p,
        None => &empty,
    };
    let plan = plan_dirs(base, &new_dir, block_size, throughput, only.as_deref())?;
    // Optional `--spans-out <file>` with `--only <partition>`: emit the exact
    // changed block list for `w <part> <file> --spans <file>` (online delta write).
    if let Some(out_spans) = opt(args, "--spans-out") {
        let only =
            opt(args, "--only").ok_or("twin plan: --spans-out requires --only <partition>")?;
        let entry = plan
            .partitions
            .iter()
            .find(|p| p.name == only)
            .ok_or_else(|| format!("twin plan: partition `{only}` not in plan"))?;
        let mut body = String::from("{\"part\":");
        body.push_str(&crate::output::json_escape(&entry.name));
        body.push_str(",\"sha256\":\"");
        body.push_str(&entry.sha256);
        body.push_str(",\"spans\":[");
        for (i, s) in entry.spans.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            body.push_str(&format!(
                "{{\"offset\":{},\"length\":{}}}",
                s.offset, s.length
            ));
        }
        body.push_str("]}\n");
        std::fs::write(&out_spans, body)
            .map_err(|e| format!("twin plan: write {out_spans}: {e}"))?;
    }
    let obj = plan_json(&plan);
    let env = Envelope::ok("twin-plan").data("twin", Json::raw(obj));
    emit::data(&env, fmt, &plan_text(&plan));
    Ok(())
}

fn run_apply(args: &[String], fmt: OutputFormat) -> Result<(), String> {
    let new_path = opt(args, "--new").ok_or("twin apply: missing --new <file>")?;
    let out_path = opt(args, "--out").ok_or("twin apply: missing --out <file>")?;
    let block_size = validate_block_size(
        crate::cli_opts::OptArgs::new(args)
            .parse_u64("--block-size", 64 * 1024)
            .map_err(|_| "twin apply: invalid --block-size")?,
    )?;
    let base_path = opt(args, "--base");
    let base = base_path.as_deref().map(std::path::Path::new);
    let tmp_path = format!("{out_path}.part");
    let (_, written, sha) = match apply_files(
        base,
        std::path::Path::new(&new_path),
        std::path::Path::new(&tmp_path),
        block_size,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    };
    std::fs::rename(&tmp_path, &out_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("commit {out_path}: {e}")
    })?;
    let size = std::fs::metadata(&out_path)
        .map_err(|e| format!("stat {out_path}: {e}"))?
        .len();
    let fields = vec![
        ("output".to_string(), Json::s(out_path.clone())),
        ("size".to_string(), Json::n(size)),
        ("bytes_written".to_string(), Json::n(written)),
        ("verified".to_string(), Json::b(true)),
        ("sha256".to_string(), Json::s(sha)),
    ];
    let obj = json_object(&fields);
    let text = format!(
        "[twin] patched incremental image -> {out_path} ({written} bytes written, verified)\n"
    );
    let env = Envelope::ok("twin-apply").data("result", Json::raw(obj));
    emit::data(&env, fmt, &text);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_parser_handles_both_forms() {
        let args: Vec<String> = ["--new", "dir", "--block-size=4096", "--throughput", "10"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(opt(&args, "--new").as_deref(), Some("dir"));
        assert_eq!(opt(&args, "--block-size").as_deref(), Some("4096"));
        assert_eq!(opt(&args, "--throughput").as_deref(), Some("10"));
        assert_eq!(opt(&args, "--base"), None);
    }
}
