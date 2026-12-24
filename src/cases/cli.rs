//! `cases` — offline deterministic case inference (M6).
//!
//! Subcommands:
//!   cases status                    show library path, entry count, chips
//!   cases query --chip MT6768 ...   recommend paths from similar de-identified cases
//!   cases import <file.jsonl>       validate and import a local community case JSONL
//!   cases seed                      load built-in synthetic demo cases (tagged seed)
//!   cases clear                     delete the local case library
//!
//! No network, no credentials, no AI. Every recommendation carries evidence,
//! confidence and sample counts; low-sample / seed-only evidence is disclosed.

use crate::output::{Envelope, Json, OutputFormat, emit};
use crate::style::Label;

use super::infer::recommend;
use super::model::{CaseQuery, Recommendation};
use super::store;

fn usage() -> String {
    "cases <status|query|import|seed|clear> [options]\n\
     \n\
     Offline, deterministic case-based path recommendation (M6). Reads only\n\
     de-identified JSONL records; no network and no AI. Default library:\n\
     .mtk-cases/cases.jsonl (override with MTK_CASES_PATH).\n\
     \n\
     Subcommands:\n\
       status              show case library path and counts\n\
       query               recommend paths from similar cases\n\
       import <file.jsonl> validate and import a local case library\n\
       seed                load synthetic demo cases (source=seed)\n\
       clear               delete the local case library\n\
     \n\
     Options:\n\
       --chip <token>          chip model, e.g. MT6768\n\
       --command <token>       command path, e.g. doctor\n\
       --outcome <token>       success | failed | aborted\n\
       --error <token>         bounded error code, e.g. E_AUTH_L2\n\
       --limit <N>             max recommendations (1..20, default 3)\n\
       --format text|json      machine-readable envelope (default: text)"
        .to_string()
}

fn format_from(args: &[String], root: OutputFormat) -> OutputFormat {
    if let Some(v) = args
        .iter()
        .position(|a| a == "--format")
        .and_then(|i| args.get(i + 1))
    {
        return OutputFormat::parse(v).unwrap_or(root);
    }
    if let Some(a) = args.iter().find(|a| a.starts_with("--format=")) {
        return OutputFormat::parse(&a["--format=".len()..]).unwrap_or(root);
    }
    root
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn parse_query(args: &[String]) -> Result<CaseQuery, String> {
    let outcome = flag_value(args, "--outcome")
        .map(|v| match v.as_str() {
            "success" | "failed" | "aborted" => Ok(v),
            _ => Err(format!("unknown outcome '{v}' (success|failed|aborted)")),
        })
        .transpose()?;
    let limit = match flag_value(args, "--limit") {
        Some(v) => v.parse::<usize>().map_err(|_| "invalid --limit")?,
        None => 0,
    };
    Ok(CaseQuery {
        chip: flag_value(args, "--chip"),
        command_path: flag_value(args, "--command"),
        outcome,
        error_code: flag_value(args, "--error"),
        limit,
    })
}

fn emit_result(
    command: &str,
    format: OutputFormat,
    text: impl Into<String>,
    data: Option<(&str, Json)>,
) {
    let mut env = Envelope::ok(command);
    if let Some((key, value)) = data {
        env = env.data(key, value);
    }
    emit::data(&env, format, &text.into());
}

fn emit_err(command: &str, format: OutputFormat, message: &str) {
    emit::error(command, message, format);
}

fn recs_to_json(recs: &[Recommendation]) -> String {
    let items: Vec<String> = recs.iter().map(Recommendation::to_json).collect();
    format!("[{}]", items.join(","))
}

fn render_text(recs: &[Recommendation]) -> String {
    if recs.is_empty() {
        return "no similar cases found".to_string();
    }
    let mut lines = Vec::new();
    for (i, r) in recs.iter().enumerate() {
        lines.push(format!(
            "{}. {} (confidence {}/100, {}/{} success, n={})",
            i + 1,
            r.command_path,
            r.confidence,
            r.success_count,
            r.sample_count,
            r.sample_count
        ));
        lines.push(format!("   {}", r.explanation));
        if !r.evidence.is_empty() {
            let ev: Vec<String> = r
                .evidence
                .iter()
                .map(|e| format!("{}={} (+{})", e.field, e.detail, e.points))
                .collect();
            lines.push(format!("   evidence: {}", ev.join(", ")));
        }
        if !r.top_blockers.is_empty() {
            lines.push(format!(
                "   common blockers: {}",
                r.top_blockers.join(" | ")
            ));
        }
    }
    lines.join("\n")
}

/// Main entry for `cases`.
pub fn cmd_cases(args: &[String], root_format: OutputFormat) -> Result<(), String> {
    let format = format_from(args, root_format);
    let sub = args
        .iter()
        .find(|a| !a.starts_with('-') && !matches!(a.as_str(), "success" | "failed" | "aborted"))
        .map(String::as_str)
        .unwrap_or("status");
    match sub {
        "status" => {
            let json = store::status_json()?;
            emit_result(
                "cases-status",
                format,
                format!("case library: {json}"),
                Some(("status", Json::raw(json))),
            );
            Ok(())
        }
        "query" => {
            let q = parse_query(args)?;
            let entries = store::load()?;
            if entries.is_empty() {
                emit_err(
                    "cases-query",
                    format,
                    "case library is empty; run `cases seed` or `cases import <file.jsonl>`",
                );
                return Ok(());
            }
            let recs = recommend(&entries, &q);
            if recs.iter().any(|r| r.low_sample) {
                eprintln!(
                    "{}",
                    Label::Warn
                        .plain("low-sample or synthetic seed evidence; treat as advisory only")
                );
            }
            emit_result(
                "cases-query",
                format,
                render_text(&recs),
                Some(("recommendations", Json::raw(recs_to_json(&recs)))),
            );
            Ok(())
        }
        "import" => match args.iter().filter(|a| !a.starts_with('-')).nth(1) {
            None => {
                emit_err("cases-import", format, "usage: cases import <file.jsonl>");
                Ok(())
            }
            Some(path) => match store::import_from(path) {
                Ok(n) => {
                    emit_result(
                        "cases-import",
                        format,
                        format!("imported {n} validated case(s)"),
                        Some(("imported", Json::n(n))),
                    );
                    Ok(())
                }
                Err(e) => {
                    emit_err("cases-import", format, &e);
                    Ok(())
                }
            },
        },
        "seed" => {
            let n = store::seed()?;
            emit_result(
                "cases-seed",
                format,
                format!("{n} synthetic demo case(s) added (source=seed)"),
                Some(("added", Json::n(n))),
            );
            Ok(())
        }
        "clear" => {
            store::clear()?;
            emit_result(
                "cases-clear",
                format,
                "local case library removed",
                Some(("cleared", Json::b(true))),
            );
            Ok(())
        }
        _ => {
            emit_err("cases", format, &format!("unknown subcommand: {sub}"));
            eprintln!("{}", usage());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_lists_all_subcommands() {
        let u = usage();
        for s in ["status", "query", "import", "seed", "clear"] {
            assert!(u.contains(s), "usage missing {s}");
        }
    }

    #[test]
    fn format_resolution_and_query_bounds() {
        let args: Vec<String> = vec!["query".into(), "--format=json".into()];
        assert_eq!(format_from(&args, OutputFormat::Text), OutputFormat::Json);
        let q = parse_query(&[
            "--chip".into(),
            "MT6768".into(),
            "--limit".into(),
            "99".into(),
        ])
        .unwrap();
        assert_eq!(q.limit_or_default(), 20);
    }
}
