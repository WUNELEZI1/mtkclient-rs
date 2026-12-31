//! `serve` — line-delimited JSON / JSON-RPC server for external toolboxes.
//!
//! Reads one JSON request per line from stdin and writes one JSON response per
//! line to stdout. Supports:
//! - simple RPC: `{"id":1,"command":"doctor","args":["--format","json"]}`
//! - JSON-RPC 2.0: `{"jsonrpc":"2.0","id":1,"method":"command","params":{...}}`
//! - MCP-style tools: `initialize` / `tools/list` / `tools/call`
//!
//! On a real device the server runs on the already-established DA session
//! (handshake + DA upload happen once, then every request reuses it). With
//! `--sim <spec>` each request runs the simulator with a persistent flash-state
//! file.

pub mod capture;

use crate::jsonparse::{Value, parse};
#[cfg(test)]
use std::io::BufRead;
use std::io::Write;
use std::path::PathBuf;

/// Executes a single command and returns its output text.
pub trait Runner {
    fn run(&mut self, command: &str, args: &[String]) -> Result<String, String>;
}

/// Runs commands in a child process (offline / simulation server mode).
pub struct ChildRunner {
    pub exe: PathBuf,
    /// Global flags inserted before the command (e.g. `--sim v5-clean`).
    pub global: Vec<String>,
}

impl Runner for ChildRunner {
    fn run(&mut self, command: &str, args: &[String]) -> Result<String, String> {
        let out = std::process::Command::new(&self.exe)
            .env("MTK_NO_BANNER", "1")
            .env("MTK_PROGRESS", "none")
            .stdin(std::process::Stdio::null())
            .args(&self.global)
            .arg(command)
            .args(args)
            .output()
            .map_err(|e| format!("spawn {}: {e}", self.exe.display()))?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        if out.status.success() {
            Ok(stdout)
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let trimmed = stderr.trim();
            let msg = if trimmed.is_empty() {
                format!("command `{command}` exited with {}", out.status)
            } else {
                trimmed.to_string()
            };
            Err(msg)
        }
    }
}

/// Runs commands on an already-connected DA session inside this process.
pub struct DeviceRunner<'a, 'd> {
    pub da: &'a mut crate::da::DAXFlash<'d>,
    /// Owned copy with `interactive = false`: a device serve request must
    /// never block on or consume the JSON request stream for confirmation.
    pub cfg: crate::system::config::AppConfig,
    pub log_level: u8,
}

impl Runner for DeviceRunner<'_, '_> {
    fn run(&mut self, command: &str, args: &[String]) -> Result<String, String> {
        let (result, captured) = capture::with_stdout_capture(|| {
            crate::cmd::dispatch_cmd(
                self.da,
                command,
                args,
                self.cfg.verify,
                self.log_level,
                &self.cfg,
            )
        });
        match result {
            Ok(()) => Ok(captured),
            Err(e) => Err(if captured.trim().is_empty() {
                e.to_string()
            } else {
                format!("{}\n{}", e, captured.trim_end())
            }),
        }
    }
}

fn value_to_json(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Num(n) => {
            if n.fract() == 0.0 {
                format!("{}", *n as i64)
            } else {
                n.to_string()
            }
        }
        Value::Str(s) => crate::jsonparse::quote(s),
        Value::Arr(items) => format!(
            "[{}]",
            items
                .iter()
                .map(value_to_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Obj(fields) => format!(
            "{{{}}}",
            fields
                .iter()
                .map(|(k, v)| format!("{}:{}", crate::jsonparse::quote(k), value_to_json(v)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

fn extract_id(v: &Value) -> String {
    v.get("id")
        .map(value_to_json)
        .unwrap_or_else(|| "null".into())
}

fn string_args(v: Option<&Value>) -> Result<Vec<String>, String> {
    match v {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Arr(items)) => items
            .iter()
            .map(|x| match x {
                Value::Str(s) => Ok(s.clone()),
                Value::Num(n) => Ok(if n.fract() == 0.0 {
                    format!("{}", *n as i64)
                } else {
                    n.to_string()
                }),
                _ => Err("args entries must be strings".to_string()),
            })
            .collect(),
        _ => Err("args must be an array".to_string()),
    }
}

fn exec<R: Runner>(runner: &mut R, command: &str, args: &[String]) -> Result<String, String> {
    match command {
        "capabilities" => Ok(crate::cmd::capabilities::manifest_json()),
        "ping" => Ok("{\"pong\":true}".into()),
        _ => runner.run(command, args),
    }
}

/// Wrap command output: embed as JSON if it parses, else keep as a string.
fn embed_output(output: &str) -> String {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        "null".to_string()
    } else if parse(trimmed).is_ok() {
        trimmed.to_string()
    } else {
        crate::jsonparse::quote(output)
    }
}

fn jsonrpc_ok(id: &str, result: &str) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result}}}")
}

fn jsonrpc_err(id: &str, code: i32, message: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        crate::jsonparse::quote(message)
    )
}

fn tools_json() -> String {
    let mut out = String::from("[");
    for (i, spec) in crate::cmd::spec::COMMANDS.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let desc = format!(
            "[{} / {}] {}",
            spec.group.token(),
            spec.risk.token(),
            spec.summary
        );
        out.push_str(&format!(
            "{{\"name\":\"{}\",\"description\":\"{}\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"args\":{{\"type\":\"array\",\"items\":{{\"type\":\"string\"}},\"description\":\"CLI arguments passed after the command name\"}}}},\"additionalProperties\":false}}}}",
            spec.name,
            crate::output::json_escape(&desc)
        ));
    }
    out.push(']');
    out
}

fn handle_tools_call<R: Runner>(id: &str, params: Option<&Value>, runner: &mut R) -> String {
    let Some(params) = params else {
        return jsonrpc_err(id, -32602, "tools/call requires params");
    };
    let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
        return jsonrpc_err(id, -32602, "tools/call requires params.name");
    };
    let args = match string_args(params.get("arguments").and_then(|a| a.get("args")).or_else(
        || {
            params
                .get("arguments")
                .filter(|a| matches!(a, Value::Arr(_)))
        },
    )) {
        Ok(a) => a,
        Err(e) => return jsonrpc_err(id, -32602, &e),
    };
    match exec(runner, name, &args) {
        Ok(output) => {
            let content = format!(
                "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":false}}",
                crate::jsonparse::quote(&output)
            );
            jsonrpc_ok(id, &content)
        }
        Err(e) => {
            let content = format!(
                "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":true}}",
                crate::jsonparse::quote(&e)
            );
            jsonrpc_ok(id, &content)
        }
    }
}

fn handle_command<R: Runner>(id: &str, params: Option<&Value>, runner: &mut R) -> String {
    let Some(params) = params else {
        return jsonrpc_err(id, -32602, "missing params");
    };
    let Some(command) = params
        .get("command")
        .or_else(|| params.get("cmd"))
        .and_then(|v| v.as_str())
    else {
        return jsonrpc_err(id, -32602, "missing command");
    };
    let args = match string_args(params.get("args").or_else(|| params.get("arguments"))) {
        Ok(a) => a,
        Err(e) => return jsonrpc_err(id, -32602, &e),
    };
    match exec(runner, command, &args) {
        Ok(output) => {
            let result = format!(
                "{{\"ok\":true,\"command\":{},\"output\":{}}}",
                crate::jsonparse::quote(command),
                embed_output(&output)
            );
            jsonrpc_ok(id, &result)
        }
        Err(e) => {
            let result = format!(
                "{{\"ok\":false,\"command\":{},\"error\":{}}}",
                crate::jsonparse::quote(command),
                crate::jsonparse::quote(&e)
            );
            jsonrpc_ok(id, &result)
        }
    }
}

/// Process one input line; returns `Some(response_line)` or `None` (notifications).
pub fn handle_line<R: Runner>(line: &str, runner: &mut R, shutdown: &mut bool) -> Option<String> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let v = match parse(line) {
        Ok(v) => v,
        Err(e) => return Some(jsonrpc_err("null", -32700, &format!("parse error: {e}"))),
    };
    let id = extract_id(&v);
    // Shorthand request: {"id":1,"command":"doctor","args":[...]} or {"cmd":...}
    if v.get("method").is_none() {
        if v.get("command").is_none() && v.get("cmd").is_none() {
            return Some(jsonrpc_err(&id, -32600, "missing method/command"));
        }
        let params = v.clone();
        return Some(handle_command(&id, Some(&params), runner));
    }
    let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = v.get("params");
    let has_id = v.get("id").is_some();
    match method {
        "initialize" => {
            let result = format!(
                "{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"mtkclient-rs\",\"version\":\"{}\"}}}}",
                env!("CARGO_PKG_VERSION")
            );
            Some(jsonrpc_ok(&id, &result))
        }
        "notifications/initialized" | "initialized" => None,
        "ping" => {
            if !has_id {
                return None;
            }
            Some(jsonrpc_ok(&id, "{\"pong\":true}"))
        }
        "capabilities" => Some(jsonrpc_ok(&id, &crate::cmd::capabilities::manifest_json())),
        "tools/list" => {
            let list = tools_json();
            Some(jsonrpc_ok(&id, &format!("{{\"tools\":{list}}}")))
        }
        "tools/call" => Some(handle_tools_call(&id, params, runner)),
        "command" | "exec" | "run" => Some(handle_command(&id, params, runner)),
        "shutdown" => {
            *shutdown = true;
            Some(jsonrpc_ok(&id, "{\"ok\":true}"))
        }
        "exit" => {
            *shutdown = true;
            None
        }
        other => Some(jsonrpc_err(
            &id,
            -32601,
            &format!("method not found: {other}"),
        )),
    }
}

/// Serve requests directly from process stdin. Reads one line at a time
/// without holding the stdin lock across command execution, so in-process
/// commands cannot deadlock on stdin.
pub fn serve_stdin<R: Runner>(runner: &mut R) -> std::io::Result<()> {
    let mut shutdown = false;
    loop {
        let mut line = String::new();
        let n = std::io::stdin().read_line(&mut line)?;
        if n == 0 {
            break;
        }
        if let Some(resp) = handle_line(&line, runner, &mut shutdown) {
            let mut out = std::io::stdout();
            out.write_all(resp.as_bytes())?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
        if shutdown {
            break;
        }
    }
    Ok(())
}

/// Serve requests until EOF or `shutdown`.
#[cfg(test)]
pub fn serve_loop<R: Runner>(
    runner: &mut R,
    input: impl BufRead,
    mut output: impl Write,
) -> std::io::Result<()> {
    let mut shutdown = false;
    for line in input.lines() {
        let line = line?;
        if let Some(resp) = handle_line(&line, runner, &mut shutdown) {
            writeln!(output, "{resp}")?;
            output.flush()?;
        }
        if shutdown {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct EchoRunner;
    impl Runner for EchoRunner {
        fn run(&mut self, command: &str, args: &[String]) -> Result<String, String> {
            if command == "fail" {
                return Err("boom".into());
            }
            Ok(format!(
                "{{\"command\":\"{command}\",\"argc\":{}}}",
                args.len()
            ))
        }
    }

    #[test]
    fn shorthand_command_returns_structured_output() {
        let mut r = EchoRunner;
        let mut sd = false;
        let resp = handle_line(
            "{\"id\":7,\"command\":\"doctor\",\"args\":[\"--format\",\"json\"]}",
            &mut r,
            &mut sd,
        )
        .unwrap();
        let v = parse(&resp).unwrap();
        assert_eq!(v.get("id").unwrap().as_u64(), Some(7));
        let result = v.get("result").unwrap();
        assert_eq!(result.get("ok").unwrap().as_bool(), Some(true));
        assert_eq!(
            result.get("output").unwrap().get("argc").unwrap().as_u64(),
            Some(2)
        );
    }

    #[test]
    fn jsonrpc_errors_and_capabilities() {
        let mut r = EchoRunner;
        let mut sd = false;
        let resp = handle_line(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"bogus\"}",
            &mut r,
            &mut sd,
        )
        .unwrap();
        let v = parse(&resp).unwrap();
        assert_eq!(
            v.get("error").unwrap().get("code"),
            Some(&crate::jsonparse::Value::Num(-32601.0))
        );
        let cap = handle_line(
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"capabilities\"}",
            &mut r,
            &mut sd,
        )
        .unwrap();
        assert!(cap.contains("\"name\":\"mtkclient-rs\""));
        assert!(
            handle_line("not json", &mut r, &mut sd)
                .unwrap()
                .contains("-32700")
        );
    }

    #[test]
    fn mcp_initialize_tools_list_and_call() {
        let mut r = EchoRunner;
        let mut sd = false;
        let init = handle_line(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}",
            &mut r,
            &mut sd,
        )
        .unwrap();
        assert!(init.contains("protocolVersion"));
        assert!(init.contains("\"tools\":{}"));
        assert!(
            handle_line(
                "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
                &mut r,
                &mut sd
            )
            .is_none()
        );
        let list = handle_line(
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}",
            &mut r,
            &mut sd,
        )
        .unwrap();
        assert!(list.contains("\"name\":\"doctor\""));
        let call = handle_line(
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"doctor\",\"arguments\":{\"args\":[\"--format\",\"json\"]}}}",
            &mut r,
            &mut sd,
        )
        .unwrap();
        let v = parse(&call).unwrap();
        let content = v
            .get("result")
            .unwrap()
            .get("content")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(content[0].get("type").unwrap().as_str(), Some("text"));
        assert_eq!(
            v.get("result").unwrap().get("isError").unwrap().as_bool(),
            Some(false)
        );
        let failing = handle_line(
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"fail\",\"arguments\":{\"args\":[]}}}",
            &mut r,
            &mut sd,
        )
        .unwrap();
        assert!(failing.contains("\"isError\":true"));
        let _ = sd;
    }

    #[test]
    fn serve_loop_handles_multiple_lines_and_shutdown() {
        let input = "{\"id\":1,\"command\":\"ping\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"shutdown\"}\n{\"id\":3,\"command\":\"ping\"}\n";
        let mut out = Vec::new();
        let mut r = EchoRunner;
        serve_loop(&mut r, input.as_bytes(), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("\"ok\":true"));
    }
}
