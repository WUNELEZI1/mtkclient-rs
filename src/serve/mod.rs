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
pub mod grants;

use crate::jsonparse::{Value, parse};
#[cfg(test)]
use std::io::BufRead;
use std::io::Write;
use std::path::PathBuf;

/// Executes a single command and returns its output text.
pub trait Runner {
    fn run(&mut self, command: &str, args: &[String]) -> Result<String, String>;

    /// Whether the server was started with blanket write consent (`--yes`).
    /// Without it, every non-`safe` command needs a one-time grant nonce bound
    /// to the exact command + arguments (see `Grants`).
    fn blanket_consent(&self) -> bool {
        false
    }
}

fn requires_grant(command: &str) -> bool {
    match crate::cmd::spec::lookup(command) {
        Some(spec) => spec.risk != crate::cmd::spec::RiskTier::Safe,
        None => false,
    }
}

/// Outcome of the authorization check for one request.
enum Auth {
    Allowed,
    /// Nonce to hand back to the client (request rejected for now).
    Challenge(String),
    /// A grant was supplied but did not match (replayed/expired/other args).
    Invalid,
}

fn authorize<R: Runner>(runner: &R, command: &str, args: &[String], grant: Option<&str>) -> Auth {
    if !requires_grant(command) || runner.blanket_consent() {
        return Auth::Allowed;
    }
    grants::GRANTS.with(|g| {
        let mut g = g.borrow_mut();
        match grant {
            Some(n) => {
                if g.redeem(n, command, args) {
                    Auth::Allowed
                } else {
                    Auth::Invalid
                }
            }
            None => Auth::Challenge(g.issue(command, args)),
        }
    })
}

/// Runs commands in a child process (offline / simulation server mode).
pub struct ChildRunner {
    pub exe: PathBuf,
    /// Global flags inserted before the command (e.g. `--sim v5-clean`).
    pub global: Vec<String>,
    /// Server started with `--yes`: risky commands run without per-request grants.
    pub consent: bool,
}

impl Runner for ChildRunner {
    fn blanket_consent(&self) -> bool {
        self.consent
    }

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
    fn blanket_consent(&self) -> bool {
        self.cfg.assume_yes
    }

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
        let offline = crate::cmd::capabilities::OFFLINE.contains(&spec.name);
        let desc = format!(
            "[{} / {} / {}] {}",
            spec.group.token(),
            spec.risk.token(),
            if offline { "offline" } else { "device" },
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
    let grant = params
        .get("grant")
        .or_else(|| params.get("arguments").and_then(|a| a.get("grant")))
        .and_then(|v| v.as_str());
    match authorize(runner, name, &args, grant) {
        Auth::Allowed => {}
        auth => {
            let payload = auth_payload(name, auth);
            let content = format!(
                "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":true}}",
                crate::jsonparse::quote(&payload)
            );
            return jsonrpc_ok(id, &content);
        }
    }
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
    let grant = params.get("grant").and_then(|v| v.as_str());
    let auth = authorize(runner, command, &args, grant);
    if !matches!(auth, Auth::Allowed) {
        return jsonrpc_ok(id, &auth_payload(command, auth));
    }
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

fn auth_payload(command: &str, auth: Auth) -> String {
    match auth {
        Auth::Challenge(nonce) => format!(
            "{{\"ok\":false,\"authorization_required\":true,\"command\":{},\"nonce\":{},\"expires_in\":60,\"message\":\"re-send the same request with this nonce as \\\"grant\\\"\"}}",
            crate::jsonparse::quote(command),
            crate::jsonparse::quote(&nonce)
        ),
        Auth::Invalid => format!(
            "{{\"ok\":false,\"authorization_required\":true,\"command\":{},\"error\":\"invalid or expired grant\"}}",
            crate::jsonparse::quote(command)
        ),
        Auth::Allowed => "{\"ok\":true}".into(),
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
    // JSON-RPC batch: an array of request objects yields an array of responses.
    if let Value::Arr(items) = &v {
        if items.is_empty() {
            return Some(jsonrpc_err("null", -32600, "empty batch request"));
        }
        let mut responses = Vec::new();
        for item in items {
            let line = value_to_json(item);
            if let Some(resp) = handle_line(&line, runner, shutdown) {
                responses.push(resp);
            }
        }
        if responses.is_empty() {
            return None;
        }
        return Some(format!("[{}]", responses.join(",")));
    }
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
        other => {
            // JSON-RPC notifications (no id) never receive a response.
            if !has_id {
                return None;
            }
            Some(jsonrpc_err(
                &id,
                -32601,
                &format!("method not found: {other}"),
            ))
        }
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
mod tests;
