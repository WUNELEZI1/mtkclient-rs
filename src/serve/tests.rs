//! Unit tests for the JSON-RPC/MCP serve layer.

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
fn batch_requests_and_unknown_notifications_are_handled() {
    let mut r = EchoRunner;
    let mut sd = false;
    let batch = handle_line(
        "[{\"id\":1,\"command\":\"ping\"},{\"id\":2,\"command\":\"echo\",\"args\":[\"a\"]}]",
        &mut r,
        &mut sd,
    )
    .unwrap();
    let v = parse(&batch).unwrap();
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert!(batch.contains("\"pong\":true"));
    assert!(batch.contains("\"argc\":1"));
    assert!(
        handle_line(
            "{\"jsonrpc\":\"2.0\",\"method\":\"unknown/notification\"}",
            &mut r,
            &mut sd
        )
        .is_none()
    );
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

#[test]
fn risky_command_requires_one_time_grant_bound_to_exact_arguments() {
    let mut r = EchoRunner;
    let mut sd = false;
    let mut call = |line: &str| handle_line(line, &mut r, &mut sd).unwrap();

    // 1. A risky command without a grant is refused with a nonce.
    let resp = call("{\"id\":1,\"command\":\"w\",\"args\":[\"boot_a\",\"a.img\"]}");
    let v = parse(&resp).unwrap();
    let res = v.get("result").unwrap();
    assert_eq!(
        res.get("authorization_required").unwrap().as_bool(),
        Some(true)
    );
    assert_eq!(res.get("ok").unwrap().as_bool(), Some(false));
    let nonce = res.get("nonce").unwrap().as_str().unwrap().to_string();
    assert_eq!(nonce.len(), 24);

    // 2. The same nonce with different arguments is rejected (and burned).
    let bad = call(&format!(
        "{{\"id\":2,\"command\":\"w\",\"args\":[\"boot_b\",\"b.img\"],\"grant\":\"{nonce}\"}}"
    ));
    assert!(bad.contains("authorization_required"), "{bad}");
    let ok = call(&format!(
        "{{\"id\":3,\"command\":\"w\",\"args\":[\"boot_a\",\"a.img\"],\"grant\":\"{nonce}\"}}"
    ));
    assert!(
        ok.contains("authorization_required"),
        "burned nonce reused: {ok}"
    );

    // 3. Fresh nonce + matching args succeeds, and cannot be replayed.
    let resp = call("{\"id\":4,\"command\":\"w\",\"args\":[\"boot_a\",\"a.img\"]}");
    let v = parse(&resp).unwrap();
    let nonce = v
        .get("result")
        .unwrap()
        .get("nonce")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let ok = call(&format!(
        "{{\"id\":5,\"command\":\"w\",\"args\":[\"boot_a\",\"a.img\"],\"grant\":\"{nonce}\"}}"
    ));
    let v = parse(&ok).unwrap();
    let res = v.get("result").unwrap();
    assert_eq!(res.get("ok").unwrap().as_bool(), Some(true), "{ok}");
    let replay = call(&format!(
        "{{\"id\":6,\"command\":\"w\",\"args\":[\"boot_a\",\"a.img\"],\"grant\":\"{nonce}\"}}"
    ));
    assert!(replay.contains("authorization_required"), "{replay}");

    // 4. Safe commands never need a grant.
    let safe = call("{\"id\":7,\"command\":\"doctor\",\"args\":[]}");
    let v = parse(&safe).unwrap();
    assert_eq!(
        v.get("result").unwrap().get("ok").unwrap().as_bool(),
        Some(true)
    );
}

#[test]
fn blanket_consent_runner_skips_the_challenge() {
    struct Consenting;
    impl Runner for Consenting {
        fn run(&mut self, _command: &str, _args: &[String]) -> Result<String, String> {
            Ok("{}".into())
        }
        fn blanket_consent(&self) -> bool {
            true
        }
    }
    let mut r = Consenting;
    let mut sd = false;
    let resp = handle_line(
        "{\"id\":1,\"command\":\"w\",\"args\":[\"boot_a\",\"x.img\"]}",
        &mut r,
        &mut sd,
    )
    .unwrap();
    assert!(resp.contains("\"ok\":true"), "{resp}");
}

#[test]
fn mcp_tools_call_challenges_and_accepts_grant() {
    let mut r = EchoRunner;
    let mut sd = false;
    let first = handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"w\",\"arguments\":{\"args\":[\"userdata\",\"img.bin\"]}}}",
        &mut r,
        &mut sd,
    )
    .unwrap();
    assert!(first.contains("authorization_required"), "{first}");
    let v = parse(&first).unwrap();
    let text = v
        .get("result")
        .unwrap()
        .get("content")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .get("text")
        .unwrap()
        .as_str()
        .unwrap();
    let inner = parse(text).unwrap();
    let nonce = inner.get("nonce").unwrap().as_str().unwrap();
    let second = handle_line(
        &format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"w\",\"arguments\":{{\"args\":[\"userdata\",\"img.bin\"],\"grant\":\"{nonce}\"}}}}}}"
        ),
        &mut r,
        &mut sd,
    )
    .unwrap();
    assert!(second.contains("\"isError\":false"), "{second}");
}
