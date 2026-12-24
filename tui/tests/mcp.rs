//! `chennai mcp` as a client sees it: a child process that speaks JSON lines.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

#[test]
fn a_client_can_open_a_project_and_read_its_flows() {
    let dir = tempfile::tempdir().unwrap();
    let report = include_str!("../src/golem/fixtures/flows-4.6.0.json");
    std::fs::write(dir.path().join("go.mod"), "module example\n").unwrap();
    std::fs::write(dir.path().join("golem-report.json"), report).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_chennai"))
        .arg("mcp")
        .current_dir(dir.path())
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("OPENAI_API_KEY")
        .env_remove("CHENNAI_SANDBOX")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut ask = |method: &str, params: Value| -> Value {
        let request = json!({"jsonrpc": "2.0", "id": method, "method": method, "params": params});
        writeln!(input, "{request}").unwrap();
        let reply: Value = serde_json::from_str(&output.next().unwrap().unwrap()).unwrap();
        assert_eq!(reply["id"], method);
        reply["result"].clone()
    };
    let hello = ask("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}}));
    assert_eq!(hello["serverInfo"]["name"], "chennai");
    assert!(ask("tools/list", json!({}))["tools"].as_array().unwrap().len() > 10);
    let opened = ask("tools/call", json!({"name": "open_project"}));
    assert_eq!(opened["isError"], false, "{opened}");
    let flows = ask("tools/call", json!({"name": "flows", "arguments": {}}));
    assert!(flows["content"][0]["text"].as_str().unwrap().contains("Command"), "{flows}");
    let outside = ask("tools/call", json!({"name": "open_project", "arguments": {"path": "/"}}));
    assert_eq!(outside["isError"], true);
    // The server ends with its input.
    drop(input);
    assert!(child.wait().unwrap().success());
}

#[test]
fn an_analysis_with_gaps_says_so_when_it_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    let mut report: Value = serde_json::from_str(include_str!("../src/golem/fixtures/flows-4.6.0.json")).unwrap();
    report["diagnostics"] = json!([{"kind": "load", "message": "err: go command required, not found"}]);
    std::fs::write(dir.path().join("go.mod"), "module example\n").unwrap();
    std::fs::write(dir.path().join("golem-report.json"), report.to_string()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_chennai"))
        .arg("mcp")
        .current_dir(dir.path())
        .env_remove("CHENNAI_SANDBOX")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "open_project"}});
    writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let reply: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("Incomplete, golem: err: go command required"), "{text}");
    assert!(child.wait().unwrap().success());
}
