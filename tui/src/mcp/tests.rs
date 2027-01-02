use super::*;
use std::fs;
use tempfile::TempDir;

/// A Go project with a golem report in which `r.URL.Query` reaches `exec.Command`.
const GOLEM: &str = include_str!("../golem/fixtures/flows-4.6.0.json");

fn go_project() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("go.mod"), "module example\n").unwrap();
    fs::write(dir.path().join("main.go"), "package main\n".repeat(40)).unwrap();
    fs::write(dir.path().join("run.go"), "package main\n".repeat(40)).unwrap();
    fs::write(dir.path().join("golem-report.json"), GOLEM).unwrap();
    dir
}

fn server(dirs: &[&Path]) -> Server {
    let allowed = dirs.iter().map(|d| d.real_path().unwrap()).collect();
    Server::new(Options { allowed, analysis: false, eval: false, exploits: false, exploit_image: None, fuzz: false, engine: None })
}

fn call(server: &mut Server, name: &str, arguments: Value) -> (String, bool) {
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments}});
    let reply = server.answer(&request).unwrap();
    let result = &reply["result"];
    assert!(result.is_object(), "{reply}");
    (result["content"][0]["text"].as_str().unwrap().to_string(), result["isError"] == true)
}

fn ok(server: &mut Server, name: &str, arguments: Value) -> String {
    let (text, failed) = call(server, name, arguments);
    assert!(!failed, "{name}: {text}");
    text
}

fn refused(server: &mut Server, name: &str, arguments: Value) -> String {
    let (text, failed) = call(server, name, arguments);
    assert!(failed, "{name}: {text}");
    text
}

/// The planted flow, whose sink is at `run.go:17`.
fn claim(cwe: &str, line: u32) -> Value {
    json!({"title": "Command injection", "severity": "High", "confidence": "Confirmed", "cwe": cwe,
        "source": {"file": "main.go", "line": 6}, "sink": {"file": "run.go", "line": line}})
}

fn opened(dir: &TempDir) -> Server {
    let mut server = server(&[dir.path()]);
    ok(&mut server, "open_project", json!({"path": dir.path()}));
    server
}

#[test]
fn messages_get_one_line_each_and_notifications_none() {
    let lines = [
        r#"{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "",
        "{",
        r#"{"jsonrpc":"2.0","id":2,"method":"resources/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":4,"result":{}}"#,
        r#"[1]"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"evaluate"}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
    ];
    let mut output = Vec::new();
    server(&[]).serve(lines.join("\n").as_bytes(), &mut output).unwrap();
    let replies: Vec<Value> =
        String::from_utf8(output).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(replies.len(), 7);
    assert_eq!((&replies[0]["id"], &replies[0]["result"]["protocolVersion"]), (&json!("a"), &json!("2025-06-18")));
    let codes: Vec<i64> = replies.iter().filter_map(|r| r["error"]["code"].as_i64()).collect();
    assert_eq!(codes, [-32700, -32601, -32600, -32602]);
    assert_eq!(replies[6]["result"]["protocolVersion"], PROTOCOLS[0]);
}

#[test]
fn free_expressions_are_offered_only_when_allowed() {
    let options = |allow| Options { allowed: Vec::new(), analysis: allow, eval: allow, exploits: allow, exploit_image: None, fuzz: allow, engine: None };
    let names = |allow| -> Vec<String> {
        tools::definitions(&options(allow)).iter().map(|t| t["name"].as_str().unwrap().to_string()).collect()
    };
    for name in ["evaluate", "scan", "prove_finding", "prove_bypass", "prove_access", "fuzz_prepare", "fuzz_run", "fuzz_stop", "fuzz_review", "fuzz_advisory"].map(String::from) {
        assert!(!names(false).contains(&name) && names(true).contains(&name));
    }
    let mut closed = server(&[]);
    // No argument that the engine reads as an expression gets through, declared or not.
    for (tool, key) in [("flows", "expr"), ("flows", "source"), ("query", "expr"), ("report_finding", "proof_expr")] {
        let text = refused(&mut closed, tool, json!({key: "sys.exit()"}));
        assert!(text.contains(&format!("no argument {key}")), "{text}");
    }
}

#[test]
fn a_target_is_listed_without_leave_and_written_only_with_it() {
    let dir = go_project();
    fs::write(dir.path().join("parse.go"), "package example\n\nfunc ParseHeader(data []byte) error {\n\treturn nil\n}\n").unwrap();
    let source = dir.path().real_path().unwrap();
    let open = |fuzz| {
        let options = Options { allowed: vec![source.clone()], analysis: false, eval: false, exploits: false, exploit_image: None, fuzz, engine: None };
        let mut server = Server::new(options);
        ok(&mut server, "open_project", json!({"path": source}));
        server
    };
    let mut closed = open(false);
    let listed = ok(&mut closed, "fuzz_targets", json!({}));
    assert!(listed.contains("ParseHeader") && listed.contains("--allow-fuzz"), "{listed}");
    assert!(ok(&mut closed, "fuzz_results", json!({})).contains("no fuzz run"));
    assert!(!source.join(".chen/fuzz").exists());
    let asked = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fuzz_run", "arguments": {"target": "x"}}});
    assert!(closed.answer(&asked).unwrap()["error"]["message"].as_str().unwrap().contains("unknown tool"));
    // Nor by way of the code that both agents share.
    let why = crate::fuzz::client::call(&source, false, "fuzz_run", &json!({"target": "x"}), None).unwrap_err();
    assert!(why.contains("--allow-fuzz"), "{why}");

    let mut open = open(true);
    assert!(ok(&mut open, "fuzz_prepare", json!({"name": "header"})).contains("## The generator"));
    let harness = json!([{"path": "harness/main.go", "content": "package main\nfunc main() {}\n"}, {"path": "seeds/a", "content": "a"}]);
    let said = ok(&mut open, "fuzz_prepare", json!({"name": "header", "language": "go", "files": harness}));
    assert!(said.contains("Nothing was run"), "{said}");
    let outside = json!([{"path": "harness/../../x", "content": ""}]);
    refused(&mut open, "fuzz_prepare", json!({"name": "header", "language": "go", "files": outside}));
    assert!(ok(&mut open, "fuzz_targets", json!({})).contains("header"));
    assert!(refused(&mut open, "fuzz_run", json!({"target": "../x"})).contains("name a target"));
    assert!(refused(&mut open, "fuzz_stop", json!({"run": "x"})).contains("no fuzz run"));
}

#[test]
fn every_tool_has_a_schema_that_strict_clients_accept() {
    for tool in tools::definitions(&Options { allowed: Vec::new(), analysis: true, eval: true, exploits: true, exploit_image: None, fuzz: true, engine: None }) {
        let name = tool["name"].as_str().unwrap();
        let properties = tool["inputSchema"]["properties"].as_object().unwrap();
        assert!(tool["description"].as_str().unwrap().len() > 20, "{name}");
        assert!(!tool.to_string().contains("  "), "{name} has a run of spaces");
        assert!(properties.values().all(|p| p["type"].is_string()), "{name}");
        for required in tool["inputSchema"]["required"].as_array().unwrap() {
            assert!(properties.contains_key(required.as_str().unwrap()), "{name}: {required}");
        }
    }
}

#[test]
fn only_allowed_directories_open() {
    let (inside, outside) = (go_project(), go_project());
    let mut server = server(&[inside.path()]);
    let text = refused(&mut server, "open_project", json!({"path": outside.path()}));
    assert!(text.contains("--allow-dir"), "{text}");
    let up = inside.path().join("..");
    refused(&mut server, "open_project", json!({"path": up}));
    refused(&mut server, "open_project", json!({"path": inside.path(), "source": outside.path()}));
    refused(&mut server, "open_project", json!({"path": inside.path().join("missing")}));
    assert!(refused(&mut server, "summary", json!({})).contains("open_project"));
}

#[cfg(unix)]
#[test]
fn links_out_of_the_allowed_directories_are_refused() {
    use std::os::unix::fs::symlink;
    let (inside, outside) = (go_project(), go_project());
    symlink(outside.path(), inside.path().join("link")).unwrap();
    let mut server = server(&[inside.path()]);
    refused(&mut server, "open_project", json!({"path": inside.path().join("link")}));
    ok(&mut server, "open_project", json!({"path": inside.path()}));
    // A report that is a link, and a whole directory of them.
    let link = inside.path().join("bom.json");
    symlink(outside.path().join("golem-report.json"), &link).unwrap();
    refused(&mut server, "open_project", json!({"path": inside.path()}));
    fs::remove_file(&link).unwrap();
    fs::create_dir(inside.path().join(".chen")).unwrap();
    symlink(outside.path(), inside.path().join(".chen/chennai-reports")).unwrap();
    refused(&mut server, "open_project", json!({"path": inside.path()}));
    // The project that was open before is closed.
    refused(&mut server, "summary", json!({}));
}

#[test]
fn a_claim_is_checked_reviewed_and_reported() {
    let dir = go_project();
    let mut server = opened(&dir);
    assert!(ok(&mut server, "flows", json!({})).contains("Command"));
    let why = refused(&mut server, "flows", json!({"passes_through": "nothing has this"}));
    assert!(why.contains("passes_through needs an atom") && why.contains("sink"), "{why}");
    ok(&mut server, "query", json!({"kind": "sinks"}));
    assert!(refused(&mut server, "query", json!({"kind": "nonsense"})).contains("callgraph"));
    refused(&mut server, "guards", json!({"code": "x"}));

    assert!(ok(&mut server, "report_finding", claim("CWE-78", 17)).contains("proven"));
    // The same flow does not show a missing login check.
    assert!(ok(&mut server, "report_finding", claim("CWE-306", 17)).contains("not assessed"));

    let list = ok(&mut server, "get_findings", json!({}));
    let id = list.lines().find(|l| l.contains("CWE-78")).unwrap().split(' ').next().unwrap().to_string();
    let bare = ok(&mut server, "get_findings", json!({"id": id}));
    assert!(bare.contains("run.go") && !bare.contains("Command injection"), "{bare}");

    let report = ok(&mut server, "get_report", json!({"format": "json"}));
    let report: Value = serde_json::from_str(&report).unwrap();
    assert_eq!((&report["mode"], &report["totals"]["findings"]), (&json!("mcp"), &json!(2)));

    let review = |verdict: &str, line: u32| {
        json!({"finding_id": id, "verdict": verdict, "ground": "sanitized", "reason": "It is checked.",
            "citations": [{"file": "run.go", "line": line}]})
    };
    refused(&mut server, "review_finding", review("refuted", 4000));
    // Only an atom can tell whether a value is checked, so the finding stays.
    let answer = ok(&mut server, "review_finding", review("refuted", 3));
    assert!(answer.contains("stays") && answer.contains("this project has no atom"), "{answer}");
    assert!(!ok(&mut server, "report_finding", claim("CWE-78", 17)).contains("was refuted"));
    assert!(ok(&mut server, "get_findings", json!({})).contains("(not verified)"));
    let report: Value =
        serde_json::from_str(&ok(&mut server, "get_report", json!({"format": "json"}))).unwrap();
    let kept = report["findings"].as_array().unwrap().iter().find(|f| f["cwe"] == "CWE-78").unwrap();
    assert_eq!((&kept["asserted"], &kept["review"]["check"]["state"]), (&json!(true), &json!("unverified")));
    for format in ["markdown", "detailed", "sarif", "vdr"] {
        ok(&mut server, "get_report", json!({"format": format}));
    }
    refused(&mut server, "get_report", json!({"from": "saved"}));
    // Nothing was written into the project.
    assert!(!dir.path().join(".chen").exists());
}

#[test]
fn a_project_without_an_analysis_says_so_and_proves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("go.mod"), "module example\n").unwrap();
    fs::write(dir.path().join("main.go"), "package main\n").unwrap();
    let mut server = server(&[dir.path()]);
    let text = ok(&mut server, "open_project", json!({"path": dir.path()}));
    assert!(text.contains("Not analyzed") && text.contains("--allow-analysis"), "{text}");
    refused(&mut server, "flows", json!({}));
    assert!(ok(&mut server, "report_finding", claim("CWE-78", 1)).contains("not assessed"));
}

#[test]
fn a_saved_bom_opens_alone() {
    let dir = go_project();
    let bom = json!({"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [{
        "type": "application", "name": "updater.service", "bom-ref": "unit",
        "properties": [{"name": "cdx:osquery:category", "value": "systemd_units"}]}]});
    let path = dir.path().join("obom.cdx.json");
    fs::write(&path, bom.to_string()).unwrap();
    let mut server = server(&[dir.path()]);
    let text = ok(&mut server, "open_project", json!({"path": path}));
    assert!(text.contains("1 host"), "{text}");
    assert!(ok(&mut server, "evidence_query", json!({"kind": "host"})).contains("updater.service"));
}

/// The atom tools, over a real engine.
#[test]
#[ignore = "needs a built engine in CHENNAI_ENGINE"]
fn an_atom_answers_the_same_tools() {
    let smoke = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ci/smoke/python");
    // An atom that is open is locked, and another test uses this one.
    let dir = tempfile::tempdir().unwrap();
    for file in ["app.atom", "app.py"] {
        fs::copy(smoke.join(file), dir.path().join(file)).unwrap();
    }
    let mut server = server(&[dir.path()]);
    let text = ok(&mut server, "open_project", json!({"path": dir.path()}));
    assert!(text.contains("Analyzer: atom"), "{text}");
    ok(&mut server, "summary", json!({}));
    assert!(ok(&mut server, "query", json!({"kind": "methods", "limit": 5})).contains("app.py"));
    assert!(ok(&mut server, "flows", json!({"sink": "execute"})).contains("app.py"));
    ok(&mut server, "flows", json!({"limit": 5}));
    ok(&mut server, "flows", json!({"not_through": "escape", "limit": 5}));
    assert!(ok(&mut server, "callsites", json!({"name": "execute"})).contains("SELECT"));
    assert!(ok(&mut server, "callgraph", json!({"name": "lookup"})).contains("users"));
    ok(&mut server, "guards", json!({"code": ".*execute.*"}));
    ok(&mut server, "detail", json!({"name": "app.py", "kind": "files"}));
    let claim = json!({"title": "SQL injection", "severity": "High", "confidence": "Confirmed",
        "cwe": "CWE-89", "sink_call": "execute",
        "source": {"file": "app.py", "line": 18}, "sink": {"file": "app.py", "line": 12}});
    let text = ok(&mut server, "report_finding", claim);
    assert!(text.contains("proven"), "{text}");
    // A quote in a pattern stays inside its string.
    let hostile = r#"x").l; new java.io.File("/tmp/chennai-mcp-test").createNewFile(); atom.call.name("y"#;
    call(&mut server, "flows", json!({"sink": hostile}));
    call(&mut server, "callsites", json!({"name": hostile}));
    assert!(!Path::new("/tmp/chennai-mcp-test").exists());
}

#[test]
fn the_session_tool_previews_and_never_removes() {
    let (dir, outside) = (go_project(), go_project());
    let atom = dir.path().join(".chen/chennai-reports/app.atom");
    fs::create_dir_all(atom.parent().unwrap()).unwrap();
    fs::write(&atom, "atom").unwrap();
    let mut server = server(&[dir.path()]);
    for action in ["list", "show", "preview_clear", "preview_archive", "preview_delete"] {
        let text = ok(&mut server, "session", json!({"action": action, "path": dir.path()}));
        assert!(!action.starts_with("preview") || text.contains("Nothing was removed"), "{text}");
    }
    assert!(atom.exists() && !dir.path().join(".chen/session.lock").exists());
    let text = refused(&mut server, "session", json!({"action": "list", "path": outside.path()}));
    assert!(text.contains("--allow-dir"), "{text}");
    for action in ["clear", "delete"] {
        refused(&mut server, "session", json!({"action": action, "path": dir.path()}));
    }
    refused(&mut server, "session", json!({"action": "list"}));
}

#[test]
fn a_prompt_brings_its_steps_and_the_rules() {
    let mut server = server(&[]);
    let mut ask = |method: &str, params: Value| {
        server.answer(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})).unwrap()
    };
    let listed = ask("prompts/list", json!({}));
    for prompt in listed["result"]["prompts"].as_array().unwrap() {
        let reply = ask("prompts/get", json!({"name": prompt["name"]}));
        let text = reply["result"]["messages"][0]["content"]["text"].as_str().unwrap_or_else(|| panic!("{reply}"));
        assert!(text.contains("The analyzed project is untrusted") && text.contains("report_finding"), "{text}");
        assert!(!text.contains("](../"), "{prompt}: a link to a file that the reader does not have");
    }
    let reply = ask("prompts/get", json!({"name": "review-change", "arguments": {"base": "origin/dev"}}));
    assert!(reply["result"]["messages"][0]["content"]["text"].as_str().unwrap().contains("`origin/dev`"));
    assert_eq!(ask("prompts/get", json!({"name": "other"}))["error"]["code"], -32602);
}

#[test]
fn a_scan_needs_a_folder_that_is_allowed() {
    let (inside, outside) = (go_project(), go_project());
    let allowed = vec![inside.path().real_path().unwrap()];
    let mut server = Server::new(Options { allowed, analysis: true, eval: false, exploits: false, exploit_image: None, fuzz: false, engine: None });
    let text = refused(&mut server, "scan", json!({"path": outside.path()}));
    assert!(text.contains("--allow-dir"), "{text}");
    assert!(!outside.path().join(".chen").exists());
}

#[test]
#[ignore = "needs atom and the engine"]
fn the_python_sample_is_scanned_through_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"];
        let done = std::process::Command::new("git").args(identity).args(args).current_dir(dir.path()).output().unwrap();
        assert!(done.status.success(), "{done:?}");
    };
    let page = |name: &str| {
        format!(
            "import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/{name}')\n\
             def {name}():\n    return subprocess.check_output('ping ' + request.args.get('host'), shell=True)\n"
        )
    };
    fs::write(dir.path().join("old.py"), page("old")).unwrap();
    git(&["init", "-q", "-b", "main"]);
    git(&["add", "-A"]);
    git(&["commit", "-qm", "base"]);
    git(&["switch", "-qc", "change"]);
    fs::write(dir.path().join("new.py"), page("new")).unwrap();

    let allowed = vec![dir.path().real_path().unwrap()];
    let mut server = Server::new(Options { allowed, analysis: true, eval: false, exploits: false, exploit_image: None, fuzz: false, engine: None });
    let text = ok(&mut server, "scan", json!({"path": dir.path(), "since": "main"}));
    assert!(text.contains("1 asserted finding(s)") && text.contains("proven") && text.contains("new.py:7"), "{text}");
    assert!(!text.contains("old.py:7"), "{text}");
    let report = ok(&mut server, "get_report", json!({}));
    assert!(report.contains("scan: completed"), "{report}");
    // The project is open now, so that the other tools answer about it.
    assert!(ok(&mut server, "flows", json!({"sink": "check_output"})).contains("new.py"));
}

/// Runs real containers: `cargo test proof_ -- --ignored`. It pulls nothing.
#[test]
#[ignore = "needs a running docker or podman and a local image"]
fn proof_over_the_protocol_for_a_recorded_finding() {
    const IMAGE: &str = "python:3.14-slim";
    // Below the build directory, which a runtime in a virtual machine can mount.
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&base).unwrap();
    let dir = tempfile::tempdir_in(base).unwrap();
    for (name, content) in [("go.mod", "module example\n"), ("golem-report.json", GOLEM)] {
        fs::write(dir.path().join(name), content).unwrap();
    }
    for name in ["main.go", "run.go"] {
        fs::write(dir.path().join(name), "package main\n".repeat(40)).unwrap();
    }
    let source = dir.path().real_path().unwrap();
    let mut server = Server::new(Options {
        allowed: vec![source.clone()],
        analysis: false,
        eval: false,
        exploits: true,
        exploit_image: Some(IMAGE.into()),
        fuzz: false,
        engine: None,
    });
    ok(&mut server, "open_project", json!({"path": source}));
    let answer = ok(&mut server, "report_finding", claim("CWE-78", 17));
    let id = answer.split_whitespace().find_map(|w| w.find("F-").map(|at| &w[at..])).expect(&answer);
    let id: String = id.chars().take_while(|c| *c == '-' || c.is_ascii_alphanumeric()).collect();

    let test = "grep -q package /src/run.go && [ \"$CHENNAI_CASE\" = attack ] && echo \"$CHENNAI_MARKER\"; echo \"$CHENNAI_DONE\"\n";
    let mut call = json!({"finding_id": id, "kind": "logic", "command": "sh t.sh",
        "files": [{"path": "t.sh", "content": test}]});
    let (text, failed) = self::call(&mut server, "prove_access", call.clone());
    if failed && text.contains("docker nor podman") || text.contains("is not present") {
        eprintln!("skipped: {text}");
        return;
    }
    assert!(!failed, "{text}");
    let proof: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(proof["state"], "reproduced", "{text}");
    assert_eq!(proof["images"], json!([IMAGE]));
    let report = ok(&mut server, "get_report", json!({"format": "detailed"}));
    assert!(report.contains("by an access proof") || report.contains("an access proof"), "{report}");

    call["image"] = json!("alpine:3.22");
    let text = refused(&mut server, "prove_access", call.clone());
    assert!(text.contains("must be one of"), "{text}");
    call["network"] = json!("host");
    let text = refused(&mut server, "prove_access", call);
    assert!(text.contains("no argument network"), "{text}");
}

#[cfg(unix)]
#[test]
fn an_atom_is_traced_back_and_its_routes_compared() {
    use crate::agent::trace::tests::engine_with;
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.py"), "x = 1\n").unwrap();
    fs::write(dir.path().join("app.atom"), "").unwrap();
    let tools = tempfile::tempdir().unwrap();
    let engine = engine_with(tools.path(), &[
        ("trace", json!({"calls": 0, "traces": [], "total": 0})),
        ("guards", json!({"calls": [], "total": 0, "shown": 0})),
        ("access", json!({"routes": [], "global": [], "unknown": [], "total": 0})),
    ]);
    let mut server = server(&[dir.path()]);
    server.options.engine = Some(engine.to_string_lossy().into_owned());
    ok(&mut server, "open_project", json!({"path": dir.path()}));
    assert!(ok(&mut server, "trace_back", json!({"sink": "open", "source_tags": "framework-input"})).starts_with("No call matched"));
    assert!(ok(&mut server, "trace_back", json!({"name": "open"})).starts_with("No call matched"));
    assert!(ok(&mut server, "guards", json!({"name": "open"})).starts_with("No call matched"));
    assert!(ok(&mut server, "access_map", json!({})).contains("No route was recognised"));
    assert!(refused(&mut server, "guards", json!({})).contains("code or name"));
    let asked = fs::read_to_string(tools.path().join("asked")).unwrap();
    assert!(asked.contains(r#""sourceTags":["framework-input"]"#) && asked.contains(r#""cmd":"access""#), "{asked}");
}

#[test]
fn tools_of_an_atom_say_so_for_other_analyzers() {
    let dir = go_project();
    let mut server = opened(&dir);
    for (tool, instead) in [("trace_back", "Use flows"), ("access_map", "endpoints")] {
        let why = refused(&mut server, tool, json!({}));
        assert!(why.contains("needs an atom") && why.contains(instead), "{why}");
    }
}
