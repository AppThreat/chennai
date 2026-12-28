//! A client that speaks the protocol with the server over pipes, as an editor does.

use super::wire::{self, Incoming};
use super::{Options, serve, show};
use crate::agent::finding::{Finding, FindingSet, Severity};
use crate::agent::triage::{self, Decisions, Triage, TriageState};
use crate::findings::tests::finding;
use serde_json::{Value, json};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

mod faults;

const APP: &str = "import os\n\ndef run(name):\n    host = name\n    os.system(\"ping \" + host)  # é𝄞\n";

/// A project with a report of this user, as a scan leaves it.
fn project(severity: Severity) -> (tempfile::TempDir, Finding) {
    project_of(severity, "app.py")
}

fn project_of(severity: Severity, file: &str) -> (tempfile::TempDir, Finding) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(file);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, APP).unwrap();
    let steps = [(file, 4, "host = name"), (file, 5, "os.system")];
    let mut found = finding("Input reaches a *shell* [x](http://x)", (file, 5), severity, &steps);
    found.id = format!("F-{}", &found.fingerprint[3..19]);
    let mut set = FindingSet { findings: vec![found], ..Default::default() };
    triage::apply(&mut set, &[], dir.path().to_str());
    write_report(dir.path(), &set.findings);
    (dir, set.findings.remove(0))
}

/// A report about the files of `dir` as they are, with one finding along `steps`.
fn scanned(dir: &Path, files: &[(&str, &str)], steps: &[(&str, u32, &str)]) -> Finding {
    for (name, text) in files {
        std::fs::write(dir.join(name), text).unwrap();
    }
    let (file, line, _) = steps[steps.len() - 1];
    let mut found = finding("Input reaches a shell", (file, line), Severity::High, steps);
    found.id = format!("F-{}", &found.fingerprint[3..19]);
    let mut set = FindingSet { findings: vec![found], ..Default::default() };
    triage::apply(&mut set, &[], dir.to_str());
    write_report(dir, &set.findings);
    set.findings.remove(0)
}

fn report_path(root: &Path) -> PathBuf {
    crate::startup::default_reports_dir(root).join("report.json")
}

fn write_report(root: &Path, findings: &[Finding]) {
    let path = report_path(root);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let report = json!({"schema": "chennai.audit.v2", "tool": {"version": "x"}, "findings": findings});
    crate::agent::seal::write(&path, &report.to_string()).unwrap();
}

struct Client {
    input: std::io::PipeWriter,
    messages: mpsc::Receiver<Value>,
    server: Option<JoinHandle<i32>>,
    /// What has arrived and was not asked for yet.
    seen: Vec<Value>,
    id: u64,
    root: PathBuf,
}

/// Make `link` lead to the folder `target`: a junction on Windows, which needs no rights.
fn link_folder(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    {
        let made = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).args([link, target]).output().unwrap();
        assert!(made.status.success(), "{made:?}");
    }
}

/// Write the program that stands for chennai in a scan. It notes its arguments in `log`, and then
/// runs `sh` or `cmd`, whichever the system has.
fn fake_program(folder: &Path, log: &Path, sh: &str, cmd: &str) -> PathBuf {
    #[cfg(unix)]
    {
        let _ = cmd;
        let program = folder.join("chennai");
        crate::test_program::write(&program, format!("#!/bin/sh\necho \"$@\" >> '{}'\n{sh}\n", log.display()));
        program
    }
    #[cfg(windows)]
    {
        let _ = sh;
        let program = folder.join("chennai.cmd");
        let text = format!("@echo off\n>>\"{}\" echo %*\n{cmd}\n", log.display());
        std::fs::write(&program, text.replace('\n', "\r\n")).unwrap();
        program
    }
}

fn uri(path: &Path) -> String {
    wire::uri_of(&crate::shared::programs::RealPath::real_path(path).unwrap())
}

impl Client {
    fn start(root: &Path, program: &Path, capabilities: Value) -> (Client, Value) {
        let (their_input, input) = std::io::pipe().unwrap();
        let (output, their_output) = std::io::pipe().unwrap();
        let options = Options { program: program.to_path_buf(), every: Duration::from_millis(30) };
        let server = std::thread::spawn(move || serve(BufReader::new(their_input), their_output, options).unwrap());
        let (to, messages) = mpsc::channel();
        std::thread::spawn(move || {
            let mut output = BufReader::new(output);
            while let Some(Incoming::Message(message)) = wire::read(&mut output) {
                if to.send(message).is_err() {
                    break;
                }
            }
        });
        let mut client = Client { input, messages, server: Some(server), seen: Vec::new(), id: 0, root: root.to_path_buf() };
        let folder = uri(root);
        let reply = client.request(
            "initialize",
            json!({"rootUri": folder, "capabilities": capabilities,
                   "workspaceFolders": [{"uri": folder, "name": "p"}]}),
        );
        client.notify("initialized", json!({}));
        (client, reply)
    }

    fn send(&mut self, message: Value) {
        wire::write(&mut self.input, &message).unwrap();
    }

    fn notify(&mut self, method: &str, params: Value) {
        self.send(json!({"jsonrpc": "2.0", "method": method, "params": params}));
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        let id = self.id;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        self.wait(|m| m["id"] == id && m.get("method").is_none())
    }

    /// The first message that fits, of those that are there or arrive.
    fn wait(&mut self, fits: impl Fn(&Value) -> bool) -> Value {
        if let Some(at) = self.seen.iter().position(&fits) {
            return self.seen.remove(at);
        }
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let message = self.messages.recv_timeout(left).unwrap_or_else(|_| panic!("seen: {:#?}", self.seen));
            if fits(&message) {
                return message;
            }
            self.seen.push(message);
        }
    }

    fn file(&self, name: &str) -> String {
        format!("{}/{name}", uri(&self.root))
    }

    /// The next diagnostics of `app.py`.
    fn diagnostics(&mut self) -> Vec<Value> {
        let file = self.file("app.py");
        let message = self.wait(|m| m["method"] == "textDocument/publishDiagnostics" && m["params"]["uri"] == *file);
        message["params"]["diagnostics"].as_array().unwrap().clone()
    }

    fn open(&mut self, text: &str) {
        let uri = self.file("app.py");
        self.notify("textDocument/didOpen", json!({"textDocument": {"uri": uri, "version": 1, "text": text}}));
    }

    fn change(&mut self, text: &str, version: u32) {
        let uri = self.file("app.py");
        let params = json!({"textDocument": {"uri": uri, "version": version}, "contentChanges": [{"text": text}]});
        self.notify("textDocument/didChange", params);
    }

    fn actions(&mut self, line: u32) -> Vec<Value> {
        let uri = self.file("app.py");
        self.actions_of(&uri, line)
    }

    fn actions_of(&mut self, uri: &str, line: u32) -> Vec<Value> {
        let at = json!({"line": line, "character": 0});
        let params = json!({"textDocument": {"uri": uri}, "range": {"start": at, "end": at}, "context": {"diagnostics": []}});
        self.request("textDocument/codeAction", params)["result"].as_array().unwrap().clone()
    }

    fn run(&mut self, action: &Value) {
        let command = action["command"].clone();
        self.request("workspace/executeCommand", json!({"command": command["command"], "arguments": command["arguments"]}));
    }

    fn end(mut self) -> i32 {
        self.request("shutdown", Value::Null);
        self.notify("exit", Value::Null);
        self.server.take().unwrap().join().unwrap()
    }
}

fn titled<'a>(actions: &'a [Value], start: &str) -> &'a Value {
    actions.iter().find(|a| a["title"].as_str().unwrap().starts_with(start)).unwrap_or_else(|| panic!("{actions:#?}"))
}

fn none() -> &'static Path {
    Path::new("no-such-program")
}

#[test]
fn the_findings_of_the_report_are_shown_where_the_code_is() {
    let (dir, _) = project(Severity::High);
    let (mut client, reply) = Client::start(dir.path(), none(), json!({"textDocument": {"hover": {"contentFormat": ["markdown"]}}}));
    assert_eq!(reply["result"]["capabilities"]["positionEncoding"], "utf-16");
    let shown = client.diagnostics();
    assert_eq!(shown.len(), 1);
    assert_eq!((&shown[0]["severity"], &shown[0]["code"]), (&json!(1), &json!("CWE-78")));
    let line = APP.lines().nth(4).unwrap();
    let end = line.encode_utf16().count();
    assert_eq!(shown[0]["range"], json!({"start": {"line": 4, "character": 4}, "end": {"line": 4, "character": end}}));
    let related = shown[0]["relatedInformation"].as_array().unwrap();
    assert_eq!(related[0]["location"]["range"]["start"]["line"], 3);
    assert_eq!(related[1]["message"], "2. the dangerous call");

    let file = client.file("app.py");
    let hover = client.request("textDocument/hover", json!({"textDocument": {"uri": file}, "position": {"line": 4, "character": 8}}));
    let text = hover["result"]["contents"]["value"].as_str().unwrap();
    assert!(text.contains("**Why it is dangerous**") && text.contains("os.system(\"ping \" + host)"), "{text}");
    assert!(!text.contains("[x](http") && !text.contains("*shell*"), "{text}");

    // Text that the editor holds is what counts, also before it is saved.
    client.open(APP);
    client.diagnostics();
    client.change(&format!("# a\n# b\n{APP}"), 2);
    assert_eq!(client.diagnostics()[0]["range"]["start"]["line"], 6);
    client.change(&APP.replace("os.system(", "os.system(quote("), 3);
    assert_eq!(client.diagnostics(), Vec::<Value>::new());
    client.wait(|m| m["method"] == "window/logMessage" && m["params"]["message"].as_str().unwrap().contains("1 finding(s)"));
    assert_eq!(client.actions(4).len(), 1, "only the scan");
    client.change(APP, 4);
    assert_eq!(client.diagnostics()[0]["range"]["start"]["line"], 4);
    assert_eq!(client.end(), 0);
}

#[test]
fn utf_8_is_used_when_the_editor_offers_it() {
    let (dir, _) = project(Severity::Low);
    let (mut client, reply) = Client::start(dir.path(), none(), json!({"general": {"positionEncodings": ["utf-8", "utf-16"]}}));
    assert_eq!(reply["result"]["capabilities"]["positionEncoding"], "utf-8");
    let shown = client.diagnostics();
    assert_eq!(shown[0]["severity"], 3);
    assert_eq!(shown[0]["range"]["end"]["character"], APP.lines().nth(4).unwrap().len());
}

#[test]
fn decisions_are_recorded_and_taken_back_and_those_of_others_are_followed() {
    let (dir, found) = project(Severity::Medium);
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    assert_eq!(client.diagnostics().len(), 1);
    let kept = || Decisions::load(dir.path()).unwrap();
    let decided = |found: &Finding| {
        let mut all = vec![found.clone()];
        kept().show_in(&mut all);
        all[0].triage.clone()
    };

    let actions = client.actions(4);
    let dismissals = actions.iter().filter(|a| a["title"].as_str().unwrap().contains("Dismiss...")).count();
    assert_eq!(dismissals, show::REASONS.len());
    client.run(titled(&actions, "chennai: Dismiss... false positive"));
    assert_eq!(decided(&found).unwrap().reason.as_deref(), Some("false positive"));
    assert_eq!(client.diagnostics(), Vec::<Value>::new());
    let actions = client.actions(4);
    client.run(titled(&actions, "chennai: Take back the decision"));
    assert_eq!(decided(&found), None);
    assert_eq!(client.diagnostics().len(), 1);

    let actions = client.actions(4);
    client.run(titled(&actions, "chennai: Accept"));
    assert!(client.diagnostics()[0]["message"].as_str().unwrap().contains("accepted"));
    let actions = client.actions(4);
    client.run(titled(&actions, "chennai: Postpone for 30 days"));
    assert_eq!(client.diagnostics(), Vec::<Value>::new());
    let actions = client.actions(4);
    client.run(titled(&actions, "chennai: Take back the last decision"));
    assert_eq!(decided(&found).unwrap().state, TriageState::Accepted);
    assert_eq!(client.diagnostics().len(), 1);

    // Another chennai dismisses it, and then another scan reports nothing.
    let mut other = kept();
    other.decide(&found, Triage { state: TriageState::Dismissed, reason: Some("x".into()), until: None }).unwrap();
    other.save(dir.path()).unwrap();
    assert_eq!(client.diagnostics(), Vec::<Value>::new());
    other.clear(&found);
    other.save(dir.path()).unwrap();
    assert_eq!(client.diagnostics().len(), 1);
    write_report(dir.path(), &[]);
    assert_eq!(client.diagnostics(), Vec::<Value>::new());
}

#[test]
fn nothing_of_a_project_that_brings_its_own_report_or_links_is_read() {
    let (dir, _) = project(Severity::High);
    let report = report_path(dir.path());
    let text = std::fs::read_to_string(&report).unwrap();
    std::fs::write(&report, text + " ").unwrap();
    let warned = |client: &mut Client, words: &str| {
        client.wait(|m| m["method"] == "window/showMessage" && m["params"]["message"].as_str().unwrap().contains(words))
    };
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    warned(&mut client, "was not written by chennai");
    assert_eq!(client.actions(4).len(), 1, "only the scan");
    assert_eq!(client.end(), 0);

    // The `.chen` of a project leads to that of another, whose seals hold where it really is.
    let (other, _) = project(Severity::High);
    let hostile = tempfile::tempdir().unwrap();
    std::fs::write(hostile.path().join("app.py"), APP).unwrap();
    link_folder(&other.path().join(".chen"), &hostile.path().join(".chen"));
    let (mut client, _) = Client::start(hostile.path(), none(), json!({}));
    warned(&mut client, "symbolic link");
    assert_eq!(client.actions(4).len(), 1);
    assert_eq!(client.end(), 0);

    // A folder of the report that is a link out of the project is not read.
    let (dir, _) = project_of(Severity::High, "src/app.py");
    let outside = tempfile::tempdir().unwrap();
    std::fs::rename(dir.path().join("src/app.py"), outside.path().join("app.py")).unwrap();
    std::fs::remove_dir(dir.path().join("src")).unwrap();
    link_folder(outside.path(), &dir.path().join("src"));
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    client.wait(|m| m["params"]["message"].as_str().is_some_and(|t| t.contains("1 finding(s)")));
    assert!(!client.seen.iter().any(|m| m["method"] == "textDocument/publishDiagnostics"));
}

#[test]
fn what_the_protocol_does_not_allow_is_answered_and_survived() {
    let dir = tempfile::tempdir().unwrap();
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    assert_eq!(client.request("textDocument/definition", json!({}))["error"]["code"], -32601);
    use std::io::Write;
    client.input.write_all(b"Content-Length: 4\r\n\r\nnope").unwrap();
    client.wait(|m| m["method"] == "window/logMessage" && m["params"]["message"].as_str().unwrap().contains("not JSON"));
    let hover = json!({"textDocument": {"uri": "file:///etc/passwd"}, "position": {"line": 0, "character": 0}});
    assert_eq!(client.request("textDocument/hover", hover)["result"], Value::Null);
    let outside = json!({"textDocument": {"uri": client.file("../x")}, "range": {}, "context": {}});
    assert_eq!(client.request("textDocument/codeAction", outside)["result"], json!([]));
    let forged = json!({"command": "chennai.accept", "arguments": [{"root": "file:///", "finding": "v1:x"}]});
    assert_eq!(client.request("workspace/executeCommand", forged)["result"], Value::Null);
    assert!(!dir.path().join(".chen").exists(), "opening a folder writes nothing");
    // The editor goes away without a word.
    drop(client.input);
    assert_eq!(client.server.take().unwrap().join().unwrap(), 1);
}

#[test]
fn a_scan_runs_when_it_is_asked_for_and_can_be_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let tools = tempfile::tempdir().unwrap();
    let log = tools.path().join("log");
    let program = fake_program(
        tools.path(),
        &log,
        "echo noise; echo 'Error: no analyzer' >&2; exit 2",
        "echo noise\n>&2 echo Error: no analyzer\nexit /b 2",
    );
    let (mut client, _) = Client::start(dir.path(), &program, json!({"window": {"workDoneProgress": true}}));
    assert!(!log.exists(), "opening runs nothing");
    let scan = |client: &mut Client| {
        let actions = client.actions(0);
        client.run(titled(&actions, "chennai: Scan again"));
        let created = client.wait(|m| m["method"] == "window/workDoneProgress/create");
        client.send(json!({"jsonrpc": "2.0", "id": created["id"], "result": null}));
    };
    scan(&mut client);
    let failed = client.wait(|m| m["method"] == "window/showMessage" && m["params"]["type"] == 1);
    assert_eq!(failed["params"]["message"], "chennai: Error: no analyzer");
    let ran = std::fs::read_to_string(&log).unwrap();
    assert!(ran.starts_with("--sandbox ") && ran.contains(" scan "), "{ran}");

    fake_program(tools.path(), &log, "exec sleep 30", "ping -n 31 127.0.0.1 >nul");
    scan(&mut client);
    client.wait(|m| m["method"] == "$/progress" && m["params"]["value"]["kind"] == "begin");
    let started = Instant::now();
    let token = client.seen.len();
    client.notify("window/workDoneProgress/cancel", json!({"token": token}));
    client.wait(|m| m["method"] == "window/showMessage" && m["params"]["message"].as_str().unwrap().contains("stopped"));
    scan(&mut client);
    assert_eq!(client.end(), 0, "a scan is ended with the server");
    assert!(started.elapsed() < Duration::from_secs(20));
}

/// The same file as `uri` names, written as another editor would.
fn respelled(uri: &str) -> String {
    let uri = uri.replace("app.py", "app%2Epy");
    // A drive letter of Windows in the other case.
    match uri.strip_prefix("file:///").and_then(|rest| rest.split_once("%3A")) {
        Some((drive, rest)) if drive.len() == 1 => format!("file:///{}%3a{rest}", drive.to_ascii_lowercase()),
        _ => uri,
    }
}

#[test]
fn a_document_is_known_however_its_uri_is_written() {
    let (dir, _) = project(Severity::High);
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    client.diagnostics();
    let other = respelled(&client.file("app.py"));
    let text = format!("# one\n{APP}");
    client.notify("textDocument/didOpen", json!({"textDocument": {"uri": other, "version": 1, "text": text}}));
    let moved = client.wait(|m| m["params"]["uri"] == *other);
    assert_eq!(moved["params"]["diagnostics"][0]["range"]["start"]["line"], 5);
    assert_eq!(client.diagnostics(), Vec::<Value>::new(), "the other spelling has none any more");
    assert!(!client.actions_of(&other, 5).is_empty());
}

fn asking() -> Value {
    json!({"window": {"showMessage": {"messageActionItem": {}}}})
}

impl Client {
    /// Choose "Dismiss..." and return the question that the server asks.
    fn dismiss(&mut self) -> Value {
        let actions = self.actions(4);
        let dismissals: Vec<&Value> =
            actions.iter().filter(|a| a["title"].as_str().unwrap().contains("Dismiss")).collect();
        assert_eq!(dismissals.len(), 1, "{actions:#?}");
        self.run(dismissals[0]);
        self.wait(|m| m["method"] == "window/showMessageRequest")
    }

    fn reply(&mut self, question: &Value, answer: Value) {
        let mut message = json!({"jsonrpc": "2.0", "id": question["id"]});
        for (key, value) in answer.as_object().unwrap() {
            message[key] = value.clone();
        }
        self.send(message);
        // The answer has been taken when a later request is answered.
        self.actions(0);
    }
}

fn reason_kept(root: &Path, found: &Finding) -> Option<String> {
    let mut all = vec![found.clone()];
    Decisions::load(root).unwrap().show_in(&mut all);
    all.remove(0).triage.and_then(|t| t.reason)
}

#[test]
fn the_reason_of_a_dismissal_is_asked_for_and_only_a_known_answer_counts() {
    let (dir, found) = project(Severity::High);
    let (mut client, _) = Client::start(dir.path(), none(), asking());
    client.diagnostics();
    let question = client.dismiss();
    assert_eq!(question["params"]["actions"].as_array().unwrap().len(), show::REASONS.len());
    assert!(question["params"]["message"].as_str().unwrap().contains("app.py:5"));
    for answer in [json!({"result": null}), json!({"result": {"title": "because"}}), json!({"result": 7})] {
        let question = client.dismiss();
        client.reply(&question, answer);
        assert_eq!(reason_kept(dir.path(), &found), None);
    }
    // The first question is answered after the others, and after a scan that reports nothing.
    write_report(dir.path(), &[]);
    client.diagnostics();
    client.reply(&question, json!({"result": {"title": show::REASONS[1]}}));
    assert_eq!(reason_kept(dir.path(), &found).as_deref(), Some(show::REASONS[1]));
    client.wait(|m| m["params"]["message"].as_str().is_some_and(|t| t.contains("no longer reports that code")));
    // An answer to what was not asked, or a second one, records nothing.
    Decisions::load(dir.path()).map(|mut d| { d.clear(&found); d.save(dir.path()).unwrap() }).unwrap();
    client.reply(&question, json!({"result": {"title": show::REASONS[0]}}));
    assert_eq!(reason_kept(dir.path(), &found), None);
}

#[test]
fn a_client_that_fails_to_ask_is_given_the_reasons_as_actions() {
    let (dir, found) = project(Severity::High);
    let (mut client, _) = Client::start(dir.path(), none(), asking());
    client.diagnostics();
    let question = client.dismiss();
    client.reply(&question, json!({"error": {"code": -32601, "message": "unknown method"}}));
    assert_eq!(reason_kept(dir.path(), &found), None);
    let actions = client.actions(4);
    let dismissals = actions.iter().filter(|a| a["title"].as_str().unwrap().contains("Dismiss...")).count();
    assert_eq!(dismissals, show::REASONS.len());
    client.run(titled(&actions, "chennai: Dismiss... test or example code"));
    assert_eq!(reason_kept(dir.path(), &found).as_deref(), Some("test or example code"));
}
