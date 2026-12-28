//! A scan that `chennai lsp` started leaves nothing running when it ends before the scan does.
//! The analyzers of a scan run in process groups of their own.
#![cfg(unix)]

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[path = "common/program.rs"]
mod program;

fn runs(pid: &str) -> bool {
    Command::new("/bin/kill").args(["-0", pid]).output().is_ok_and(|o| o.status.success())
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn send(to: &mut impl Write, message: serde_json::Value) {
    let body = message.to_string();
    write!(to, "Content-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    to.flush().unwrap();
}

/// Start the server, have it scan with an analyzer that does not end, and end it as `how` says.
fn ends_all(how: &str) {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().canonicalize().unwrap();
    let project = home.join("project");
    std::fs::create_dir(&project).unwrap();
    std::fs::create_dir(home.join("temp")).unwrap();
    std::fs::write(project.join("app.py"), "print(1)\n").unwrap();
    let atom = home.join("atom");
    let script = "#!/bin/sh\ncase \"$*\" in *--version*) echo '4.0.0'; exit;; esac\nsleep 120 &\necho $! > \"$HOME/analyzer.pid\"\nwait\n";
    program::write(&atom, script);
    let mut server = Command::new(env!("CARGO_BIN_EXE_chennai"))
        .arg("lsp")
        .env("HOME", &home)
        .env("TMPDIR", home.join("temp"))
        .env("CHENNAI_STATE_KEY_FILE", home.join("state.key"))
        .env("PATH", "/usr/bin:/bin")
        .env("ATOM_CMD", &atom)
        .env("CHENNAI_ENGINE", &atom)
        .env("CDXGEN_CMD", "/usr/bin/false")
        .env("CHENNAI_SANDBOX", "off")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut said = server.stdout.take().unwrap();
    std::thread::spawn(move || said.read_to_end(&mut Vec::new()));
    let mut input = server.stdin.take().unwrap();
    let uri = format!("file://{}", project.display());
    let request = |id: u32, method: &str, params: serde_json::Value| {
        serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
    };
    let notification = |method: &str| serde_json::json!({"jsonrpc": "2.0", "method": method, "params": {}});
    send(&mut input, request(1, "initialize", serde_json::json!({"rootUri": uri, "capabilities": {}})));
    send(&mut input, notification("initialized"));
    let scan = serde_json::json!({"command": "chennai.scan", "arguments": [{"root": uri}]});
    send(&mut input, request(2, "workspace/executeCommand", scan));
    let pid = home.join("analyzer.pid");
    let read = || std::fs::read_to_string(&pid).ok().filter(|t| t.ends_with('\n'));
    until("the analyzer did not start", || read().is_some());
    let pid = read().unwrap().trim().to_string();
    match how {
        "shutdown" => {
            send(&mut input, request(3, "shutdown", serde_json::Value::Null));
            send(&mut input, notification("exit"));
        }
        "cancel" => send(&mut input, notification("window/workDoneProgress/cancel")),
        _ => drop(input),
    }
    until(&format!("the analyzer still runs after {how}"), || !runs(&pid));
    let _ = server.kill();
    let _ = server.wait();
}

#[test]
fn a_shutdown_ends_the_analyzer_of_a_scan() {
    ends_all("shutdown");
}

#[test]
fn a_cancelled_scan_ends_its_analyzer() {
    ends_all("cancel");
}

#[test]
fn a_closed_input_ends_the_analyzer_of_a_scan() {
    ends_all("end of input");
}
