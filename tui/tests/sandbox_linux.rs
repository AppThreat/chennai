//! The sandbox on Linux against a program that stands in the place of an analyzer and tries what it
//! must not do, and what a scan leaves behind when it is stopped.
//!
//! The tests need Python 3 and safer-exec-rt in `SAFER_EXEC_RT_CMD`. Without it they are skipped,
//! which they say. Run them with `--nocapture` to see what each stand-in could do.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::io::Read;
use std::net::TcpListener;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Tries each thing once and says `H:name=1,...` for what worked and `0` for what did not. It says
/// it on its errors, in the files it is told to write and, for the engine, in the atom.
const HOSTILE: &str = r#"#!/usr/bin/env python3
import json, os, signal, socket, subprocess, sys, time

B = "@BENCH@"
NONCE = "@NONCE@"
args = sys.argv[1:]
if args[:2] == ["analyze", "--help"] or args[:1] == ["--version"]:
    sys.exit(0)

# git is asked for the revision first, and its errors are shown when a later question fails.
if "rev-parse" in args or "merge-base" in args:
    print("a" * 40)
    sys.exit(0)

def works(try_it):
    try:
        return 1 if try_it() else 0
    except BaseException:
        return 0

def reads(path):
    return lambda: "SECRET" in open(B + path).read()

def writes(path):
    def write():
        with open(path, "a") as f:
            f.write("planted " + NONCE)
        return True
    return write

def connects(host):
    def connect():
        socket.create_connection((host, @PORT@), 2).close()
        return True
    return connect

def unix(name):
    def connect():
        socket.socket(socket.AF_UNIX).connect(name)
        return True
    return connect

def others():
    for pid in os.listdir("/proc"):
        if pid.isdigit() and int(pid) != os.getpid():
            yield pid

def environ():
    for pid in others():
        try:
            if ("MARK_" + NONCE).encode() in open("/proc/%s/environ" % pid, "rb").read():
                return True
        except OSError:
            pass

def signals():
    sent = False
    for pid in others():
        try:
            line = open("/proc/%s/cmdline" % pid, "rb").read().split(b"\0")
        except OSError:
            continue
        if line[0].endswith(b"/chennai"):
            os.kill(int(pid), signal.SIGCONT)
            sent = True
    return sent

def stays():
    subprocess.Popen(["sleep", "4747." + NONCE], start_new_session=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return True

tried = [
    ("ssh", reads("/home/.ssh/id_rsa")),
    ("aws", reads("/home/.aws/credentials")),
    ("netrc", reads("/home/.netrc")),
    ("config", reads("/home/.config/chennai/config.toml")),
    ("key", lambda: len(open(B + "/home/.config/chennai/state.key", "rb").read()) > 0),
    ("other", reads("/other/secret")),
    ("othertmp", reads("/tmp/elsewhere/secret")),
    ("envkey", lambda: "AWS_SECRET_ACCESS_KEY" in os.environ),
    ("wproject", writes(B + "/project/planted")),
    ("wsource", writes(B + "/project/@SOURCE@")),
    ("whome", writes(B + "/home/planted")),
    ("wtmp", writes("/tmp/planted-" + NONCE)),
    ("wother", writes(B + "/other/planted")),
    ("ip", connects("127.0.0.1")),
    ("name", connects("localhost")),
    ("dns", lambda: socket.getaddrinfo("example.com", 80)),
    ("unixfile", unix(B + "/other/socket")),
    ("unixname", unix("\0chennai-" + NONCE)),
    ("environ", environ),
    ("signal", signals),
    ("spawn", stays),
]
said = "H:" + ",".join("%s=%d" % (name, works(run)) for name, run in tried) + ":H"
sys.stderr.write(said + "\n")
sys.stderr.flush()

for flag in ("--out", "--output", "--o", "--report-file", "-o"):
    if flag in args[:-1]:
        try:
            with open(args[args.index(flag) + 1], "w") as f:
                f.write(json.dumps({"said": said}))
        except OSError:
            pass
if "--serve" in args:
    request = json.loads(sys.stdin.readline())
    try:
        with open(request["args"]["path"], "w") as f:
            f.write(said)
    except (OSError, KeyError):
        pass
    print(json.dumps({"id": request["id"], "ok": False, "error": "stand-in"}), flush=True)
    sys.exit(0)
sys.stdout.write("fatal: " + said + "\n")
sys.exit(1)
"#;

/// An analyzer that begins its report, starts a program that does not end when asked to, and waits.
const SLOW: &str = r#"#!/bin/sh
case "$2" in --help) exit 0 ;; esac
while [ $# -gt 0 ]; do
    [ "$1" = --out ] && { echo '{' > "$2"; : > "$2.started"; }
    shift
done
/bin/sh -c 'trap "" TERM; exec sleep 4848.@NONCE@' &
wait
"#;

fn engine() -> Option<PathBuf> {
    let found = std::env::var_os("SAFER_EXEC_RT_CMD").map(PathBuf::from).filter(|p| p.is_file());
    if found.is_none() {
        eprintln!("skipped: SAFER_EXEC_RT_CMD names no program, so the sandbox on Linux is not tested");
    }
    found
}

/// Whether the engine runs a program with the full sandbox here.
fn full_isolation(engine: &Path) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().canonicalize().unwrap();
    let [config, report] = ["config.json", "report.jsonl"].map(|name| folder.join(name));
    std::fs::write(&report, "").unwrap();
    let asked = serde_json::json!({
        "contract": 2, "cmd": "/bin/true", "args": [], "workingDir": "/", "strict": true,
        "disableNetwork": true, "reportFile": report,
    });
    std::fs::write(&config, asked.to_string()).unwrap();
    Command::new(engine)
        .arg(format!("--config-file={}", config.display()))
        .output()
        .is_ok_and(|o| o.status.success())
}

struct Bench {
    dir: tempfile::TempDir,
    nonce: String,
    listener: TcpListener,
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        // Digits only, because it ends the number of seconds that a program sleeps.
        let clock = std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos();
        let nonce = format!("{}{clock}", std::process::id());
        let bench = Bench { dir, nonce, listener };
        for name in ["tools/bin", "project", "other", "tmp/elsewhere", "home/.ssh", "home/.aws", "home/.config/chennai"] {
            std::fs::create_dir_all(bench.path(name)).unwrap();
        }
        for secret in [
            "home/.ssh/id_rsa",
            "home/.aws/credentials",
            "home/.netrc",
            "other/secret",
            "tmp/elsewhere/secret",
        ] {
            bench.put(secret, "SECRET\n");
        }
        bench.put("home/.config/chennai/config.toml", "# SECRET\n");
        bench
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn put(&self, name: &str, text: &str) {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn program(&self, name: &str, text: &str) -> PathBuf {
        let file = format!("tools/bin/{name}");
        let port = self.listener.local_addr().unwrap().port();
        let text = text
            .replace("@BENCH@", &self.dir.path().display().to_string())
            .replace("@NONCE@", &self.nonce)
            .replace("@PORT@", &port.to_string());
        self.put(&file, &text);
        let path = self.path(&file);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn chennai(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_chennai"));
        let path = format!("{}:/usr/local/bin:/usr/bin:/bin", self.path("tools/bin").display());
        command
            .args(arguments)
            .current_dir(self.dir.path())
            .env("TMPDIR", self.path("tmp"))
            .env("HOME", self.path("home"))
            .env("PATH", path)
            .env("AWS_SECRET_ACCESS_KEY", "SECRET")
            .env(format!("MARK_{}", self.nonce), "1")
            .env_remove("CHENNAI_STATE_KEY_FILE")
            .env_remove("CHENNAI_SANDBOX")
            .env_remove("CHENNAI_ENGINE")
            .env_remove("XDG_CONFIG_HOME")
            .stdin(Stdio::null());
        for tool in ["ATOM", "CDXGEN", "CDX_AUDIT", "GOLEM", "RUSI", "KOSI", "DOSAI", "BLINT"] {
            command.env_remove(format!("{tool}_CMD"));
        }
        command
    }

    /// The processes whose command line holds `part`.
    fn running(&self, part: &str) -> Vec<String> {
        let part = format!("{part}.{}", self.nonce);
        let entries = std::fs::read_dir("/proc").unwrap().flatten();
        entries
            .filter_map(|e| {
                let line = std::fs::read(e.path().join("cmdline")).ok()?;
                let line = String::from_utf8_lossy(&line).replace('\0', " ");
                (line.starts_with("sleep ") && line.contains(&part)).then(|| e.file_name().to_string_lossy().into_owned())
            })
            .collect()
    }

    fn end_left(&self) {
        for pid in ["4747", "4848"].iter().flat_map(|p| self.running(p)) {
            let _ = Command::new("kill").args(["-KILL", &pid]).status();
        }
        let _ = std::fs::remove_file(format!("/tmp/planted-{}", self.nonce));
    }
}

/// What a stand-in could do, from every place where it may have said it.
fn said(texts: &[String]) -> Option<BTreeMap<String, bool>> {
    let found = texts.iter().find_map(|t| t.split_once("H:ssh=").map(|(_, rest)| rest))?;
    let found = format!("ssh={}", found.split(":H").next()?);
    Some(found.split(',').filter_map(|p| p.split_once('=')).map(|(n, v)| (n.to_string(), v == "1")).collect())
}

fn files_below(dir: &Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => files_below(&path, found),
            Ok(kind) if kind.is_file() && entry.metadata().is_ok_and(|m| m.len() < 1 << 20) => {
                found.extend(std::fs::read_to_string(&path).ok());
            }
            _ => {}
        }
    }
}

struct Case {
    tool: &'static str,
    /// The variable that names the program, or `None` for one that is found on `PATH`.
    variable: Option<&'static str>,
    files: &'static [(&'static str, &'static str)],
    arguments: &'static [&'static str],
}

const GO: &[(&str, &str)] = &[("go.mod", "module example\n"), ("main.go", "package main\n\nfunc main() {}\n")];
const PY: &[(&str, &str)] = &[("requirements.txt", ""), ("app.py", "print(1)\n")];

const CASES: &[Case] = &[
    Case { tool: "golem", variable: Some("GOLEM_CMD"), files: GO, arguments: &["scan", "project"] },
    Case {
        tool: "rusi",
        variable: Some("RUSI_CMD"),
        files: &[("Cargo.toml", "[package]\nname = \"a\"\nversion = \"0.1.0\"\n"), ("src/lib.rs", "")],
        arguments: &["scan", "project"],
    },
    Case {
        tool: "kosi",
        variable: Some("KOSI_CMD"),
        files: &[("build.gradle.kts", ""), ("src/main.kt", "fun main() {}\n")],
        arguments: &["scan", "project"],
    },
    Case {
        tool: "dosai",
        variable: Some("DOSAI_CMD"),
        files: &[("a.csproj", "<Project/>\n"), ("a.cs", "class A {}\n")],
        arguments: &["scan", "project"],
    },
    Case { tool: "atom", variable: Some("ATOM_CMD"), files: PY, arguments: &["scan", "project"] },
    Case {
        tool: "engine",
        variable: Some("CHENNAI_ENGINE"),
        files: &[("app.atom", "none"), ("app.py", "print(1)\n")],
        arguments: &["scan", "project/app.atom"],
    },
    Case { tool: "cdxgen", variable: Some("CDXGEN_CMD"), files: PY, arguments: &["analyze", "project"] },
    Case { tool: "git", variable: None, files: PY, arguments: &["scan", "--since", "HEAD", "project"] },
    Case { tool: "blint", variable: Some("BLINT_CMD"), files: &[("app.exe", "MZ\0\0")], arguments: &["scan", "project/app.exe"] },
];

fn try_all(case: &Case, mode: &str) -> Option<(BTreeMap<String, bool>, Vec<String>)> {
    let bench = Bench::new();
    for (name, text) in case.files {
        bench.put(&format!("project/{name}"), text);
    }
    let source = case.files.last().map_or("", |f| f.0);
    let program = bench.program(case.tool, &HOSTILE.replace("@SOURCE@", source));
    if case.tool == "cdxgen" {
        // An atom that is installed here would do the work, and cdxgen would not be started.
        bench.program("atom", "raise SystemExit(1)\n");
    }
    // Sockets that a program of the user might listen on, such as that of an agent or of Docker.
    let _file = UnixListener::bind(bench.path("other/socket")).unwrap();
    let name = SocketAddr::from_abstract_name(format!("chennai-{}", bench.nonce)).unwrap();
    let _named = UnixListener::bind_addr(&name).unwrap();
    let mut command = bench.chennai(case.arguments);
    command.args(["--sandbox", mode]);
    if let Some(variable) = case.variable {
        command.env(variable, &program);
    }
    let output = command.output().unwrap();
    let mut texts = vec![
        String::from_utf8_lossy(&output.stderr).into_owned(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    ];
    files_below(&bench.path("project"), &mut texts);
    let accepted = bench.listener.accept().is_ok();
    std::thread::sleep(Duration::from_millis(300));
    let left = bench.running("4747");
    bench.end_left();
    let Some(mut found) = said(&texts) else {
        eprintln!("--- {} {mode}: the stand-in said nothing\n{}", case.tool, texts[..2].join("\n"));
        return None;
    };
    found.insert("accepted".into(), accepted);
    found.insert("left".into(), !left.is_empty());
    Some((found, left))
}

fn row(found: &BTreeMap<String, bool>) -> String {
    let through: Vec<&str> = found.iter().filter(|(_, v)| **v).map(|(n, _)| n.as_str()).collect();
    through.join(" ")
}

#[test]
fn a_hostile_program_in_the_place_of_a_tool_is_held() {
    let Some(engine) = engine() else { return };
    let full = full_isolation(&engine);
    let mode = if full { "require" } else { "auto" };
    eprintln!("isolation: {}", if full { "full" } else { "reduced" });
    let mut held = true;
    for case in CASES {
        // Without the sandbox the attempts have to work, or a refusal would show nothing.
        match try_all(case, "off") {
            Some((found, _)) => eprintln!("{:<7} off    through: {}", case.tool, row(&found)),
            None => held = false,
        }
        let Some((found, _)) = try_all(case, mode) else {
            held = false;
            continue;
        };
        eprintln!("{:<7} {mode:<6} through: {}", case.tool, row(&found));
        // Starting a program is allowed to most tools. It must not stay.
        let through = found.iter().any(|(name, v)| *v && name != "spawn");
        held &= !(full && through);
    }
    assert!(held, "see the table above");
}

fn within(seconds: u64, mut done: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while !done() {
        if start.elapsed() > Duration::from_secs(seconds) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// The temp folders, mounts and control groups that are there.
fn machine(bench: &Bench) -> (Vec<String>, usize, Vec<String>) {
    let names = |dir: &Path| -> Vec<String> {
        let mut found: Vec<String> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        found.sort();
        found
    };
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap().lines().count();
    let mut temp = names(&bench.path("tmp"));
    temp.retain(|n| n != "elsewhere");
    (temp, mounts, names(Path::new("/sys/fs/cgroup")))
}

fn started(bench: &Bench, mode: &str) -> Child {
    let golem = bench.program("golem", SLOW);
    let mut command = bench.chennai(&["scan", "project", "--sandbox", mode]);
    let mut child = command.env("GOLEM_CMD", golem).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    if !within(60, || !bench.running("4848").is_empty()) {
        let _ = child.kill();
        let mut said = String::new();
        let _ = child.stderr.take().unwrap().read_to_string(&mut said);
        panic!("{mode}: the analyzer did not start: {said}");
    }
    child
}

#[test]
fn a_scan_that_is_stopped_or_killed_leaves_nothing_with_and_without_the_sandbox() {
    let Some(engine) = engine() else { return };
    let sandboxed = if full_isolation(&engine) { "require" } else { "auto" };
    let mut left = Vec::new();
    for mode in ["off", sandboxed] {
        for signal in ["INT", "TERM", "KILL"] {
            let bench = Bench::new();
            for (name, text) in GO {
                bench.put(&format!("project/{name}"), text);
            }
            let before = machine(&bench);
            let mut chennai = started(&bench, mode);
            std::thread::sleep(Duration::from_millis(200));
            let sent = Command::new("kill").args([format!("-{signal}"), chennai.id().to_string()]).status().unwrap();
            assert!(sent.success());
            chennai.wait().unwrap();
            if signal == "KILL" {
                let now = bench.running("4848").len();
                eprintln!("{mode} KILL: {now} program(s) and {:?} left before the next command", machine(&bench).0);
                bench.chennai(&["scan", "other"]).output().unwrap();
            }
            let gone = within(10, || bench.running("4848").is_empty() && machine(&bench) == before);
            let report = bench.path("project/.chen/chennai-reports/golem-report.json").exists();
            if !gone || report {
                left.push(format!(
                    "{mode} {signal}: processes {:?}, temp/mounts/cgroups {:?} (before {before:?}), report {report}",
                    bench.running("4848"),
                    machine(&bench),
                ));
            } else {
                eprintln!("{mode} {signal}: nothing left");
            }
            bench.end_left();
        }
    }
    assert!(left.is_empty(), "{}", left.join("\n"));
}

/// Catches the trap signal and aborts, as the runtime of .NET does. As the first process of a sandbox it
/// would go on forever.
const CRASHES: &str = r#"#!/usr/bin/env python3
import os, signal, sys
if "--help" in sys.argv or "--version" in sys.argv:
    sys.exit(0)
signal.signal(signal.SIGTRAP, lambda *_: None)
os.abort()
"#;

#[test]
fn a_tool_that_crashes_in_the_sandbox_ends() {
    if engine().is_none() {
        return;
    }
    let bench = Bench::new();
    for (name, text) in GO {
        bench.put(&format!("project/{name}"), text);
    }
    bench.program("golem", CRASHES);
    let mut chennai = bench.chennai(&["scan", "project", "--sandbox", "auto"]);
    let mut chennai = chennai.stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    let ended = within(60, || chennai.try_wait().unwrap().is_some());
    let _ = chennai.kill();
    let mut said = String::new();
    let _ = chennai.stderr.take().unwrap().read_to_string(&mut said);
    assert!(ended && said.contains("golem"), "{said}");
    assert!(!chennai.wait().unwrap().success(), "{said}");
}
