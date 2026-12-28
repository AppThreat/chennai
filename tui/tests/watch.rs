//! `chennai scan --watch` that is stopped while it scans again ends its programs and leaves no
//! temp folder behind.
#![cfg(unix)]

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[path = "common/program.rs"]
mod program;

/// An analyzer that writes an empty report the first time and hangs the second time.
const ANALYZER: &str = r#"#!/bin/sh
case "$2" in --help) exit 0 ;; esac
if [ ! -e "$MARKS/first" ]; then
    while [ $# -gt 0 ]; do
        [ "$1" = --out ] && echo '{}' > "$2"
        shift
    done
    : > "$MARKS/first"
    exit 0
fi
echo $$ > "$MARKS/child.new"
mv "$MARKS/child.new" "$MARKS/child"
exec sleep 120
"#;

/// The watch is ended with the test, whatever the test found.
struct Watch(Child);

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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

fn shell(script: String) -> bool {
    Command::new("/bin/sh").args(["-c", &script]).status().unwrap().success()
}

#[test]
fn ctrl_c_in_the_middle_of_a_later_scan_ends_it_and_leaves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    for name in ["tmp", "marks", "home", "project"] {
        std::fs::create_dir(path(name)).unwrap();
    }
    std::fs::write(path("project/go.mod"), "module example\n").unwrap();
    std::fs::write(path("project/main.go"), "package main\n\nfunc main() {}\n").unwrap();
    program::write(path("golem"), ANALYZER);
    let said = std::fs::File::create(path("said")).unwrap();
    let chennai = Command::new(env!("CARGO_BIN_EXE_chennai"))
        .args(["scan", "--watch"])
        .arg(path("project"))
        .env("TMPDIR", path("tmp"))
        .env("HOME", path("home"))
        .env("CHENNAI_STATE_KEY_FILE", path("home/state.key"))
        .env("PATH", "/usr/bin:/bin")
        .env("GOLEM_CMD", path("golem"))
        .env("MARKS", path("marks"))
        .env_remove("CHENNAI_ENGINE")
        .env_remove("CDXGEN_CMD")
        .env_remove("CHENNAI_SANDBOX")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(said)
        .spawn()
        .unwrap();
    let mut chennai = Watch(chennai);
    let read = |name: &str| std::fs::read_to_string(path(name)).unwrap_or_default();
    assert!(within(30, || read("said").contains("Waiting for saved files")), "{}", read("said"));
    std::fs::write(path("project/main.go"), "package main\n\nfunc main() { println() }\n").unwrap();
    assert!(within(30, || !read("marks/child").is_empty()), "no second scan: {}", read("said"));
    let analyzer = read("marks/child").trim().to_string();
    assert!(shell(format!("kill -INT {}", chennai.0.id())));
    assert_eq!(chennai.0.wait().unwrap().code(), Some(130));
    assert!(within(10, || !shell(format!("kill -0 {analyzer} 2>/dev/null"))), "the analyzer still runs");
    let left: Vec<_> = std::fs::read_dir(path("tmp")).unwrap().flatten().map(|e| e.file_name()).collect();
    assert!(left.is_empty(), "temp folders are left: {left:?}");
}

#[test]
fn a_watch_of_several_projects_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_chennai"))
        .args(["scan", "--watch"])
        .args([dir.path(), dir.path()])
        .env("HOME", dir.path())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("--watch looks after one project"), "{said}");
}

/// An analyzer whose messages try to write to the terminal.
const LOUD: &str = r#"#!/bin/sh
case "$2" in --help) exit 0 ;; esac
printf 'could not parse e\033]0;PWNED\007.py \302\233 31m\n' >&2
while [ $# -gt 0 ]; do
    [ "$1" = --out ] && echo '{}' > "$2"
    shift
done
"#;

/// `chennai scan` of a small Go project with a made up analyzer.
fn scan(dir: &std::path::Path, analyzer: &str) -> Command {
    for name in ["tmp", "home", "project"] {
        std::fs::create_dir_all(dir.join(name)).unwrap();
    }
    std::fs::write(dir.join("project/go.mod"), "module example\n").unwrap();
    std::fs::write(dir.join("project/main.go"), "package main\n\nfunc main() {}\n").unwrap();
    program::write(dir.join("golem"), analyzer);
    let mut command = Command::new(env!("CARGO_BIN_EXE_chennai"));
    command
        .arg("scan")
        .arg(dir.join("project"))
        .env("TMPDIR", dir.join("tmp"))
        .env("HOME", dir.join("home"))
        .env("CHENNAI_STATE_KEY_FILE", dir.join("home/state.key"))
        .env("PATH", "/usr/bin:/bin")
        .env("GOLEM_CMD", dir.join("golem"))
        .env_remove("CHENNAI_ENGINE")
        .env_remove("CDXGEN_CMD")
        .env_remove("CHENNAI_SANDBOX")
        .stdin(Stdio::null());
    command
}

#[test]
fn what_an_analyzer_says_reaches_the_terminal_without_control_characters() {
    let dir = tempfile::tempdir().unwrap();
    let output = scan(dir.path(), LOUD).output().unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("could not parse"), "{said}");
    assert!(!said.contains(['\u{1b}', '\u{7}', '\u{9b}']), "{said:?}");
}

#[test]
fn a_reader_that_goes_away_ends_the_watch_well() {
    let dir = tempfile::tempdir().unwrap();
    let mut watch = scan(dir.path(), LOUD);
    watch.arg("--watch").stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut watch = Watch(watch.spawn().unwrap());
    // As `2>&1 | head -1` leaves both.
    drop((watch.0.stdout.take(), watch.0.stderr.take()));
    let mut status = None;
    assert!(within(20, || {
        status = watch.0.try_wait().unwrap();
        status.is_some()
    }));
    assert_eq!(status.and_then(|s| s.code()), Some(0));
}
