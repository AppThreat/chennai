//! A scan that is killed on Windows leaves no program behind, and the next run takes its folder.
#![cfg(windows)]

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// An analyzer that begins its report and leaves a program of its own running, which would write a
/// file a few seconds later if nothing ended it.
const ANALYZER: &str = r#"@echo off
if "%~2"=="--help" exit /b 0
:next
if "%~1"=="" goto run
if "%~1"=="--out" echo {> "%~2"
shift
goto next
:run
start "" /b cmd /D /C "ping -n 8 127.0.0.1 >nul & echo x>"%MARKS%\late""
echo x>"%MARKS%\started"
ping -n 60 127.0.0.1 >nul
"#;

fn scan(root: &Path, project: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_chennai"));
    command
        .arg("scan")
        .arg(root.join(project))
        .env("TEMP", root.join("tmp"))
        .env("TMP", root.join("tmp"))
        .env("CHENNAI_STATE_KEY_FILE", root.join("home/state.key"))
        .env("GOLEM_CMD", root.join("golem.cmd"))
        .env("MARKS", root.join("marks"))
        .env_remove("CHENNAI_ENGINE")
        .env_remove("CDXGEN_CMD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn files_below(folder: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(folder).into_iter().flatten().flatten().map(|e| e.path());
    entries.flat_map(|path| [vec![path.clone()], files_below(&path)].concat()).collect()
}

#[test]
fn the_next_run_removes_what_a_killed_scan_left() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for name in ["tmp", "marks", "home", "project", "empty"] {
        std::fs::create_dir(root.join(name)).unwrap();
    }
    std::fs::write(root.join("project/go.mod"), "module example\n").unwrap();
    std::fs::write(root.join("project/main.go"), "package main\n\nfunc main() {}\n").unwrap();
    std::fs::write(root.join("golem.cmd"), ANALYZER.replace('\n', "\r\n")).unwrap();
    let report = root.join("project/.chen/chennai-reports/golem-report.json");
    let left = || std::fs::read_dir(root.join("tmp")).unwrap().count();

    let mut chennai = scan(root, "project").spawn().unwrap();
    let start = Instant::now();
    while !(root.join("marks/started").is_file() && report.is_file()) {
        assert!(start.elapsed() < Duration::from_secs(30), "the analyzer did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    // As `taskkill /F` does: nothing of chennai runs any more.
    chennai.kill().unwrap();
    chennai.wait().unwrap();
    assert_eq!(left(), 1);
    std::thread::sleep(Duration::from_secs(10));
    assert!(!root.join("marks/late").exists(), "a program of the analyzer was still running");

    let files = || files_below(&root.join("tmp"));
    let before = files();
    let next = scan(root, "empty").stderr(Stdio::piped()).output().unwrap();
    if left() != 0 {
        let after = files();
        let locks = after.iter().filter(|path| path.ends_with("lock"));
        let locks: Vec<_> = locks.map(|path| File::options().write(true).open(path).map(|f| f.try_lock())).collect();
        scan(root, "empty").status().unwrap();
        panic!(
            "temp folders are left: {after:?}\nbefore: {before:?}\nlocks: {locks:?}\nafter one more run: {:?}\nthe run said: {}",
            files(),
            String::from_utf8_lossy(&next.stderr),
        );
    }
    assert!(!report.exists(), "half a report is taken for a whole one");
}

#[test]
fn the_next_run_removes_a_folder_that_a_killed_run_had_only_begun() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for name in ["tmp", "marks", "home", "empty"] {
        std::fs::create_dir(root.join(name)).unwrap();
    }
    let begun = root.join("tmp/chennai-run-begun");
    std::fs::create_dir(&begun).unwrap();
    for name in ["lock", "run.json", ".run.json.seal.6148x2.tmp"] {
        std::fs::write(begun.join(name), "").unwrap();
    }
    scan(root, "empty").status().unwrap();
    assert!(!begun.exists(), "{:?}", files_below(&begun));
}
