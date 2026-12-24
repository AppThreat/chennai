//! A scan that is stopped or killed leaves no program and no temp folder behind.
#![cfg(unix)]

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// An analyzer that starts a program of its own, which does not end when it is asked to.
const ANALYZER: &str = r#"#!/bin/sh
case "$2" in --help) exit 0 ;; esac
while [ $# -gt 0 ]; do
    [ "$1" = --out ] && echo '{' > "$2"
    shift
done
/bin/sh -c 'trap "" TERM; exec sleep 120' &
echo $! > "$MARKS/grandchild"
echo $$ > "$MARKS/child.new"
mv "$MARKS/child.new" "$MARKS/child"
wait
"#;

struct Bench {
    dir: tempfile::TempDir,
}

impl Bench {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        for name in ["tmp", "marks", "home", "project", "empty"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        std::fs::write(dir.path().join("project/go.mod"), "module example\n").unwrap();
        std::fs::write(dir.path().join("project/main.go"), "package main\n\nfunc main() {}\n").unwrap();
        let analyzer = dir.path().join("golem");
        std::fs::write(&analyzer, ANALYZER).unwrap();
        std::fs::set_permissions(&analyzer, std::fs::Permissions::from_mode(0o755)).unwrap();
        Bench { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// `chennai scan`, with a temp folder, home and key of its own.
    fn scan(&self, project: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_chennai"));
        command
            .arg("scan")
            .arg(self.path(project))
            .env("TMPDIR", self.path("tmp"))
            .env("HOME", self.path("home"))
            .env("CHENNAI_STATE_KEY_FILE", self.path("home/state.key"))
            .env("PATH", "/usr/bin:/bin")
            .env("GOLEM_CMD", self.path("golem"))
            .env("MARKS", self.path("marks"))
            .env_remove("CHENNAI_ENGINE")
            .env_remove("CDXGEN_CMD")
            .env_remove("CHENNAI_SANDBOX")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }

    /// Start a scan and wait until the analyzer and its program run and are noted.
    fn started(&self) -> (Child, [String; 2]) {
        let chennai = self.scan("project").spawn().unwrap();
        let read = |name: &str| std::fs::read_to_string(self.path("marks").join(name)).ok();
        assert!(within(30, || read("child").is_some() && self.noted()), "the analyzer did not start");
        let processes = ["child", "grandchild"].map(|name| read(name).unwrap().trim().to_string());
        assert!(processes.iter().all(|p| runs(p)));
        assert!(self.report().is_file());
        (chennai, processes)
    }

    fn noted(&self) -> bool {
        let runs = std::fs::read_dir(self.path("tmp")).unwrap().flatten();
        runs.flat_map(|run| std::fs::read_dir(run.path()).into_iter().flatten().flatten()).any(|file| {
            let name = file.file_name().to_string_lossy().into_owned();
            name.starts_with("group-") && name.ends_with(".seal")
        })
    }

    /// The report that the analyzer has begun.
    fn report(&self) -> PathBuf {
        self.path("project/.chen/chennai-reports/golem-report.json")
    }

    fn left_in_temp(&self) -> Vec<String> {
        let entries = std::fs::read_dir(self.path("tmp")).unwrap().flatten();
        entries.map(|e| e.file_name().to_string_lossy().into_owned()).collect()
    }
}

fn runs(process: &str) -> bool {
    let script = format!("kill -0 {process} 2>/dev/null");
    Command::new("/bin/sh").args(["-c", &script]).status().unwrap().success()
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

fn signal(name: &str, chennai: &Child) {
    let sent = Command::new("/bin/sh").args(["-c", &format!("kill -{name} {}", chennai.id())]).status().unwrap();
    assert!(sent.success());
}

fn none_left(bench: &Bench, processes: &[String; 2]) {
    assert!(within(10, || !processes.iter().any(|p| runs(p))), "still running: {processes:?}");
    assert_eq!(bench.left_in_temp(), Vec::<String>::new(), "temp folders are left");
    assert!(!bench.report().exists(), "half a report is taken for a whole one");
}

#[test]
fn a_scan_that_is_stopped_leaves_nothing() {
    for name in ["TERM", "INT", "HUP"] {
        let bench = Bench::new();
        let (mut chennai, processes) = bench.started();
        signal(name, &chennai);
        assert_eq!(chennai.wait().unwrap().code(), Some(130), "{name}");
        none_left(&bench, &processes);
    }
}

#[test]
fn the_next_run_removes_what_a_killed_scan_left() {
    let bench = Bench::new();
    let (mut chennai, processes) = bench.started();
    signal("KILL", &chennai);
    chennai.wait().unwrap();
    assert!(processes.iter().all(|p| runs(p)), "a killed process ends nothing");
    assert_eq!(bench.left_in_temp().len(), 1);

    bench.scan("empty").status().unwrap();
    none_left(&bench, &processes);
}
