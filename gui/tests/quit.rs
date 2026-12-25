//! Closing the window ends the programs of all projects. It ends what this process runs, so it has
//! a file of tests of its own.

#![cfg(unix)]

mod support;

use chennai::hub::Start;
use chennai_gui::args::Args;
use rune::QuitReason;
use std::time::{Duration, Instant};
use chennai_gui::state::{Section, State};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use support::*;

fn script(path: &Path, text: &str) -> PathBuf {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path.to_path_buf()
}

fn runs(pid: &str) -> bool {
    // A program that was killed stays listed until it is reaped, which is as good as gone.
    let said = Command::new("ps").args(["-o", "stat=", "-p", pid]).output().unwrap().stdout;
    let state = String::from_utf8_lossy(&said);
    !state.trim().is_empty() && !state.trim().starts_with('Z')
}

fn pids(file: &Path) -> Vec<String> {
    std::fs::read_to_string(file).unwrap_or_default().lines().map(String::from).collect()
}

#[test]
fn closing_the_window_ends_the_engines_and_workflows_of_all_projects() {
    let dir = tempfile::tempdir().unwrap();
    // An engine that never answers, and a run that does not listen for its end.
    let engine = script(&dir.path().join("engine"), "#!/bin/sh\necho $$ >> \"$0.pids\"\nexec sleep 60\n");
    let chennai = script(&dir.path().join("chennai"), "#!/bin/sh\necho $$ >> \"$0.pids\"\nexec sleep 60\n");
    let engines = dir.path().join("engine.pids");
    let mut rt = start(State::new(Args { engine: Some(engine.display().to_string()), ..Default::default() }));
    let root = dir.path().join("shop");
    std::fs::create_dir(&root).unwrap();
    open(&mut rt, scanned(&root));
    let started = chennai.clone();
    rt.state.jobs.handle().unwrap().update(move |s, tx| {
        s.hub.set_program(started);
        s.go(Section::Workflows);
        assert!(s.start_workflow(Start::Scan, tx));
    });
    for name in ["first", "second"] {
        let project = dir.path().join(name);
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("app.atom"), "not read by this engine").unwrap();
        let before = pids(&engines).len();
        rt.state.jobs.handle().unwrap().update(move |s, _| chennai_gui::bridge::open(s, project));
        wait(&mut rt, |_| pids(&engines).len() > before);
    }
    wait(&mut rt, |_| !pids(&dir.path().join("chennai.pids")).is_empty());
    let mut all = pids(&engines);
    all.extend(pids(&dir.path().join("chennai.pids")));
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(|p| runs(p)), "{all:?}");
    let left = Instant::now();
    rt.request_quit(QuitReason::User);
    rt.frame(1.0 / 60.0);
    // The window is gone at once: what runs is ended beside it.
    assert!(left.elapsed() < Duration::from_secs(3), "leaving took {:?}", left.elapsed());
    assert!(rt.state.hub.sessions().is_empty());
    while all.iter().any(|p| runs(p)) {
        assert!(left.elapsed() < Duration::from_secs(30), "still running: {all:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
