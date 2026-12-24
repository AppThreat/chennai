//! `chennai gui` starts the desktop program that is next to it or on PATH, never one that lies in
//! the analyzed project.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

/// A program that writes its arguments into `said`, one per line.
fn program(folder: &Path, said: &Path) {
    std::fs::create_dir_all(folder).unwrap();
    let file = folder.join("chennai-gui");
    let script = format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{0}.part' && /bin/mv '{0}.part' '{0}'\n", said.display());
    std::fs::write(&file, script).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A copy of chennai in a folder of its own, so that nothing lies beside it by chance.
fn chennai(folder: &Path) -> std::path::PathBuf {
    let copy = folder.join("chennai");
    std::fs::copy(env!("CARGO_BIN_EXE_chennai"), &copy).unwrap();
    copy
}

fn said(file: &Path) -> String {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(text) = std::fs::read_to_string(file) {
            return text;
        }
        assert!(Instant::now() < end, "chennai-gui was not started");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_desktop_program_on_path_gets_the_project_and_the_options() {
    let dir = tempfile::tempdir().unwrap();
    let (home, project, out) = (dir.path().join("home"), dir.path().join("project"), dir.path().join("said"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    let tools = dir.path().join("tools");
    program(&tools, &out);
    let status = Command::new(chennai(dir.path()))
        .args(["gui", "--engine", "/opt/engine"])
        .arg(&project)
        .env("PATH", &tools)
        .env("HOME", &home)
        .env("DISPLAY", ":0")
        .status()
        .unwrap();
    assert!(status.success());
    let project = project.display().to_string();
    assert_eq!(said(&out).lines().collect::<Vec<_>>(), ["--engine", "/opt/engine", "--", &project]);
}

#[test]
fn a_desktop_program_in_the_analyzed_project_is_not_started() {
    let dir = tempfile::tempdir().unwrap();
    let (home, project, out) = (dir.path().join("home"), dir.path().join("project"), dir.path().join("said"));
    std::fs::create_dir_all(&home).unwrap();
    program(&project.join("bin"), &out);
    let run = Command::new(chennai(dir.path()))
        .arg("gui")
        .arg(&project)
        .env("PATH", project.join("bin"))
        .env("HOME", &home)
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(2));
    let message = String::from_utf8_lossy(&run.stderr);
    assert!(message.contains("chennai-gui, the desktop interface, was not found"), "{message}");
    assert!(!out.exists());
}
