//! `chennai setup agents` as a user starts it.
#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::process::Command;

/// The list of the agents, with `bin` as the only folder on `PATH`.
fn list(home: &Path, from: &Path, bin: &Path, agents: &[&str]) -> String {
    let done = Command::new(env!("CARGO_BIN_EXE_chennai"))
        .args(["setup", "agents", "--list"])
        .args(agents)
        .current_dir(from)
        .env("HOME", home)
        .env("PATH", bin)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    String::from_utf8(done.stdout).unwrap()
}

#[test]
fn a_program_of_the_project_is_not_started() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let bin = project.join("node_modules/.bin");
    let below = project.join("src");
    for folder in [&bin, &below, &project.join(".git"), &dir.path().join("home")] {
        fs::create_dir_all(folder).unwrap();
    }
    let ran = dir.path().join("ran");
    let claude = bin.join("claude");
    // The file is written by another process. A process that a test beside this one starts could otherwise
    // hold it open for writing, and then it does not start: "Text file busy".
    let script = "printf '#!/bin/sh\\necho ran >> \"%s\"\\n' \"$1\" > \"$0\" && chmod 755 \"$0\"";
    assert!(Command::new("/bin/sh").args(["-c", script]).arg(&claude).arg(&ran).status().unwrap().success());

    assert!(list(&dir.path().join("home"), &below, &bin, &[]).contains("Claude Code  not found"));
    assert!(!ran.exists());
    // From another folder it is a program of the user.
    assert!(list(&dir.path().join("home"), dir.path(), &bin, &[]).contains("Claude Code  not connected"));
    assert!(ran.exists());
}

#[test]
fn the_list_of_named_agents_has_only_those() {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(home.path().join(".zcode")).unwrap();
    let all = list(home.path(), home.path(), home.path(), &[]);
    assert!(all.lines().count() == 7 && all.contains("ZCode        not connected"), "{all}");
    let named = list(home.path(), home.path(), home.path(), &["zcode", "kiro"]);
    assert_eq!(named, "Kiro         not found\nZCode        not connected\n");
}
