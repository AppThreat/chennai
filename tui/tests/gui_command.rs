//! `chennai gui` starts the desktop program that is next to it or on PATH, never one that lies in
//! the analyzed project.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// One test at a time. Linux does not start a file that is open for writing, and a program that
/// another test starts in that moment has inherited the open file.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A program that writes its arguments into `said`, one per line.
fn program(folder: &Path, said: &Path) {
    std::fs::create_dir_all(folder).unwrap();
    let file = folder.join("chennai-gui");
    // The key of the model goes into a file of its own.
    let key = "printf '%s' \"$ANTHROPIC_API_KEY\" > '{0}.key'";
    let script = format!("#!/bin/sh\n{key}\nprintf '%s\\n' \"$@\" > '{0}.part' && /bin/mv '{0}.part' '{0}'\n", said.display())
        .replace("{0}", &said.display().to_string());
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
    let _alone = alone();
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
    let _alone = alone();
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

#[test]
fn the_key_of_the_model_is_given_in_the_environment_and_not_as_an_argument() {
    let _alone = alone();
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("said");
    let tools = dir.path().join("tools");
    program(&tools, &out);
    let status = Command::new(chennai(dir.path()))
        .args(["--provider", "anthropic", "--api-key", "sk-test-not-a-key", "--orchestrate", "gui"])
        .env("PATH", &tools)
        .env("HOME", dir.path())
        .env("DISPLAY", ":0")
        .env_remove("ANTHROPIC_API_KEY")
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(said(&out).lines().collect::<Vec<_>>(), ["--provider", "anthropic", "--orchestrate"]);
    assert_eq!(std::fs::read_to_string(dir.path().join("said.key")).unwrap(), "sk-test-not-a-key");
}

#[test]
fn an_option_without_meaning_for_a_window_is_refused() {
    let _alone = alone();
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("said");
    let tools = dir.path().join("tools");
    program(&tools, &out);
    let run = Command::new(chennai(dir.path())).args(["--json", "gui"]).env("PATH", &tools).output().unwrap();
    assert_eq!(run.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&run.stderr).contains("does not take --json"));
    assert!(!out.exists());
}

#[test]
fn a_desktop_program_in_the_current_folder_or_beside_what_is_opened_is_not_started() {
    let _alone = alone();
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("said");
    let chennai = chennai(dir.path());
    let here = dir.path().join("here");
    program(&here.join("bin"), &out);
    let atoms = dir.path().join("atoms");
    program(&atoms, &out);
    std::fs::write(atoms.join("app.atom"), "").unwrap();
    let atom = atoms.join("app.atom").display().to_string();
    let source = dir.path().join("source");
    program(&source, &out);
    let source_word = source.display().to_string();
    let elsewhere = dir.path().to_path_buf();
    for (arguments, current, path) in [
        (vec!["gui"], &here, here.join("bin")),
        (vec!["gui", atom.as_str()], &elsewhere, atoms.clone()),
        (vec!["gui", "--source", source_word.as_str()], &here, source.clone()),
    ] {
        let mut command = Command::new(&chennai);
        command.args(&arguments).current_dir(current).env("PATH", &path).env("HOME", dir.path().join("home"));
        let run = command.output().unwrap();
        assert_eq!(run.status.code(), Some(2), "{arguments:?} with {path:?}");
        assert!(!out.exists(), "{arguments:?}");
    }
}

/// The folder of chennai holds its own programs, also when a command is run from it.
#[test]
fn the_desktop_program_beside_chennai_is_started_from_its_own_folder() {
    let _alone = alone();
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("said");
    program(dir.path(), &out);
    let status = Command::new(chennai(dir.path()))
        .arg("gui")
        .current_dir(dir.path())
        .env("PATH", "")
        .env("HOME", dir.path().join("home"))
        .env("DISPLAY", ":0")
        .status()
        .unwrap();
    assert!(status.success());
    said(&out);
}
