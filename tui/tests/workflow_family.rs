//! What a workflow started is gone when the workflow is ended, however it ends, and so is the
//! copy of the atom that it was given. The workflow is a real `chennai scan`, whose analyzer is a
//! script that only waits and runs in a process group of its own.

#![cfg(unix)]

use chennai::app::App;
use chennai::config::{Config, Limits};
use chennai::driver::Driver;
use chennai::hub::{Hub, Start, Template};
use chennai::model::Summary;
use chennai::wake::Waker;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const HOW: &str = "CHENNAI_TEST_END";

fn runs(pid: &str) -> bool {
    Command::new("/bin/kill").args(["-0", pid]).output().is_ok_and(|o| o.status.success())
}

fn signal(name: &str, pid: &str) {
    assert!(Command::new("/bin/kill").args([name, pid]).status().unwrap().success());
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The part that runs with a home and programs of its own: start the scan and end it as `how` says.
fn inside(home: &Path, how: &str) {
    let _process = chennai::startup::prepare_process(None, || {}).unwrap();
    chennai::shared::sandbox::configure(None).unwrap();
    let project = home.join("project");
    let mut config = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
    config.enabled = false;
    let mut hub = Hub::new(Template::new(config.clone()), Limits::load(), Waker::default());
    hub.set_program(env!("CARGO_BIN_EXE_chennai").into());
    let first = hub.reserve(&project);
    let atom = project.join("app.atom").to_string_lossy().into_owned();
    let app = first.scope().run(|| App::new(None, atom, Summary::default(), None));
    let reports = project.join(".chen/chennai-reports");
    hub.adopt(first, Driver::new(app, config, Some(project.to_string_lossy().into_owned()), reports));
    hub.start(0, Start::Scan).unwrap();

    let analyzer = home.join("analyzer.pid");
    let read = || std::fs::read_to_string(&analyzer).ok().filter(|t| t.ends_with('\n'));
    until("the analyzer did not start", || {
        hub.tick();
        read().is_some()
    });
    let copy = hub.workflows()[0].folder.join("session.atom");
    assert!(copy.is_file(), "the run got no copy of the atom");
    std::fs::write(home.join("copy"), copy.to_string_lossy().as_bytes()).unwrap();
    let number = hub.workflows()[0].number;
    match how {
        // The first stop asks the run to end in order, and the second one does not wait for that.
        "stopped twice" => {
            hub.stop(number);
            hub.stop(number);
        }
        "the run is killed" => {
            until("the run did not say who it is", || {
                hub.tick();
                hub.workflows()[0].record.pid != 0
            });
            signal("-KILL", &hub.workflows()[0].record.pid.to_string());
        }
        "chennai gets a signal" => signal("-TERM", &std::process::id().to_string()),
        "chennai is killed" => signal("-KILL", &std::process::id().to_string()),
        _ => panic!("{how}"),
    }
    until("the workflow did not end", || {
        hub.tick();
        hub.workflows()[0].status.is_over()
    });
}

fn ends_all(name: &str, how: &str) {
    if let Some(how) = std::env::var_os(HOW) {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap());
        return inside(&home, &how.to_string_lossy());
    }
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().canonicalize().unwrap();
    let project = home.join("project");
    std::fs::create_dir(&project).unwrap();
    std::fs::write(project.join("go.mod"), "module example.com/demo\n").unwrap();
    std::fs::write(project.join("main.go"), "package main\n\nfunc main() {}\n").unwrap();
    std::fs::write(project.join("app.atom"), "H:2,made up").unwrap();
    let golem = home.join("golem");
    let script = "#!/bin/sh\ncase \"$*\" in *version*) echo 'golem 4.6.0'; exit;; esac\nsleep 120 &\necho $! > \"$HOME/analyzer.pid\"\nwait\n";
    std::fs::write(&golem, script).unwrap();
    std::fs::set_permissions(&golem, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env(HOW, how)
        .env("HOME", &home)
        .env("CHENNAI_STATE_KEY_FILE", home.join("state.key"))
        .env("PATH", "/usr/bin:/bin")
        .env("GOLEM_CMD", &golem)
        .env("CHENNAI_SANDBOX", "off")
        .env_remove("CDXGEN_CMD")
        .output()
        .unwrap();
    let said = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    // A signal ends the process inside before its test has passed.
    if !how.starts_with("chennai") {
        assert!(output.status.success(), "{said}");
    }
    let pid = std::fs::read_to_string(home.join("analyzer.pid")).expect(&said);
    let copy = PathBuf::from(std::fs::read_to_string(home.join("copy")).expect(&said));
    if how == "chennai is killed" {
        // The run ends by itself when its input does. What it could not end, the next chennai does.
        until("the copy of the atom stays", || {
            chennai::shared::run::sweep();
            !copy.exists() && !runs(pid.trim())
        });
    }
    until("the analyzer still runs", || !runs(pid.trim()));
    assert!(!copy.exists(), "the copy of the atom stays: {said}");
}

#[test]
fn a_second_stop_ends_what_the_run_started() {
    ends_all("a_second_stop_ends_what_the_run_started", "stopped twice");
}

#[test]
fn a_killed_run_leaves_nothing_running() {
    ends_all("a_killed_run_leaves_nothing_running", "the run is killed");
}

#[test]
fn a_signal_to_chennai_ends_what_its_runs_started() {
    ends_all("a_signal_to_chennai_ends_what_its_runs_started", "chennai gets a signal");
}

#[test]
fn a_killed_chennai_leaves_nothing_for_good() {
    ends_all("a_killed_chennai_leaves_nothing_for_good", "chennai is killed");
}
