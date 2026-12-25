//! What must hold when one process works on two projects, or twice on one.

use crate::agent::report::{self, ReportSettings};
use crate::agent::review::tests::{ctx, Reply};
use crate::shared::context::ProjectContext;
use crate::shared::run::{Launch, Scope, Tool};
use crate::shared::sandbox::{self, Mode};
use std::path::Path;

/// A project whose settings ask for the sandbox.
fn strict_project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".chennai")).unwrap();
    std::fs::write(dir.path().join(".chennai/config.toml"), "sandbox = \"require\"\n").unwrap();
    dir
}

#[test]
fn the_sandbox_of_one_project_does_not_change_with_another() {
    let (strict, plain) = (strict_project(), tempfile::tempdir().unwrap());
    let first = ProjectContext::open(strict.path());
    let second = ProjectContext::open(plain.path());
    first.run(|| assert_eq!(sandbox::mode(), Mode::Require));
    // A second session is opened on the same thread. The programs of the first one are still held.
    second.run(|| {
        assert_eq!(sandbox::mode(), Mode::Off);
        first.run(|| assert_eq!(sandbox::mode(), Mode::Require, "the first project asked for the sandbox"));
        assert_eq!(sandbox::mode(), Mode::Off);
    });
    // The same with threads that work at the same time.
    let threads: Vec<_> = [(first.clone(), Mode::Require), (second.clone(), Mode::Off)]
        .into_iter()
        .map(|(context, mode)| {
            context.spawn(move || {
                for _ in 0..200 {
                    assert_eq!(sandbox::mode(), mode);
                    std::thread::yield_now();
                }
            })
        })
        .collect();
    threads.into_iter().for_each(|t| t.join().unwrap());
}

/// The part of the test below that runs with the planted program on `PATH`.
#[cfg(unix)]
fn look_for_the_planted_program(first: &Path, second: &Path) {
    let found = || crate::shared::programs::on_path("chennai-planted-tool");
    let first = ProjectContext::open(first);
    first.run(|| assert_eq!(found(), None));
    let second = ProjectContext::open(second);
    second.run(|| assert_eq!(found(), None, "a session on the second project would start it"));
    first.run(|| assert_eq!(found(), None, "a session on the first project would start it"));
    let path = second.run(|| crate::shared::programs::path_outside(second.root()).unwrap());
    assert!(!path.to_string_lossy().contains("node_modules"), "{path:?}");
    println!("looked");
}

#[test]
#[cfg(unix)]
fn a_program_planted_in_a_project_is_never_found_while_it_is_open() {
    const PROJECTS: &str = "CHENNAI_TEST_PLANTED";
    if let Some(projects) = std::env::var_os(PROJECTS) {
        let projects: Vec<_> = std::env::split_paths(&projects).collect();
        return look_for_the_planted_program(&projects[0], &projects[1]);
    }
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let bin = first.path().join("node_modules/.bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("chennai-planted-tool"), "#!/bin/sh\n").unwrap();
    // In a process of its own, whose `PATH` can be chosen.
    let path = std::env::join_paths(
        [bin].into_iter().chain(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())),
    )
    .unwrap();
    let name = "many_sessions_tests::a_program_planted_in_a_project_is_never_found_while_it_is_open";
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env("PATH", path)
        .env(PROJECTS, std::env::join_paths([first.path(), second.path()]).unwrap())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success() && said.contains("looked"), "{said}{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn the_report_of_one_session_names_its_own_project() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (first, second) = (ProjectContext::open(a.path()), ProjectContext::open(b.path()));
    first.run(|| report::configure(ReportSettings { path: Some("/first".into()), ..Default::default() }));
    second.run(|| report::configure(ReportSettings { path: Some("/second".into()), ..Default::default() }));
    let (run, _) = ctx(None, Box::new(|_| Reply::Say("")));
    let document = first.run(|| {
        report::render(report::SchemaVersion::V2, &run, "single", report::settings().path.as_deref(), None)
    });
    let text = serde_json::to_string(&document).unwrap();
    assert!(text.contains("/first") && !text.contains("/second"), "{text}");
}

#[test]
fn what_was_refused_in_one_session_is_not_said_about_another() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (first, second) = (ProjectContext::open(a.path()), ProjectContext::open(b.path()));
    first.run(|| sandbox::refused(Tool::Git, "reading a file of the first project".into()));
    let said = second.run(|| sandbox::sentences(&sandbox::refusals()));
    assert!(said.is_empty(), "the coverage of the second project says: {said:?}");
    assert_eq!(first.run(sandbox::refusals).len(), 1);
}

#[test]
#[cfg(unix)]
fn a_thread_that_was_given_no_project_starts_nothing() {
    // Closing a session ends what was started in its scope. A thread that was not started with its
    // context could leave a program behind, so it cannot start one, nor find one.
    let scope = Scope::default();
    scope.enter();
    let (started, found, mode) = std::thread::spawn(|| {
        let mut sleep = Launch::new(Tool::Parser, Path::new("/bin/sleep"));
        sleep.arg("5");
        (sleep.spawn().is_ok(), crate::shared::programs::on_path("sh"), sandbox::mode())
    })
    .join()
    .unwrap();
    assert!(!started);
    assert_eq!((found, mode), (None, Mode::Require));
}

#[test]
fn a_thread_of_a_session_sees_its_project() {
    let (strict, plain) = (strict_project(), tempfile::tempdir().unwrap());
    let (first, second) = (ProjectContext::open(strict.path()), ProjectContext::open(plain.path()));
    first.run(|| report::configure(ReportSettings { path: Some("/first".into()), ..Default::default() }));
    second.run(|| sandbox::refused(Tool::Git, "a file of the second project".into()));
    // As a workflow or an engine gets it.
    first
        .spawn(|| {
            assert_eq!(sandbox::mode(), Mode::Require);
            assert_eq!(report::settings().path.as_deref(), Some("/first"));
            assert!(sandbox::refusals().is_empty());
        })
        .join()
        .unwrap();
    second.run(|| assert_eq!(sandbox::refusals().len(), 1));
}
