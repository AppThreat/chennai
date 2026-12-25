//! What must hold when one process works on two projects, or twice on one.

use crate::agent::report::{self, ReportSettings};
use crate::agent::review::tests::{ctx, finding, project, Reply};
use crate::agent::finding::FindingSet;
use crate::agent::proof::ProofState;
use crate::agent::seal;
use crate::agent::state::RunState;
use crate::agent::triage::{Decisions, Triage, TriageState};
use crate::session::{Exclusive, Record, Recording};
use crate::shared::context::ProjectContext;
use crate::shared::programs::RealPath;
#[cfg(unix)]
use crate::shared::run::{Launch, Scope};
use crate::shared::run::Tool;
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
    // The folder of the project, by which its entry of `PATH` is known among those of the machine.
    let planted = first.file_name().unwrap().to_string_lossy().into_owned();
    let first = ProjectContext::open(first);
    first.run(|| assert_eq!(found(), None));
    let second = ProjectContext::open(second);
    second.run(|| assert_eq!(found(), None, "a session on the second project would start it"));
    first.run(|| assert_eq!(found(), None, "a session on the first project would start it"));
    let path = second.run(|| crate::shared::programs::path_outside(second.root()).unwrap());
    assert!(!path.to_string_lossy().contains(&planted), "{path:?}");
    // A chennai that runs for the first project gets the same `PATH`.
    let script = "command -v chennai-planted-tool; echo ran";
    let said = first.run(|| crate::shared::run::Launch::itself(Path::new("/bin/sh")).args(["-c", script]).output());
    assert_eq!(String::from_utf8_lossy(&said.unwrap().stdout), "ran\n");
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
    let executable = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(bin.join("chennai-planted-tool"), executable).unwrap();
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

#[test]
fn state_written_by_two_runs_at_once_is_still_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    for round in 0..200 {
        std::thread::scope(|scope| {
            for writer in ["a", "bb"] {
                let path = &path;
                scope.spawn(move || seal::write(path, &writer.repeat(round + 1)).unwrap());
            }
        });
        assert!(seal::read(&path).is_some(), "round {round}: the file does not fit its seal");
    }
}

#[test]
fn a_reader_never_sees_a_file_without_its_seal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    seal::write(&path, "0").unwrap();
    let written = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for round in 0..300 {
                seal::write(&path, &round.to_string()).unwrap();
            }
            written.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        while !written.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(seal::read(&path).is_some());
        }
    });
}

#[test]
fn a_file_whose_writer_was_killed_is_still_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    seal::write(&path, "old").unwrap();
    let old_seal = std::fs::read_to_string(dir.path().join("state.json.seal")).unwrap();
    seal::write(&path, "new").unwrap();
    let new_seal = std::fs::read_to_string(dir.path().join("state.json.seal")).unwrap();
    // Between the first write of the seal and the one of the content.
    std::fs::write(&path, "old").unwrap();
    std::fs::write(dir.path().join("state.json.seal"), format!("{new_seal}\n{old_seal}")).unwrap();
    assert_eq!(seal::read(&path).as_deref(), Some("old"));
}

#[test]
fn decisions_made_at_the_same_time_are_all_kept() {
    let dir = project();
    let root = dir.path();
    let (run, _) = ctx(Some(root), Box::new(|_| Reply::Say("")));
    finding(&run, "src/live.py", "CWE-78", ProofState::Proven);
    finding(&run, "src/admin.py", "CWE-78", ProofState::Proven);
    let mut found = run.findings.lock().unwrap().findings.clone();
    found.iter_mut().for_each(|f| f.code_digest = Some("d".into()));
    assert_eq!(found.len(), 2);
    let shown = || {
        let mut shown = found.clone();
        shown.iter_mut().for_each(|f| f.triage = None);
        Decisions::load(root).unwrap().show_in(&mut shown);
        shown.iter().map(|f| f.triage.is_some()).collect::<Vec<_>>()
    };
    let accepted = || Triage { state: TriageState::Accepted, reason: None, until: None };
    // Both sessions have read the file before either writes, as two processes can.
    let (mut first, mut second) = (Decisions::load(root).unwrap(), Decisions::load(root).unwrap());
    first.decide(&found[0], accepted()).unwrap();
    second.decide(&found[1], accepted()).unwrap();
    first.save(root).unwrap();
    second.save(root).unwrap();
    assert_eq!(shown(), [true, true], "a decision was lost");

    // One that is taken back stays taken back.
    let mut third = Decisions::load(root).unwrap();
    assert!(third.clear(&found[0]));
    third.save(root).unwrap();
    assert_eq!(shown(), [false, true]);
}

#[test]
fn two_sessions_that_save_at_once_leave_two_reports() {
    let dir = tempfile::tempdir().unwrap();
    for text in ["first", "second"] {
        let mut app = crate::app::App::new(None, "x.atom".into(), Default::default(), None);
        app.agent_transcript.push(crate::app::AgentEntry::Text(text.into()));
        app.save_report(dir.path());
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2, "one answer was written over the other");
}

#[test]
fn a_question_keeps_the_findings_that_an_audit_left() {
    let dir = project();
    let (audit, _) = ctx(Some(dir.path()), Box::new(|_| Reply::Say("")));
    finding(&audit, "src/live.py", "CWE-78", ProofState::Proven);
    audit.save_findings();
    let (question, _) = ctx(Some(dir.path()), Box::new(|_| Reply::Say("done")));
    let (tx, rx) = std::sync::mpsc::channel();
    crate::agent::run_agent(&question, "what is this?", Vec::new(), tx);
    drop(rx);
    let root = dir.path().to_str();
    assert_eq!(FindingSet::load(root).findings.len(), 1, "the question wrote its empty set over them");
}

#[test]
fn two_runs_keep_their_own_state_and_resume_finds_the_last_audit() {
    let dir = project();
    let root = dir.path();
    let run = || ctx(Some(root), Box::new(|_| Reply::Say(""))).0;
    let (audit, other) = (run(), run());
    audit.run_state().is_an_audit();
    finding(&audit, "src/live.py", "CWE-78", ProofState::Proven);
    audit.process_note.lock().unwrap().next_steps.push("of the audit".into());
    audit.save_note();
    audit.save_findings();
    finding(&other, "src/admin.py", "CWE-78", ProofState::Proven);
    other.process_note.lock().unwrap().next_steps.push("of the other".into());
    other.save_note();
    other.save_findings();

    let at = RunState::last_audit(root).unwrap();
    let note = std::fs::read_to_string(at.file(root, "process_note.json")).unwrap();
    assert!(note.contains("of the audit") && !note.contains("of the other"), "{note}");
    let own = FindingSet::read(&at.file(root, "findings.json"), root.to_str());
    assert_eq!(own.findings.len(), 1);
    assert_eq!(FindingSet::load(root.to_str()).findings.len(), 2, "the file of all runs has both");
}

#[test]
fn files_are_not_removed_while_another_session_of_the_same_project_works() {
    let dir = tempfile::tempdir().unwrap();
    let reports = dir.path().join(".chen/chennai-reports");
    std::fs::create_dir_all(&reports).unwrap();
    let real = dir.path().real_path().unwrap();
    let _removing = Recording::start(dir.path(), &reports);
    let scanning = Recording::start(dir.path(), &reports);
    assert!(Exclusive::is_taken(&real));
    assert!(Exclusive::take(&real).is_err(), "`:session confirm` would remove files under a running scan");
    drop(scanning);
    assert!(Exclusive::take(&real).is_ok(), "the recording of whoever removes does not count");
}

/// What the list of the project in `dir` has of files outside it.
fn listed(dir: &Path) -> Vec<String> {
    let record = Record::read(&dir.real_path().unwrap()).unwrap();
    record.folders.values().flat_map(|files| files.keys().cloned()).collect()
}

#[test]
fn a_session_records_only_the_files_of_its_own_project() {
    let (first, second, out) =
        (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    std::fs::create_dir(first.path().join(".chen")).unwrap();
    std::fs::create_dir(second.path().join(".chen")).unwrap();
    let a = Recording::start(first.path(), out.path());
    let b = Recording::start(second.path(), out.path());
    std::fs::write(out.path().join("report-of-the-second.txt"), "x").unwrap();
    drop(a);
    drop(b);
    assert_eq!((listed(first.path()), listed(second.path())), (Vec::new(), Vec::new()));

    // One after the other, each still lists what it wrote.
    for (project, name) in [(&first, "one.txt"), (&second, "two.txt")] {
        std::thread::sleep(std::time::Duration::from_millis(20));
        let run = Recording::start(project.path(), out.path());
        std::fs::write(out.path().join(name), "x").unwrap();
        drop(run);
    }
    assert_eq!(listed(first.path()), ["one.txt"]);
    assert_eq!(listed(second.path()), ["two.txt"]);
}
