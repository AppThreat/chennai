use super::*;
use crate::fuzz::store;
use crate::fuzz::targets::Target;
use crate::fuzz::{Found, Run, State, Verdict};
use crate::model::Summary;

/// A page with a run that goes on, its result, and a target without a harness, all named `name`.
pub(crate) fn page(name: &str) -> FuzzPage {
    let found = Found { id: "fuzz-1".into(), verdict: Verdict::Confirmed, kind: "panic".into(), ..Default::default() };
    FuzzPage::of(Data {
        project: "/nonexistent".into(),
        targets: vec![Target { name: name.into(), function: name.into(), file: format!("{name}.go"), ..Default::default() }],
        runs: vec![Run { id: "1".into(), target: name.into(), state: State::Running, results: vec![found], budget: 9, ..Default::default() }],
    })
}

/// Have the page ask about a harness of `files` files.
pub(crate) fn ask(open: &mut FuzzPage, files: usize) {
    let mut question = Question::default();
    (question.title, question.lines) = ("Fuzz it?".into(), vec!["Read these:".into()]);
    question.unseen = (0..files).map(|n| PathBuf::from(format!("/p/harness/{n}.go"))).collect();
    open.asking = Some((Job::Run { target: "it".into(), seconds: None }, question));
}

fn app(open: FuzzPage) -> App {
    let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
    app.fuzz = Some(Box::new(open));
    app
}

/// A project with a run of a target that has a harness by a model.
fn project() -> (tempfile::TempDir, FuzzPage) {
    let dir = tempfile::tempdir().unwrap();
    let spec = crate::fuzz::spec::Spec {
        name: "it".into(),
        run: crate::fuzz::spec::Program { command: vec!["/x".into(), "{file}".into()], ..Default::default() },
        image: "golang:1".into(),
        ..Default::default()
    };
    let files = vec![("harness/main.go".to_string(), b"package main".to_vec()), ("seeds/a".to_string(), b"a".to_vec())];
    crate::fuzz::prepare::save(dir.path(), &spec, &files, store::Writer::Model, false).unwrap();
    let target = Target { name: "it".into(), ready: true, ..Default::default() };
    let data = Data { project: dir.path().into(), targets: vec![target], runs: Vec::new() };
    (dir, FuzzPage::of(data))
}

#[test]
fn a_run_starts_only_after_a_yes_and_a_changed_harness_is_asked_about_again() {
    let (dir, open) = project();
    let mut app = app(open);
    app.fuzz_key(Action::Enter);
    assert!(app.requested.is_none(), "it asks first");
    let asked = app.fuzz.as_ref().unwrap().asking.clone().unwrap().1;
    assert!(asked.unseen.iter().any(|f| f.ends_with("harness/main.go")));
    std::fs::write(asked.unseen.iter().find(|f| f.ends_with("main.go")).unwrap(), "package main // other").unwrap();
    app.fuzz_key(Action::Enter);
    assert!(app.requested.is_none() && app.status.contains("changed"), "{}", app.status);
    app.fuzz_key(Action::Fuzz(Act::Run));
    app.fuzz_key(Action::Enter);
    match app.requested.take() {
        Some(Request::Start(Start::Fuzz { job, allowed })) => {
            assert!(allowed && job == Job::Run { target: "it".into(), seconds: None });
        }
        _ => panic!("nothing was started: {}", app.status),
    }
    assert!(!store::load(dir.path(), "it").unwrap().unseen);
}

#[test]
fn writing_a_harness_needs_no_question_and_is_not_allowed_to_run_code() {
    let mut app = app(page("it"));
    app.fuzz_key(Action::Bottom);
    app.fuzz_key(Action::Fuzz(Act::Pause));
    assert!(app.status.contains("does not apply"));
    app.fuzz_key(Action::Fuzz(Act::Write));
    assert!(matches!(app.requested.take(), Some(Request::Start(Start::Fuzz { job: Job::Prepare { .. }, allowed: false }))));
}

#[test]
fn the_chosen_line_stays_when_a_run_comes_before_it() {
    let mut open = page("it");
    open.step(Action::Bottom);
    let key = |open: &FuzzPage| open.known().unwrap().key(open.chosen().unwrap());
    let before = key(&open);
    let mut data = open.known().unwrap().clone();
    data.runs.insert(0, Run { id: "2".into(), target: "other".into(), ..Default::default() });
    open.take(Ok(data.clone()));
    assert_eq!(key(&open), before);
    // A later reading that fails takes nothing away.
    open.take(Err("gone".into()));
    assert!(open.known().is_some());
}
