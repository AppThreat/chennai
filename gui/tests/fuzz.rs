//! Fuzz targets and runs in the window, over a script in place of chennai. Nothing is fuzzed here.

#![cfg(unix)]

mod support;

use chennai::fuzz::page::Act;
use chennai::fuzz::spec::{Language, Program, Spec};
use chennai::fuzz::store::Writer;
use chennai::fuzz::{Found, Run, State as Going, Verdict, prepare, store};
use chennai_gui::state::{Section, State};
use rune::{Key, Mods, Runtime};
use std::path::{Path, PathBuf};
use support::*;

const SCRIPT: &str = r#"#!/bin/sh
echo "$@" >> "$0.args"
while [ $# -gt 0 ]; do
  [ "$1" = --events ] && events=$2
  shift
done
echo '{"v":1,"event":"started","workflow":"fuzz","pid":1}' >> "$events"
echo '{"v":1,"event":"result","status":"done","summary":""}' >> "$events"
"#;

const READER: &str = "package shop\n\nfunc ParseOrder(data []byte) (int, error) {\n\treturn int(data[4]), nil\n}\n";

fn letter(rt: &mut Runtime<State>, c: &str) {
    press(rt, Key::Text(c.into()), Mods::default());
}

fn window(dir: &Path) -> (Runtime<State>, PathBuf) {
    let program = dir.join("run.sh");
    support::program::write(&program, SCRIPT);
    let root = dir.join("shop");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("go.mod"), "module example.com/shop\n\ngo 1.22\n").unwrap();
    std::fs::write(root.join("order.go"), READER).unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(&root));
    rt.state.jobs.handle().unwrap().update(move |s, _| {
        s.hub.set_program(program);
        s.go(Section::Workflows);
    });
    settle(&mut rt);
    (rt, root)
}

fn harness(root: &Path, name: &str) {
    let spec = Spec {
        name: name.into(),
        language: Language::Go,
        function: "ParseOrder".into(),
        file: "order.go".into(),
        image: "golang:1".into(),
        run: Program { command: vec!["/work/build/it".into(), "{file}".into()], ..Default::default() },
        ..Default::default()
    };
    let files = vec![("harness/main.go".to_string(), b"package main".to_vec()), ("seeds/a".to_string(), b"a".to_vec())];
    prepare::save(root, &spec, &files, Writer::Model, false).unwrap();
}

fn asked(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("run.sh.args")).unwrap_or_default()
}

fn can_do(rt: &Runtime<State>) -> Vec<Act> {
    rt.state.workflows.fuzz.as_ref().unwrap().can_do()
}

#[test]
fn a_harness_is_written_without_a_question_and_runs_only_after_one() {
    let dir = tempfile::tempdir().unwrap();
    let (mut rt, root) = window(dir.path());
    click(&mut rt, "start-fuzz");
    wait(&mut rt, |rt| tree(rt).contains("ParseOrder"));
    assert_eq!(can_do(&rt), [Act::Write, Act::Template, Act::Hunt]);
    letter(&mut rt, "t");
    wait(&mut rt, |_| asked(dir.path()).contains("prepare"));
    assert!(!asked(dir.path()).contains("--allow-fuzz"), "{}", asked(dir.path()));

    // The page follows what the run wrote.
    let name = rt.state.workflows.fuzz.as_ref().unwrap().known().unwrap().targets[0].name.clone();
    harness(&root, &name);
    wait(&mut rt, |rt| can_do(rt) == [Act::Run, Act::Hunt]);
    letter(&mut rt, "r");
    assert!(rt.state.modal() && has(&rt, "fuzz-confirm-run") && tree(&rt).contains("harness/main.go"));
    assert!(!asked(dir.path()).contains("--allow-fuzz"));
    click(&mut rt, "fuzz-confirm-cancel");
    assert!(!rt.state.modal());

    // What changed while the question was open is asked about again.
    letter(&mut rt, "r");
    let changed = store::load(&root, &name).unwrap().folder.join("harness/main.go");
    std::fs::write(changed, "package main // other").unwrap();
    click(&mut rt, "fuzz-confirm-run");
    assert!(rt.state.toasts.iter().any(|t| t.text.contains("changed")));
    assert!(!asked(dir.path()).contains("--allow-fuzz"));

    letter(&mut rt, "r");
    click(&mut rt, "fuzz-confirm-run");
    wait(&mut rt, |_| asked(dir.path()).contains("--allow-fuzz"));
    let args = asked(dir.path());
    assert!(args.contains(&format!("fuzz run {name}")) && !args.contains("--accept-harness"), "{args}");
    assert!(rt.state.workflows.fuzz.is_some(), "the page stays");
    press(&mut rt, Key::Escape, Mods::default());
    assert!(rt.state.workflows.fuzz.is_none() && rt.state.workflows_here().count() == 2);
}

#[test]
fn a_run_shows_its_results_and_that_nothing_found_is_not_safe() {
    let dir = tempfile::tempdir().unwrap();
    let (mut rt, root) = window(dir.path());
    let found = Found { id: "fuzz-1".into(), verdict: Verdict::Confirmed, kind: "panic".into(), summary: "index\u{202e}".into(), ..Default::default() };
    let run = Run {
        schema: chennai::fuzz::SCHEMA.into(),
        id: "20270101-000000-1".into(),
        target: "order".into(),
        state: Going::Done,
        executions: 1234,
        results: vec![found],
        ..Default::default()
    };
    store::make(&store::run_folder(&root, "order", &run.id)).unwrap();
    store::write_run(&root, &run).unwrap();
    letter(&mut rt, "f");
    wait(&mut rt, |rt| has(rt, "fuzz-run-20270101-000000-1"));
    let said = tree(&rt);
    assert!(said.contains(chennai::fuzz::words::NOT_SAFE), "{said}");
    press(&mut rt, Key::Down, Mods::default());
    assert_eq!(can_do(&rt), [Act::Repeat, Act::Minimize, Act::Review]);
    assert!(!tree(&rt).contains('\u{202e}'));
}
