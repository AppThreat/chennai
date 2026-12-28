//! The findings over time on the Overview page.

#![cfg(unix)]

mod support;

use chennai::agent::coverage::Coverage;
use chennai::agent::finding::{Finding, Severity};
use chennai::agent::report::{View, write_files};
use chennai_gui::state::{Section, State};
use rune::Runtime;
use std::path::Path;
use support::*;

/// Writes `$0.report` as the report of the run.
const SCRIPT: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
  [ "$1" = --events ] && events=$2
  [ "$1" = --reports-dir ] && out=$2
  shift
done
echo '{"v":1,"event":"started","workflow":"scan","pid":1}' >> "$events"
cp "$0.report" "$out/report.json"
echo '{"v":1,"event":"result","status":"done","summary":""}' >> "$events"
"#;

/// Scan the project once, with a report of these findings.
fn run(rt: &mut Runtime<State>, dir: &Path, findings: &[Finding]) {
    let findings: Vec<Finding> = findings
        .iter()
        .map(|f| {
            let mut f = f.clone();
            // A report is only read with ids of the length that chennai gives them.
            f.id = format!("F-{}", &f.fingerprint[3..19]);
            f
        })
        .collect();
    let report = serde_json::json!({
        "schema": "chennai.audit.v2",
        "tool": {"name": "chennai", "version": "2.0.0"},
        "findings": findings,
        "coverage": Coverage { complete: true, ..Default::default() },
    });
    std::fs::write(dir.join("run.sh.report"), report.to_string()).unwrap();
    let done = |s: &State| s.workflows_here().filter(|w| w.status == chennai::hub::Status::Done).count();
    let before = done(&rt.state);
    rt.state.jobs.handle().unwrap().update(|s, tx| {
        s.start_workflow(chennai::hub::Start::Scan, tx);
    });
    wait(rt, |rt| done(&rt.state) > before);
    rt.state.jobs.handle().unwrap().update(|s, _| sealed(s));
    settle(rt);
}

#[test]
fn the_overview_counts_the_runs_and_a_column_opens_their_comparison() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("run.sh");
    support::program::write(&program, SCRIPT);
    let root = dir.path().join("shop");
    std::fs::create_dir(&root).unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(&root));
    rt.state.jobs.handle().unwrap().update(move |s, _| {
        s.hub.set_program(program);
        s.go(Section::Overview);
    });
    settle(&mut rt);
    assert!(tree(&rt).contains("No finished scan or audit is kept"));

    let shell = finding("Untrusted input reaches a shell command", Severity::High, 20, &[]);
    let mut redirect = finding("Untrusted input reaches a redirect", Severity::Medium, 30, &[]);
    redirect.sink.file = "web.go".into();
    redirect.source.file = "web.go".into();
    redirect.fingerprint = chennai::agent::fingerprint::fingerprint(&redirect, None);
    run(&mut rt, dir.path(), &[shell.clone(), redirect]);
    wait(&mut rt, |rt| tree(rt).contains("One run so far"));
    run(&mut rt, dir.path(), &[shell]);
    wait(&mut rt, |rt| has(rt, "run-Scans-1"));
    assert!(tree(&rt).contains("1 high, 1 medium") && tree(&rt).contains("Choose a run"));

    click(&mut rt, "run-Scans-1");
    wait(&mut rt, |rt| rt.state.workflows.compare.as_ref().is_some_and(|c| c.result.is_some()));
    assert_eq!(rt.state.section, Section::Workflows);
    let compare = rt.state.workflows.compare.as_ref().unwrap();
    let diff = compare.result.as_ref().unwrap().as_ref().unwrap();
    assert_eq!((diff.no_longer_reported.len(), diff.unchanged.len()), (1, 1));
}

/// Seal the report of each kept run, as the chennai that writes it does, and count again.
fn sealed(s: &mut State) {
    let Some(project) = s.hub.project(s.shown) else { return };
    let runs = project.driver.reports_dir().join("runs");
    for run in std::fs::read_dir(runs).into_iter().flatten().flatten() {
        let report = run.path().join("report.json");
        let text = std::fs::read_to_string(&report).ok();
        if let Some(document) = text.and_then(|t| serde_json::from_str(&t).ok()) {
            write_files(&document, &run.path(), None, &View::default(), &[]);
        }
    }
    project.driver.load_trend();
}
