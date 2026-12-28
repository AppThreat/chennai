//! Comparing two runs, over runs of a script that writes the report it is given.

#![cfg(unix)]

mod support;

use chennai::agent::coverage::Coverage;
use chennai::agent::finding::{Finding, Severity};
use chennai::hub::Status;
use chennai_gui::state::{Section, State};
use rune::{Key, Mods, Runtime};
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

fn found(title: &str, severity: Severity, line: u32, file: &str) -> Finding {
    let mut finding = finding(title, severity, line, &[]);
    finding.sink.file = file.into();
    finding.source.file = file.into();
    finding.fingerprint = chennai::agent::fingerprint::fingerprint(&finding, None);
    // A report is only read with ids of the length that chennai gives them.
    finding.id = format!("F-{}", &finding.fingerprint[3..19]);
    finding
}

fn report(findings: &[Finding]) -> String {
    let coverage = Coverage { complete: true, ..Default::default() };
    serde_json::json!({
        "schema": "chennai.audit.v2",
        "tool": {"name": "chennai", "version": "2.0.0"},
        "findings": findings,
        "coverage": coverage,
    })
    .to_string()
}

fn update(rt: &mut Runtime<State>, change: impl FnOnce(&mut State, &mut rune::Tx) + Send + 'static) {
    rt.state.jobs.handle().unwrap().update(change);
    settle(rt);
}

fn letter(rt: &mut Runtime<State>, c: &str) {
    press(rt, Key::Text(c.into()), Mods::default());
}

fn run(rt: &mut Runtime<State>, dir: &Path, report: String) {
    std::fs::write(dir.join("run.sh.report"), report).unwrap();
    let runs = rt.state.workflows_here().count();
    letter(rt, "s");
    wait(rt, move |rt| rt.state.workflows_here().filter(|w| w.status == Status::Done).count() > runs);
}

fn window(dir: &Path) -> Runtime<State> {
    let program = dir.join("run.sh");
    support::program::write(&program, SCRIPT);
    let root = dir.join("shop");
    std::fs::create_dir(&root).unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(&root));
    update(&mut rt, move |s, _| {
        s.hub.set_program(program);
        s.hub.limits.workflows = 1;
        s.go(Section::Workflows);
    });
    rt
}

fn compared(rt: &Runtime<State>) -> bool {
    rt.state.workflows.compare.as_ref().is_some_and(|c| c.result.is_some())
}

#[test]
fn a_scan_is_compared_with_the_one_before_and_each_finding_opens() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    let kept = found("Untrusted input reaches a shell command", Severity::High, 20, "app.go");
    let gone = found("A secret in the code", Severity::Low, 7, "config.go");
    let mut raised = found("Untrusted input reaches a redirect", Severity::Medium, 30, "web.go");
    let first = report(&[kept.clone(), gone, raised.clone()]);
    run(&mut rt, dir.path(), first);
    assert!(!has(&rt, "since"), "there is nothing to compare the first with");

    raised.severity = Severity::High;
    let added = found("A query is built from input", Severity::Critical, 44, "db.go");
    run(&mut rt, dir.path(), report(&[kept, raised, added]));
    wait(&mut rt, |rt| has(rt, "since"));
    assert!(tree(&rt).contains("1 new since the last scan"), "{}", tree(&rt));

    click(&mut rt, "since");
    wait(&mut rt, |rt| compared(rt) && has(rt, "compared-0-0"));
    let said = tree(&rt);
    for part in ["New, 1", "Changed, 1", "No longer reported, 1", "Unchanged, 1", "severity: Medium \u{2192} High", "for a person to check"] {
        assert!(said.contains(part), "no {part:?} in {said}");
    }
    assert!(!said.contains("Not seen") && !has(&rt, "compared-4-0"), "what is unchanged is folded");
    letter(&mut rt, "u");
    assert!(has(&rt, "compared-4-0"));

    click(&mut rt, "compare-chip-Critical");
    // What leaves fades out first.
    wait(&mut rt, |rt| has(rt, "compared-0-0") && !has(rt, "compared-1-0"));
    assert!(tree(&rt).contains("Changed, 0 of 1"));
    click(&mut rt, "compare-chip-Critical");

    // The run keys do nothing behind the comparison.
    letter(&mut rt, "s");
    assert_eq!(rt.state.workflows_here().count(), 2);

    let groups: Vec<String> = rt.state.export_offers().into_iter().map(|g| g.title).collect();
    assert_eq!(groups, ["The comparison"]);

    // What the runs found is a finding of the project now, and opens its page. One that the
    // project does not have opens its place.
    click(&mut rt, "compared-0-0");
    assert_eq!(rt.state.section, Section::Findings);
    update(&mut rt, |s, _| {
        s.go(Section::Workflows);
        for f in s.app_mut().unwrap().findings.all.iter_mut().filter(|f| f.title == "A secret in the code") {
            f.fingerprint.clear();
        }
    });
    click(&mut rt, "compared-2-0");
    assert_eq!(rt.state.section, Section::Files);
    update(&mut rt, |s, _| s.go(Section::Workflows));
    press(&mut rt, Key::Escape, Mods::default());
    assert!(rt.state.workflows.compare.is_none() && has(&rt, "workflow-list"));
}

#[test]
fn without_an_earlier_run_the_report_is_chosen_and_a_report_that_cannot_be_read_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    run(&mut rt, dir.path(), report(&[found("One", Severity::High, 20, "app.go")]));
    let reports = dir.path().join("shop/.chen/chennai-reports");
    std::fs::write(reports.join("report.json"), r#"{"schema": "chennai.audit.v3", "findings": []}"#).unwrap();
    letter(&mut rt, "d");
    wait(&mut rt, |rt| has(rt, "compare-side-0"));
    assert!(tree(&rt).contains("The report.json of the reports folder"));
    click(&mut rt, "compare-side-0");
    wait(&mut rt, |rt| has(rt, "compare-error"));
    assert!(tree(&rt).contains("only chennai.audit.v2 is read"), "{}", tree(&rt));
}
