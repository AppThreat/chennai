//! Explore: the command line, tables that are filtered, sorted and copied, data flows as steps
//! beside their code, and going back to earlier results.

mod support;

use chennai::model::{Cell, Flow, FlowSet, FlowStep, ResultTable};
use chennai_gui::state::{Section, State};
use rune::{Key, Mods, Runtime};
use support::*;

fn cell(v: impl Into<String>) -> Cell {
    Cell { v: v.into(), k: String::new() }
}

fn table(rows: usize) -> ResultTable {
    ResultTable {
        title: "Methods".into(),
        columns: vec!["Name".into(), "File".into(), "Line".into()],
        rows: (0..rows)
            .map(|i| {
                let name = match i {
                    0 => "=cmd|' /C calc'!A0".to_string(),
                    1 => "evil\u{202e}name".to_string(),
                    _ => format!("method_{i:05}"),
                };
                vec![cell(name), cell("app.go"), cell((i % 60 + 1).to_string())]
            })
            .collect(),
        total: rows as i64,
        offset: 0,
    }
}

fn step(kind: &str, line: i64, code: &str) -> FlowStep {
    FlowStep {
        kind: kind.into(),
        label: String::new(),
        code: code.into(),
        method: "handler".into(),
        file: "app.go".into(),
        line,
        symbol: String::new(),
        tags: Vec::new(),
    }
}

fn flows() -> FlowSet {
    let flow = |id, source: &str, sink: &str, mitigated| Flow {
        id,
        source: source.into(),
        sink: sink.into(),
        source_tags: Vec::new(),
        sink_tags: Vec::new(),
        mitigated,
        has_purl: false,
        length: 2,
        sub_flow_of: None,
        steps: vec![step("source", 4, "r.URL.Query().Get(\"host\")"), step("sink", 20, "exec.Command(cmd)")],
    };
    FlowSet {
        title: "Data flows".into(),
        total: 2,
        shown: 2,
        offset: 0,
        limit: 0,
        capped: false,
        next_offset: Default::default(),
        flows: vec![flow(1, "host", "exec.Command", false), flow(2, "name", "eval", true)],
    }
}

/// What was last put on the clipboard.
fn copied(rt: &mut Runtime<State>) -> Option<String> {
    rt.take_copy_request().as_deref().map(String::from)
}

/// The window on Explore, over a project of one file.
fn explore() -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    command(&mut rt, '4');
    assert_eq!(rt.state.section, Section::Explore);
    (dir, rt)
}

fn add(rt: &mut Runtime<State>, change: impl FnOnce(&mut State) + Send + 'static) {
    let handle = rt.state.jobs.handle().expect("a connected app");
    handle.update(move |s, _| change(s));
    settle(rt);
}

fn order(rt: &Runtime<State>) -> Vec<usize> {
    rt.state.explore.table().expect("a table").order.to_vec()
}

#[test]
fn a_command_is_completed_run_and_brought_back() {
    let (_dir, mut rt) = explore();
    text(&mut rt, "/");
    text(&mut rt, "pack");
    assert!(has(&rt, "suggestion-0"), "no completion is offered");
    press(&mut rt, Key::Tab, Mods::default());
    assert_eq!(rt.state.explore.line.text, "packages");
    press(&mut rt, Key::Enter, Mods::default());
    // There is no analysis behind this project, which is said in full.
    wait(&mut rt, |rt| has(rt, "failure"));
    assert_eq!(rt.state.explore.line.text, "");
    press(&mut rt, Key::Up, Mods::default());
    assert_eq!(rt.state.explore.line.text, "packages");
}

#[test]
fn a_view_without_anything_says_why() {
    let (_dir, mut rt) = explore();
    add(&mut rt, |s| {
        let why = vec![vec![cell("The atom has nothing of this kind.")]];
        let table = ResultTable { title: "Crypto".into(), columns: vec!["Nothing to show".into()], rows: why, total: 0, offset: 0 };
        s.explore.add_table("cryptos", table, None);
    });
    assert!(has(&rt, "prose") && !has(&rt, "table-filter"));
    assert!(tree(&rt).contains("nothing of this kind"));
    click(&mut rt, "view-packages");
    wait(&mut rt, |rt| has(rt, "failure"));
    assert!(tree(&rt).contains("no analysis is open yet"));
}

#[test]
fn a_table_is_filtered_sorted_and_copied_without_formulas() {
    let (_dir, mut rt) = explore();
    add(&mut rt, |s| s.explore.add_table("atom.method", table(12), None));
    assert!(has(&rt, "table-filter") && tree(&rt).contains("12 rows"));
    assert!(tree(&rt).contains("method_00005"), "the rows have no height");
    assert!(!tree(&rt).contains('\u{202e}'), "a character that reorders text must not reach the screen");

    click(&mut rt, "table-filter");
    text(&mut rt, "line:11");
    assert_eq!(order(&rt), [10]);
    assert!(tree(&rt).contains("1 of 12 rows"));
    for _ in 0..7 {
        press(&mut rt, Key::Backspace, Mods::default());
    }

    add(&mut rt, |s| s.sort_table("c2", rune_kit::SortDir::Descending));
    assert_eq!(order(&rt)[0], 11);

    add(&mut rt, |s| s.sort_table("c2", rune_kit::SortDir::Ascending));
    click(&mut rt, "copy-all");
    let copied = copied(&mut rt).expect("the rows");
    assert!(copied.starts_with("Name,File,Line\r\n'=cmd|' /C calc'!A0,app.go,1\r\n"), "{copied:?}");
}

#[test]
fn the_chosen_row_is_shown_with_its_code_and_each_value_can_be_copied() {
    let (_dir, mut rt) = explore();
    add(&mut rt, |s| s.explore.add_table("atom.method", table(30), None));
    let handle = rt.state.jobs.handle().unwrap();
    handle.update(|s, tx| s.choose_row(19, tx));
    wait(&mut rt, |rt| rt.state.explore.doc.is_some() && has(rt, "explore-code"));
    assert!(has(&rt, "row-details") && tree(&rt).contains("app.go:20"));
    click(&mut rt, "copy-field-0");
    assert_eq!(copied(&mut rt).as_deref(), Some("method_00019"));
    text(&mut rt, "c");
    assert!(copied(&mut rt).unwrap().ends_with("method_00019,app.go,20\r\n"));
    press(&mut rt, Key::Escape, Mods::default());
    wait(&mut rt, |rt| !has(rt, "row-details"));
}

#[test]
fn a_large_table_is_ordered_away_from_the_window() {
    let (_dir, mut rt) = explore();
    add(&mut rt, |s| s.explore.add_table("atom.method", table(50_000), None));
    let asked = std::time::Instant::now();
    add(&mut rt, |s| s.sort_table("c0", rune_kit::SortDir::Descending));
    assert!(asked.elapsed() < std::time::Duration::from_millis(1500), "{:?}", asked.elapsed());
    wait(&mut rt, |rt| !rt.state.explore.table().unwrap().ordering);
    assert_eq!(order(&rt)[0], 49_999);
    assert!(rt.elements().len() < 2000, "only the rows on screen are built");
}

#[test]
fn flows_are_steps_beside_their_code() {
    let (_dir, mut rt) = explore();
    add(&mut rt, |s| s.explore.add_flows("dataflows", flows()));
    let handle = rt.state.jobs.handle().unwrap();
    handle.update(|s, tx| s.choose_flow(0, tx));
    wait(&mut rt, |rt| rt.state.explore.doc.is_some() && has(rt, "explore-code"));
    assert!(has(&rt, "flow-0") && has(&rt, "flow-1") && has(&rt, "step-0") && has(&rt, "step-1"));
    assert_eq!(rt.state.explore.flows().unwrap().step, 1, "a flow starts at its sink");
    press(&mut rt, Key::Left, Mods::default());
    assert_eq!(rt.state.explore.spot.as_ref().and_then(|s| s.line), Some(4));
    press(&mut rt, Key::Down, Mods::default());
    assert_eq!(rt.state.explore.flows().unwrap().flow, 1);
    text(&mut rt, "m");
    assert_eq!(rt.state.explore.flows().unwrap().listed, [0]);
    text(&mut rt, "c");
    let copied = copied(&mut rt).unwrap();
    assert!(copied.starts_with("Step,Kind,File,Line,Method,Code\r\n1,source,app.go,4,handler,"), "{copied:?}");
    text(&mut rt, "e");
    assert_eq!(rt.state.section, Section::Files);
}

#[test]
fn earlier_results_are_reached_with_back_and_forward() {
    let (_dir, mut rt) = explore();
    add(&mut rt, |s| s.explore.add_table("atom.method", table(3), None));
    add(&mut rt, |s| s.explore.add_flows("dataflows", flows()));
    assert!(has(&rt, "flow-0"));
    text(&mut rt, "[");
    assert!(has(&rt, "table-filter") && tree(&rt).contains("1 of 2"));
    click(&mut rt, "result-forward");
    assert!(has(&rt, "flow-0"));
}

#[test]
fn a_failure_is_shown_in_full_and_can_be_copied() {
    let (_dir, mut rt) = explore();
    add(&mut rt, |s| {
        if let Some(project) = &mut s.project {
            let message = "eval failed: not a member\natom.method.nmae\n           ^".into();
            project.driver.app.failure = Some(chennai::app::Failure { what: "atom.method.nmae".into(), message, scroll: 0 });
        }
    });
    assert!(has(&rt, "failure") && tree(&rt).contains("not a member"));
    text(&mut rt, "c");
    assert!(copied(&mut rt).unwrap().contains("atom.method.nmae\n           ^"));
    press(&mut rt, Key::Escape, Mods::default());
    wait(&mut rt, |rt| !has(rt, "failure"));
}

/// An engine that takes its time to complete a line.
#[cfg(unix)]
#[test]
fn a_completion_is_waited_for_beside_the_window_and_dropped_when_the_line_changed() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("engine");
    let answers = "#!/bin/sh\nwhile read -r line; do sleep 0.3; id=${line#*\\\"id\\\":}; id=${id%%[,\\}]*}; \
                   echo \"{\\\"id\\\":$id,\\\"ok\\\":true,\\\"data\\\":{\\\"completions\\\":[\\\"method\\\"]}}\"; done\n";
    std::fs::write(&script, answers).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    // The program enters a context at its start, and the engine is started in one.
    chennai::shared::context::ProjectContext::user().enter();
    let engine = chennai::engine::Engine::spawn(&script, None, &[]).unwrap();
    let mut asked = project(dir.path());
    asked.driver.app.engine = Some(std::sync::Arc::new(std::sync::Mutex::new(engine)));
    // While the rules are applied the engine is busy.
    let nothing = chennai::findings::Outcome { findings: vec![], left_out: vec![], complete: true };
    asked.driver.app.finish_scan(Ok(nothing));
    let mut rt = start(State::default());
    open(&mut rt, asked);
    rt.state.jobs.handle().unwrap().update(|s, _| s.go(Section::Explore));
    settle(&mut rt);
    let complete = |rt: &mut Runtime<State>, typed: &str, then: &str| {
        let (typed, then) = (typed.to_string(), then.to_string());
        rt.state.jobs.handle().unwrap().update(move |s, tx| {
            s.explore.line = rune::TextEdit::new(typed);
            s.complete_line(tx);
            s.explore.line = rune::TextEdit::new(then);
        });
        settle(rt);
        // The window did not wait for the answer.
        assert!(rt.state.explore.suggestions.is_none());
    };
    complete(&mut rt, "atom.me", "atom.other");
    for _ in 0..60 {
        settle(&mut rt);
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(rt.state.explore.suggestions.is_none(), "an answer for another line");
    complete(&mut rt, "atom.me", "atom.me");
    wait(&mut rt, |rt| rt.state.explore.suggestions.as_ref().is_some_and(|s| s.items == ["method"] && s.start == 5));
}
