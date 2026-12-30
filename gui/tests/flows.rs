//! Data flows in Explore: the marks of their ends, which of them a graph shows, and working on
//! several of them at once.

mod support;

use chennai::model::{Flow, FlowSet, FlowStep};
use chennai_gui::state::State;
use rune::Runtime;
use support::*;

fn step(kind: &str, line: i64, code: &str) -> FlowStep {
    FlowStep { kind: kind.into(), code: code.into(), method: "handler".into(), file: "app.go".into(), line, ..Default::default() }
}

fn flow(id: i64, source: &str, sink: &str, steps: Vec<FlowStep>) -> Flow {
    Flow { id, source: source.into(), sink: sink.into(), length: steps.len() as i64, steps, ..Default::default() }
}

/// Three flows of `app.go`: the first is that of a finding of the scan, the last has a check.
fn flows() -> FlowSet {
    let flows = vec![
        flow(1, "host", "exec.Command", vec![step("source", 4, "r.URL.Query().Get(\"host\")"), step("sink", 20, "exec.Command(cmd)")]),
        flow(2, "name", "eval", vec![step("source", 7, "call_7(x)"), step("propagation", 8, "call_8(x)"), step("sink", 9, "call_9(x)")]),
        flow(3, "path", "open", vec![step("source", 10, "call_10(x)"), step("check", 11, "call_11(x)"), step("sink", 12, "call_12(x)")]),
    ];
    FlowSet { title: "Data flows".into(), total: 3, shown: 3, flows, ..Default::default() }
}

fn act(rt: &mut Runtime<State>, change: impl FnOnce(&mut State, &mut rune::Tx) + Send + 'static) {
    let handle = rt.state.jobs.handle().expect("a connected app");
    handle.update(move |s, tx| change(s, tx));
    settle(rt);
}

/// The window on Explore with the flows.
fn explore() -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    section(&mut rt, '4');
    act(&mut rt, |s, tx| {
        s.explore.add_flows("dataflows", flows());
        s.choose_flow(0, tx);
    });
    wait(&mut rt, |rt| rt.state.explore.doc.is_some());
    (dir, rt)
}

#[test]
fn a_source_a_sink_and_a_check_have_the_marks_of_the_terminal_and_are_named() {
    let (_dir, mut rt) = explore();
    let told = tree(&rt);
    assert!(told.contains("\u{25cf} host \u{2192} \u{25c6} exec.Command"), "{told}");
    assert!(told.contains("Flow 1, from source host at app.go:4 to sink exec.Command at app.go:20"), "{told}");
    // The code has the mark of the chosen step, and the map of the file those of both ends.
    assert!(told.contains("sink, step 2") && told.contains("Go to line 4, source, step 1"), "{told}");
    act(&mut rt, |s, tx| s.choose_flow(2, tx));
    let told = tree(&rt);
    for words in ["Step 1, source, app.go:10", "Step 2, check, app.go:11", "Step 3, sink, app.go:12", "Go to line 11, check, step 2"] {
        assert!(told.contains(words), "{words}: {told}");
    }
}
