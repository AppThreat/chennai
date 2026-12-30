//! Data flows in Explore: the marks of their ends, which of them a graph shows, and working on
//! several of them at once.

mod support;

use chennai::flows::scope::Scope;
use chennai::model::{Flow, FlowSet, FlowStep};
use chennai_gui::state::{Section, State};
use rune::{Key, Mods, Runtime};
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
        flow(1, "host", "exec.Command", vec![step("source", 4, "r.URL.Query().Get(\"host\")"), step("sink", 20, "exec.Command(\"sh\", \"-c\", cmd)")]),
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

fn laid(rt: &mut Runtime<State>) {
    wait(rt, |rt| rt.state.graph().is_some_and(|g| g.view.is_some()));
}

/// The lines of the nodes that the graph has, in order.
fn drawn(rt: &Runtime<State>) -> Vec<u32> {
    let view = rt.state.graph().and_then(|g| g.view.clone()).expect("a graph");
    let mut lines: Vec<u32> = view.items.iter().map(|i| i.line).collect();
    lines.sort_unstable();
    lines
}

#[test]
fn a_graph_says_which_flows_it_shows_and_goes_from_one_to_the_next() {
    let (_dir, mut rt) = explore();
    text(&mut rt, "g");
    laid(&mut rt);
    assert!(tree(&rt).contains("All 3 listed flows"), "{}", tree(&rt));
    assert_eq!(drawn(&rt).len(), 8);
    text(&mut rt, "a");
    laid(&mut rt);
    let told = tree(&rt);
    assert!(told.contains("Flow 1 of 3: host \u{2192} exec.Command"), "{told}");
    assert_eq!(drawn(&rt), [4, 20]);
    text(&mut rt, "n");
    laid(&mut rt);
    assert!(tree(&rt).contains("Flow 2 of 3: name \u{2192} eval"));
    assert_eq!(drawn(&rt), [7, 8, 9]);
    // Its sink is the chosen node.
    let shown = rt.state.graph().unwrap();
    assert_eq!(shown.view.as_ref().unwrap().items[shown.chosen_item().unwrap()].line, 9);
    // The choice stays while the list is shown, where another flow is chosen.
    text(&mut rt, "g");
    press(&mut rt, Key::Down, Mods::default());
    text(&mut rt, "g");
    laid(&mut rt);
    assert_eq!((rt.state.explore.flow_scope, drawn(&rt)), (Scope::One, vec![10, 11, 12]));
    // A hidden flow is counted, and the flows end where the list does.
    text(&mut rt, "m");
    laid(&mut rt);
    assert!(tree(&rt).contains("Flow 1 of 2") && tree(&rt).contains("1 hidden"), "{}", tree(&rt));
    text(&mut rt, "N");
    laid(&mut rt);
    assert_eq!(drawn(&rt), [4, 20]);
    click(&mut rt, "scope-1");
    laid(&mut rt);
    assert!(tree(&rt).contains("All 2 listed flows"));
    assert_eq!(drawn(&rt), [4, 7, 8, 9, 20]);
    // In a graph of all flows the next one is chosen in it.
    text(&mut rt, "n");
    let shown = rt.state.graph().unwrap();
    assert_eq!(shown.view.as_ref().unwrap().items[shown.chosen_item().unwrap()].line, 9);
}

/// Which flows the list has, by their ids, and how many findings are open.
fn listed(rt: &Runtime<State>) -> (Vec<i64>, usize) {
    let shown = rt.state.explore.flows().unwrap();
    let ids = shown.listed.iter().map(|&i| shown.set.flows[i].id).collect();
    (ids, rt.state.app().unwrap().findings.open_count())
}

#[test]
fn ticked_flows_are_dismissed_with_their_finding_and_opened_again() {
    let (_dir, mut rt) = explore();
    let (_, findings) = listed(&rt);
    assert!(tree(&rt).contains("The chosen flow"));
    text(&mut rt, " ");
    click(&mut rt, "tick-flow-2");
    assert!(tree(&rt).contains("2 ticked"), "{}", tree(&rt));
    // A hidden flow stays ticked, and the question counts it.
    text(&mut rt, "m");
    assert!(tree(&rt).contains("2 ticked, 1 of them hidden"), "{}", tree(&rt));
    text(&mut rt, "x");
    assert!(rt.state.modal());
    let told = tree(&rt);
    assert!(told.contains("Dismiss 2 flows, 1 not in the list") && told.contains("This dismisses 1 finding too"), "{told}");
    // Without a reason nothing is dismissed.
    press(&mut rt, Key::Enter, Mods::default());
    assert!(rt.state.modal());
    text(&mut rt, "only used by tests");
    press(&mut rt, Key::Enter, Mods::default());
    assert!(!rt.state.modal());
    assert_eq!(listed(&rt), (vec![2], findings - 1));
    text(&mut rt, "m");
    assert_eq!(listed(&rt).0, [2]);
    assert!(tree(&rt).contains("Show 2 set aside"), "{}", tree(&rt));
    text(&mut rt, "H");
    let told = tree(&rt);
    assert_eq!(listed(&rt).0, [1, 2, 3]);
    assert!(told.contains("dismissed: only used by tests"), "{told}");
    // Nothing is ticked any more, so one flow is opened again, and then the last step undone.
    act(&mut rt, |s, tx| s.choose_flow(0, tx));
    text(&mut rt, "u");
    assert_eq!(listed(&rt).1, findings);
    text(&mut rt, "u");
    assert_eq!(listed(&rt).1, findings - 1);
    text(&mut rt, "H");
    text(&mut rt, "u");
    assert_eq!(listed(&rt), (vec![1, 2, 3], findings));
}

#[test]
fn a_decision_about_a_finding_reaches_the_flows_and_their_graph() {
    let (_dir, mut rt) = explore();
    text(&mut rt, "g");
    laid(&mut rt);
    let id = rt.state.app().unwrap().findings.all.iter().find(|f| f.sink.line == Some(20)).unwrap().id.clone();
    section(&mut rt, '2');
    act(&mut rt, move |s, tx| s.command(tx, |app| app.decide_findings(&[id], chennai::findings::Choice::Dismiss("no".into()))));
    section(&mut rt, '4');
    laid(&mut rt);
    assert_eq!(listed(&rt).0, [2, 3]);
    assert_eq!(drawn(&rt), [7, 8, 9, 10, 11, 12]);
    assert!(tree(&rt).contains("1 set aside"), "{}", tree(&rt));
}

#[test]
fn going_to_a_flow_that_is_set_aside_lists_it_and_keeps_the_scope_of_the_graph() {
    let (_dir, mut rt) = explore();
    act(&mut rt, |s, tx| {
        let mut set = flows();
        // The third flow ends where the second one does.
        set.flows[2].steps[2].line = 9;
        s.explore.add_flows("dataflows", set);
        s.choose_flow(2, tx);
    });
    text(&mut rt, "x");
    text(&mut rt, "no");
    press(&mut rt, Key::Enter, Mods::default());
    assert_eq!(listed(&rt).0, [1, 2]);
    text(&mut rt, "g");
    act(&mut rt, |s, tx| {
        s.set_flow_scope(Scope::One, tx);
        s.choose_flow(1, tx);
    });
    laid(&mut rt);
    assert_eq!(drawn(&rt), [7, 8, 9]);
    act(&mut rt, |s, tx| s.go_to_flow(2, tx));
    laid(&mut rt);
    assert_eq!((rt.state.explore.flow_scope, drawn(&rt)), (Scope::One, vec![9, 10, 11]));
    assert!(tree(&rt).contains("Flows that are set aside are listed now"), "{}", tree(&rt));
    act(&mut rt, |s, tx| s.explained_before(tx));
    laid(&mut rt);
    assert_eq!((rt.state.explore.flow_scope, drawn(&rt)), (Scope::One, vec![7, 8, 9]));
}

#[test]
fn ticked_flows_are_given_to_the_agent_as_one_task() {
    let (_dir, mut rt) = explore();
    text(&mut rt, "A");
    text(&mut rt, "i");
    let told = tree(&rt);
    assert!(told.contains("The agent has no model") && rt.state.section == Section::Explore, "{told}");
    act(&mut rt, |s, _| s.app_mut().unwrap().enable_agent());
    text(&mut rt, "i");
    assert_eq!(rt.state.section, Section::Agent);
    assert!(tree(&rt).contains("Investigate 3 data flows together: app.go:4 to app.go:20"), "{}", tree(&rt));
}

/// Choose the node of a line in the graph.
fn node(rt: &mut Runtime<State>, line: u32) {
    let view = rt.state.graph().and_then(|g| g.view.clone()).expect("a graph");
    let at = view.items.iter().position(|i| i.line == line).expect("the node");
    act(rt, move |s, tx| s.press_node(at, tx));
}

#[test]
fn the_flow_of_a_chosen_node_is_the_one_that_is_named_explained_and_dismissed() {
    let (_dir, mut rt) = explore();
    act(&mut rt, |s, tx| {
        let mut set = flows();
        // The third flow passes the source of the second one.
        set.flows[2].steps[0] = set.flows[1].steps[0].clone();
        s.explore.add_flows("dataflows", set);
        s.choose_flow(0, tx);
        // A tick is not seen in the graph, so it counts for nothing there.
        s.tick_flow(0);
        s.explaining = Some(true);
    });
    text(&mut rt, "g");
    laid(&mut rt);
    let explained = |rt: &Runtime<State>| match &rt.state.explained().unwrap().subject {
        chennai::agent::explain_flow::Subject::Flow(flow) => flow.id,
        _ => panic!("not a flow"),
    };
    node(&mut rt, 12);
    let told = tree(&rt);
    assert!(told.contains("Chosen: Flow 3 of 3: path \u{2192} open"), "{told}");
    assert_eq!((explained(&rt), rt.state.explore.flows().unwrap().chosen().unwrap().id), (3, 3));
    // The chosen flow stays on a node that it shares, and that is said.
    node(&mut rt, 7);
    assert!(tree(&rt).contains("Chosen: Flow 3 of 3: path \u{2192} open, one of 2 through this node"), "{}", tree(&rt));
    node(&mut rt, 9);
    node(&mut rt, 7);
    assert!(tree(&rt).contains("Chosen: Flow 2 of 3: name \u{2192} eval, one of 2 through this node"), "{}", tree(&rt));
    assert_eq!(explained(&rt), 2);
    text(&mut rt, "x");
    assert!(tree(&rt).contains("Dismiss the flow name \u{2192} eval"), "{}", tree(&rt));
    text(&mut rt, "no");
    press(&mut rt, Key::Enter, Mods::default());
    laid(&mut rt);
    assert_eq!(listed(&rt).0, [1, 3]);
    act(&mut rt, |s, _| s.app_mut().unwrap().enable_agent());
    node(&mut rt, 12);
    text(&mut rt, "i");
    let told = tree(&rt);
    assert!(rt.state.section == Section::Agent && told.contains("app.go:12") && !told.contains("app.go:20"), "{told}");
}
