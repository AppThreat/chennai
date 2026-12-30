//! The panel of Explore that explains a flow or a node: with and without a model, its links to
//! related flows and the way back.

mod support;
#[path = "support/model.rs"]
mod model;

use chennai::agent::explain_flow::Answer;
use chennai::app::App;
use chennai::config::Config;
use chennai::graph::{Edge, Graph, Node};
use chennai::model::{Flow, FlowSet, FlowStep};
use chennai_gui::state::{Section, State};
use rune::{Key, Mods, Runtime};
use support::*;

fn step(kind: &str, line: i64) -> FlowStep {
    FlowStep { kind: kind.into(), code: format!("line{line}()"), method: "handler".into(), file: "app.go".into(), line, ..Default::default() }
}

fn flow(id: i64, source: &str, lines: &[i64]) -> Flow {
    let last = lines.len() - 1;
    let kind = |i| if i == 0 { "source" } else if i == last { "sink" } else { "" };
    let steps = lines.iter().enumerate().map(|(i, l)| step(kind(i), *l)).collect();
    Flow { id, source: source.into(), sink: "exec.Command".into(), steps, ..Default::default() }
}

/// Three flows, of which the second is a part of the first and is not listed at first.
fn flows() -> FlowSet {
    let part = Flow { sub_flow_of: Some(1), ..flow(2, "cmd", &[9, 20]) };
    let flows = vec![flow(1, "host", &[4, 9, 20]), part, flow(3, "name", &[30, 20])];
    FlowSet { title: "Data flows".into(), total: 3, shown: 3, flows, ..Default::default() }
}

/// Explore over a project, with a model at `address` when there is one.
fn explore(size: (f32, f32), address: Option<String>) -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start_sized(size);
    let mut project = scanned(dir.path());
    if let Some(address) = address {
        let (openai, model) = (Some("openai"), Some("made-up"));
        let config = Config::load_with_base_url(openai, model, model, Some(&address), true, None, false, None, None, None);
        let reports = dir.path().join(".chen/chennai-reports");
        let mut core = App::new(None, "demo".into(), Default::default(), None);
        std::mem::swap(&mut core, &mut project.driver.app);
        core.enable_agent();
        core.waker = rt.state.waker.clone();
        project.driver = chennai::driver::Driver::new(core, config, Some(dir.path().display().to_string()), reports);
    }
    open(&mut rt, project);
    section(&mut rt, '4');
    assert_eq!(rt.state.section, Section::Explore);
    (dir, rt)
}

fn change(rt: &mut Runtime<State>, change: impl FnOnce(&mut State, &mut rune::Tx) + Send + 'static) {
    rt.state.jobs.handle().expect("a connected app").update(change);
    settle(rt);
}

fn show(rt: &mut Runtime<State>, set: FlowSet) {
    change(rt, |s, tx| {
        s.explore.add_flows("dataflows", set);
        s.choose_flow(0, tx);
    });
}

/// Wait for something to leave the screen, which it does with a short fade.
fn gone(rt: &mut Runtime<State>, key: &'static str) {
    wait(rt, |rt| !has(rt, key));
}

fn answer(rt: &Runtime<State>) -> Option<Answer> {
    let of = rt.state.explained().expect("something is explained");
    rt.state.explanation(&of).cloned()
}

/// The chosen flow, by its place in the set.
fn chosen(rt: &Runtime<State>) -> usize {
    let flows = rt.state.explore.flows().unwrap();
    flows.listed[flows.flow]
}

#[test]
fn without_a_model_the_panel_says_what_is_known_and_leads_to_the_settings() {
    let (_dir, mut rt) = explore((1200.0, 760.0), None);
    show(&mut rt, flows());
    assert!(!has(&rt, "explainer") && has(&rt, "code-path"));
    text(&mut rt, "E");
    assert!(has(&rt, "explainer"));
    // The panel takes the place of the code.
    gone(&mut rt, "code-path");
    let seen = tree(&rt);
    for part in ["needs a model", "Where the value comes from", "shows no check between the two", "[\u{25cf} source] app.go:4", "Related flows, 2"] {
        assert!(seen.contains(part), "no {part:?}");
    }
    assert!(!has(&rt, "explain-ask"));
    text(&mut rt, "r");
    assert!(rt.state.toasts.iter().any(|t| t.text.contains("needs a model")));
    click(&mut rt, "explain-settings");
    assert!(rt.state.preferences.is_some());
    // It stays as it was for the next result.
    change(&mut rt, |s, _| s.preferences = None);
    show(&mut rt, flows());
    assert!(has(&rt, "explainer"));
    click(&mut rt, "explain");
    gone(&mut rt, "explainer");
}

#[test]
fn a_related_flow_that_is_hidden_is_revealed_and_the_way_leads_back() {
    let (_dir, mut rt) = explore((1200.0, 760.0), None);
    show(&mut rt, flows());
    text(&mut rt, "E");
    assert_eq!(rt.state.explore.flows().unwrap().listed, [0, 2]);
    assert!(!has(&rt, "explain-back"));
    click(&mut rt, "related-0");
    assert_eq!((chosen(&rt), rt.state.explore.flows().unwrap().listed.len()), (1, 3));
    assert!(rt.state.toasts.iter().any(|t| t.text.contains("was hidden")));
    assert!(tree(&rt).contains("The longer flow that this one is a part of"));
    click(&mut rt, "related-1");
    assert_eq!(chosen(&rt), 2);
    text(&mut rt, "b");
    assert_eq!(chosen(&rt), 1);
    click(&mut rt, "explain-back");
    assert_eq!(chosen(&rt), 0);
    gone(&mut rt, "explain-back");
}

#[test]
fn the_model_is_asked_when_the_user_asks_and_its_answer_is_kept() {
    let (_dir, mut rt) = explore((1200.0, 760.0), Some(model::server()));
    show(&mut rt, flows());
    // The first press only opens the panel.
    text(&mut rt, "r");
    assert!(has(&rt, "explainer") && answer(&rt).is_none());
    press(&mut rt, Key::Down, Mods::default());
    press(&mut rt, Key::Up, Mods::default());
    assert!(answer(&rt).is_none(), "moving asks nothing");
    text(&mut rt, "r");
    wait(&mut rt, |rt| matches!(answer(rt), Some(Answer::Done { .. })));
    let seen = tree(&rt);
    for part in ["What is inferred", "joins the name to a command line", "Written by made-up with 1200 tokens in and 340 out"] {
        assert!(seen.contains(part), "no {part:?}");
    }
    assert!(!has(&rt, "explain-diagram"), "the answer has its own diagram");
    press(&mut rt, Key::Down, Mods::default());
    assert!(answer(&rt).is_none());
    press(&mut rt, Key::Up, Mods::default());
    assert!(matches!(answer(&rt), Some(Answer::Done { .. })));
}

#[test]
fn a_failure_is_shown_and_a_request_ends_when_the_flow_is_left_or_it_is_stopped() {
    let (_dir, mut rt) = explore((1200.0, 760.0), Some(model::server()));
    let named = |name: &str| FlowSet { flows: vec![flow(1, name, &[4, 20]), flow(2, "other", &[5, 21])], ..Default::default() };
    show(&mut rt, named("refuse this"));
    text(&mut rt, "Er");
    wait(&mut rt, |rt| matches!(answer(rt), Some(Answer::Failed(_))));
    assert!(has(&rt, "explain-failed") && tree(&rt).contains("Try again"));
    show(&mut rt, named("never end"));
    text(&mut rt, "r");
    let busy = |rt: &Runtime<State>| rt.state.app().unwrap().explanations.is_busy();
    assert!(busy(&rt));
    press(&mut rt, Key::Down, Mods::default());
    assert!(!busy(&rt), "nobody waits for it any more");
    press(&mut rt, Key::Up, Mods::default());
    text(&mut rt, "r");
    assert!(busy(&rt));
    click(&mut rt, "explain-stop");
    assert!(!busy(&rt) && has(&rt, "explain-ask"));
}

#[test]
fn in_a_graph_the_panel_is_about_the_flow_through_the_node_or_the_calls_of_the_method() {
    for size in [(860.0, 560.0), (1200.0, 760.0), (1800.0, 900.0)] {
        let (_dir, mut rt) = explore(size, None);
        change(&mut rt, |s, _| s.explaining = Some(true));
        show(&mut rt, flows());
        change(&mut rt, |s, tx| s.show_as_graph(true, tx));
        wait(&mut rt, |rt| rt.state.graph().is_some_and(|g| g.view.is_some()));
        assert!(has(&rt, "explainer") && has(&rt, "graph"));
        assert!(tree(&rt).contains("Related flows"));
        // A flow gone to from here is found in the graph, which is made anew for it.
        change(&mut rt, |s, tx| s.go_to_flow(1, tx));
        wait(&mut rt, |rt| rt.state.graph().is_some_and(|g| g.view.is_some() && g.chosen_item().is_some()));
        assert_eq!(chosen(&rt), 1);

        let node = |id: &str| Node { id: id.into(), label: format!("{id}()"), file: "app.go".into(), line: 4, ..Default::default() };
        let edge = |from: &str, to: &str| Edge { from: from.into(), to: to.into(), kind: "call".into() };
        let graph = Graph { nodes: ["main", "run", "stop"].map(node).to_vec(), edges: vec![edge("main", "run"), edge("run", "stop")], ..Default::default() };
        change(&mut rt, |s, tx| s.set_graph(graph, tx));
        wait(&mut rt, |rt| rt.state.graph().is_some_and(|g| g.view.is_some()));
        assert!(has(&rt, "explain-none-empty"), "no node is chosen yet");
        change(&mut rt, |s, tx| s.choose_node(Some(1), tx));
        assert!(tree(&rt).contains("1 caller of it, and it calls 1 method") && tree(&rt).contains("Next to it, 2"));
        change(&mut rt, |s, tx| s.go_to_node("stop", tx));
        assert_eq!(rt.state.graph().unwrap().chosen.as_deref(), Some("stop"));
        text(&mut rt, "b");
        assert_eq!(rt.state.graph().unwrap().chosen.as_deref(), Some("run"));
        if size.0 < 1700.0 {
            // The code comes in the place of the panel.
            text(&mut rt, "v");
            gone(&mut rt, "explainer");
            assert!(has(&rt, "code-path"));
        } else {
            assert!(has(&rt, "code-path"));
        }
    }
}
