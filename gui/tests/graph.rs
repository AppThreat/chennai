//! A result of Explore as a graph: the switch from its list, the keys along its edges, the code
//! of the chosen node, groups, search and what a screen reader is told.

mod support;

#[cfg(unix)]
use chennai::engine::Engine;
use chennai::model::{CallTreeNode, Cell, NodeDetail, ResultTable};
use chennai_gui::app::{MIN, app};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
#[cfg(unix)]
use support::program;

use chennai::graph::{Edge, Graph, Node};
use chennai::model::{Flow, FlowSet, FlowStep};
use chennai_gui::state::State;
use rune::{Key, Mods, Runtime};
use support::*;

fn step(kind: &str, line: i64, code: &str) -> FlowStep {
    FlowStep { kind: kind.into(), code: code.into(), method: "handler".into(), file: "app.go".into(), line, ..Default::default() }
}

fn flows() -> FlowSet {
    let flow = Flow {
        id: 1,
        source: "host".into(),
        sink: "exec.Command".into(),
        length: 3,
        steps: vec![
            step("source", 4, "r.URL.Query().Get(\"host\")"),
            step("sanitizer", 12, "clean(host)"),
            step("sink", 20, "exec.Command(cmd) // \u{202e}hidden"),
        ],
        ..Default::default()
    };
    FlowSet { title: "Data flows".into(), total: 1, shown: 1, offset: 0, limit: 0, capped: false, next_offset: None, flows: vec![flow] }
}

fn add(rt: &mut Runtime<State>, change: impl FnOnce(&mut State, &mut rune::Tx) + Send + 'static) {
    let handle = rt.state.jobs.handle().expect("a connected app");
    handle.update(move |s, tx| change(s, tx));
    settle(rt);
}

/// The window on Explore with a data flow.
fn explore() -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    section(&mut rt, '4');
    add(&mut rt, |s, _| s.explore.add_flows("dataflows", flows()));
    (dir, rt)
}

fn laid(rt: &mut Runtime<State>) {
    wait(rt, |rt| rt.state.graph().is_some_and(|g| g.view.is_some()));
}

fn chosen(rt: &Runtime<State>) -> Option<String> {
    rt.state.graph().and_then(|g| g.chosen.clone())
}

/// The `file:line` of the chosen node.
fn at(rt: &Runtime<State>) -> Option<String> {
    let shown = rt.state.graph()?;
    let item = &shown.view.as_ref()?.items[shown.chosen_item()?];
    Some(format!("{}:{}", item.file, item.line))
}

fn down(rt: &mut Runtime<State>) {
    let view = rt.state.graph().unwrap().view.clone().unwrap();
    press(rt, if view.down { Key::Down } else { Key::Right }, Mods::default());
}

#[test]
fn a_flow_is_shown_as_a_graph_with_its_code_and_the_keys_follow_its_edges() {
    let (_dir, mut rt) = explore();
    assert!(has(&rt, "as-1"), "no switch");
    text(&mut rt, "g");
    laid(&mut rt);
    assert!(has(&rt, "graph") && has(&rt, "gn-0") && has(&rt, "gn-2"));
    let told = tree(&rt);
    assert!(told.contains("source r.URL.Query().Get(\\\"host\\\"), app.go:4. Leads to clean(host)"), "{told}");
    assert!(told.contains("check clean(host)") && told.contains("Comes from clean(host)"), "{told}");
    // A character that is not seen is made visible.
    assert!(!told.contains('\u{202e}') && told.contains("exec.Command(cmd) // U+202Ehidden"), "{told}");
    // The chosen step of the list is the chosen node: the sink.
    assert_eq!(at(&rt).as_deref(), Some("app.go:20"));
    wait(&mut rt, |rt| rt.state.explore.doc.is_some());
    press(&mut rt, Key::Escape, Mods::default());
    assert_eq!(chosen(&rt), None);
    down(&mut rt);
    assert_eq!(at(&rt).as_deref(), Some("app.go:4"));
    down(&mut rt);
    down(&mut rt);
    assert_eq!(at(&rt).as_deref(), Some("app.go:20"));
    assert_eq!(rt.state.explore.spot.as_ref().and_then(|s| s.line), Some(20));
    assert!(tree(&rt).contains("Next to the chosen node"));
    press(&mut rt, Key::Enter, Mods::default());
    assert_eq!(rt.state.section, chennai_gui::state::Section::Files);
    section(&mut rt, '4');
    text(&mut rt, "g");
    assert!(rt.state.graph().is_none() && has(&rt, "explore-flows"));
    // The key that left the graph brings it back.
    text(&mut rt, "g");
    assert!(rt.state.graph().is_some());
}

#[test]
fn a_node_is_chosen_by_a_click_and_the_background_pans() {
    let (_dir, mut rt) = explore();
    add(&mut rt, |s, tx| s.show_as_graph(true, tx));
    laid(&mut rt);
    click(&mut rt, "gn-0");
    assert_eq!(at(&rt).as_deref(), Some("app.go:4"));
    let before = rect(&rt, "gn-0");
    let [x, y, _, h] = rect(&rt, "graph");
    for (from, by) in [((x + 10.0, y + h - 10.0), 40.0), ((before[0] + 30.0, before[1] + 20.0), 30.0)] {
        let start = rect(&rt, "gn-0")[0];
        rt.pointer_move(from.0, from.1);
        rt.pointer_down(from.0, from.1);
        rt.pointer_move(from.0 + by / 2.0, from.1);
        rt.pointer_move(from.0 + by, from.1);
        rt.pointer_up(from.0 + by, from.1);
        settle(&mut rt);
        assert!((rect(&rt, "gn-0")[0] - start - by).abs() < 2.0, "did not pan from {from:?}");
    }
    let wide = rect(&rt, "gn-0")[2];
    text(&mut rt, "+");
    assert!(rect(&rt, "gn-0")[2] > wide * 1.3);
    text(&mut rt, "0");
    assert!((rect(&rt, "gn-0")[2] - wide).abs() < 1.0);
}

/// Calls in a chain, a `per_file` of them in each file.
fn chain(nodes: usize, per_file: usize) -> Graph {
    let node = |i: usize| Node { id: format!("m{i}"), label: format!("call{i}"), kind: "method".into(), file: format!("src/f{}.go", i / per_file), line: 1, ..Default::default() };
    let edges = (1..nodes).map(|i| Edge { from: format!("m{}", i - 1), to: format!("m{i}"), kind: "call".into() }).collect();
    Graph { title: "Calls".into(), nodes: (0..nodes).map(node).collect(), edges, cut: false }
}

fn give(rt: &mut Runtime<State>, graph: Graph) {
    add(rt, |s, tx| s.set_graph(graph, tx));
    laid(rt);
}

fn items(rt: &Runtime<State>) -> usize {
    rt.state.graph().and_then(|g| g.view.as_ref()).map_or(0, |v| v.items.len())
}

#[test]
fn a_large_graph_starts_with_its_files_closed_and_a_click_opens_one() {
    let (_dir, mut rt) = explore();
    give(&mut rt, chain(400, 50));
    assert_eq!(items(&rt), 8);
    assert!(tree(&rt).contains("Grouped by file"));
    assert!(tree(&rt).contains("f0.go, 50 nodes"), "{}", tree(&rt));
    // The whole is too tall to be read when it is fitted, so its first group is in sight.
    let ([_, top, _, height], [_, y, _, h]) = (rect(&rt, "graph"), rect(&rt, "gn-0"));
    assert!(y >= top + 10.0 && y + h < top + height / 2.0, "{y} in {top} and {height}");
    click(&mut rt, "gn-0");
    wait(&mut rt, |rt| items(rt) == 57);
    // `o` closes the group of the chosen node again.
    add(&mut rt, |s, tx| s.choose_node(Some(0), tx));
    text(&mut rt, "o");
    wait(&mut rt, |rt| items(rt) == 8);
}

#[test]
fn a_graph_beyond_the_limit_says_how_many_nodes_are_not_shown() {
    let (_dir, mut rt) = explore();
    // A thousand files are more than are drawn.
    give(&mut rt, chain(2000, 2));
    let view = rt.state.graph().unwrap().view.clone().unwrap();
    assert_eq!(view.items.len(), 800);
    assert!(tree(&rt).contains(&format!("{} of 2000 nodes are not drawn", view.left_out)), "{}", tree(&rt));
}

#[test]
fn a_group_too_large_to_draw_stays_closed_and_says_why() {
    let (_dir, mut rt) = explore();
    give(&mut rt, chain(2000, 1000));
    add(&mut rt, |s, tx| s.toggle_node_group(0, tx));
    assert_eq!(items(&rt), 2);
    assert!(tree(&rt).contains("Opening it would draw more than 800 nodes"));
}

#[test]
fn the_search_goes_to_a_node_in_a_closed_group() {
    let (_dir, mut rt) = explore();
    give(&mut rt, chain(400, 50));
    text(&mut rt, "f");
    text(&mut rt, "call123");
    press(&mut rt, Key::Enter, Mods::default());
    wait(&mut rt, |rt| chosen(rt).as_deref() == Some("m123") && items(rt) == 57);
    let [x, y, w, h] = rect(&rt, "graph");
    let at = rt.state.graph().unwrap().chosen_item().unwrap();
    let node = rect(&rt, &format!("gn-{at}"));
    assert!(node[0] >= x && node[1] >= y && node[0] + node[2] <= x + w && node[1] + node[3] <= y + h, "not in sight: {node:?}");
}

#[test]
fn a_graph_too_large_to_read_opens_at_its_start_and_has_a_map() {
    let (_dir, mut rt) = explore();
    give(&mut rt, chain(100, 100));
    assert!(has(&rt, "graph-map"));
    let before = rt.state.graph().unwrap().camera.world_to_screen([0.0, 0.0]);
    let [x, y, w, h] = rect(&rt, "graph-map");
    rt.pointer_move(x + w * 0.9, y + h / 2.0);
    rt.pointer_down(x + w * 0.9, y + h / 2.0);
    rt.pointer_up(x + w * 0.9, y + h / 2.0);
    settle(&mut rt);
    assert_ne!(rt.state.graph().unwrap().camera.world_to_screen([0.0, 0.0]), before);
    text(&mut rt, "0");
    assert!(!has(&rt, "graph-map"), "the whole graph is in sight");
}

#[test]
fn the_palette_and_the_list_of_keys_name_what_the_graph_does() {
    let (_dir, mut rt) = explore();
    give(&mut rt, chain(3, 3));
    for (words, entry) in [("Graph or list", "Graph or list of the result (g)"), ("Fit the", "Fit the graph (0)"), ("Find a node", "Find a node in the graph (f)")] {
        add(&mut rt, |s, _| s.open_palette());
        text(&mut rt, words);
        assert!(tree(&rt).contains(entry), "no {entry}");
        press(&mut rt, Key::Escape, Mods::default());
    }
    text(&mut rt, "?");
    assert!(tree(&rt).contains("In a graph: follow edges"), "{}", tree(&rt));
}

fn table(title: &str, columns: [&str; 2], row: [&str; 2]) -> ResultTable {
    let row = row.map(|v| Cell { v: v.into(), k: String::new() }).to_vec();
    ResultTable { title: title.into(), columns: columns.map(String::from).to_vec(), rows: vec![row], total: 1, offset: 0 }
}

/// Explore with `table` and an engine that answers what a graph asks. It no longer has the result
/// of an expression, and with `old` it does not know the request.
#[cfg(unix)]
fn asking(table: ResultTable, kind: Option<&'static str>, old: bool) -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("engine");
    let graph = r#"{"nodes":[{"id":"7","label":"exec(x)","kind":"CALL","file":"app.go","line":20},{"id":"8","label":"run","kind":"METHOD","file":"app.go","line":4}],"edges":[{"from":"8","to":"7","kind":"call"}],"cut":false}"#;
    let answer = if old {
        r#"printf '{"id":%s,"ok":false,"error":"unknown command: graph"}\n' $id"#.to_string()
    } else {
        format!(
            r#"case "$line" in
                 *'"rerun":true'*|*'"kind"'*) printf '{{"id":%s,"ok":true,"data":{graph}}}\n' $id ;;
                 *) printf '{{"id":%s,"ok":true,"data":{{"kept":false}}}}\n' $id ;;
               esac"#
        )
    };
    let text = format!("#!/bin/sh\nwhile read -r line; do id=${{line#*\\\"id\\\":}}; id=${{id%%[,\\}}]*}}; {answer}\ndone\n");
    program::write(&script, text);
    // The program enters a context at its start, and the engine is started in one.
    chennai::shared::context::ProjectContext::user().enter();
    let mut asked = project(dir.path());
    asked.driver.app.engine = Some(Arc::new(Mutex::new(Engine::spawn(&script, None, &[]).unwrap())));
    asked.driver.app.finish_scan(Ok(chennai::findings::Outcome { findings: vec![], left_out: vec![], complete: true }));
    let mut rt = start(State::default());
    open(&mut rt, asked);
    section(&mut rt, '4');
    add(&mut rt, move |s, _| s.explore.add_table("asked", table, kind));
    (dir, rt)
}

#[cfg(unix)]
#[test]
fn the_nodes_of_a_query_are_a_graph_that_the_engine_is_asked_for() {
    let (_dir, mut rt) = asking(table("Methods", ["Name", "File"], ["run", "app.go"]), Some("methods"), false);
    assert!(has(&rt, "as-1"), "no switch");
    text(&mut rt, "g");
    laid(&mut rt);
    assert_eq!(items(&rt), 2);
    text(&mut rt, "g");
    assert!(rt.state.graph().is_none() && has(&rt, "table-title"));
}

#[cfg(unix)]
#[test]
fn an_expression_is_evaluated_again_for_its_graph_only_when_that_was_said() {
    let (_dir, mut rt) = asking(table("REPL: atom.call", ["_label", "code"], ["CALL", "exec(x)"]), None, false);
    text(&mut rt, "g");
    wait(&mut rt, |rt| has(rt, "export-evaluate"));
    assert!(tree(&rt).contains("To show its graph"));
    click(&mut rt, "export-cancel");
    wait(&mut rt, |rt| !has(rt, "export-evaluate"));
    assert!(rt.state.graph().is_none() && has(&rt, "table-title"));
    text(&mut rt, "g");
    wait(&mut rt, |rt| has(rt, "export-evaluate"));
    click(&mut rt, "export-evaluate");
    laid(&mut rt);
    assert_eq!(items(&rt), 2);
}

#[cfg(unix)]
#[test]
fn an_engine_that_cannot_give_a_graph_is_named_and_the_list_stays() {
    let (_dir, mut rt) = asking(table("Methods", ["Name", "File"], ["run", "app.go"]), Some("methods"), true);
    text(&mut rt, "g");
    wait(&mut rt, |rt| rt.state.toasts.iter().any(|t| t.text.contains("older than the window")));
    assert!(rt.state.graph().is_none() && has(&rt, "table-title"));
}

#[test]
fn callers_and_the_call_tree_of_a_method_are_graphs() {
    let (_dir, mut rt) = explore();
    add(&mut rt, |s, _| s.explore.add_table("callers", table("Calls", ["Caller", "Calls"], ["main", "run"]), None));
    text(&mut rt, "g");
    laid(&mut rt);
    assert!(items(&rt) == 2 && tree(&rt).contains("Comes from main"));
    assert!(tree(&rt).contains("The whole result"));
    text(&mut rt, "g");
    add(&mut rt, |s, _| {
        s.explore.add_table("methods", table("Methods", ["Name", "File"], ["run", "app.go"]), None);
        let node = |label: &str, depth| CallTreeNode { label: label.into(), depth, file: "app.go".into(), line: "4".into() };
        let detail = NodeDetail { call_tree: vec![node("run", 0), node("clean", 1), node("exec", 1)], ..Default::default() };
        s.explore.table_mut().unwrap().detail = Some(Arc::new(detail));
    });
    text(&mut rt, "t");
    laid(&mut rt);
    assert!(items(&rt) == 3 && rt.state.graph().unwrap().tree);
    assert!(tree(&rt).contains("2 calls below the method"));
    text(&mut rt, "g");
    assert!(rt.state.graph().is_none() && has(&rt, "table-title"));
}

#[test]
fn a_small_window_shows_the_graph_alone_until_its_code_is_asked_for() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start_sized(MIN);
    open(&mut rt, scanned(dir.path()));
    section(&mut rt, '4');
    add(&mut rt, |s, tx| {
        s.explore.add_flows("dataflows", flows());
        s.show_as_graph(true, tx);
    });
    laid(&mut rt);
    let alone = rect(&rt, "graph")[3];
    assert!(!has(&rt, "code-path") && alone > MIN.1 * 0.5, "{alone}");
    text(&mut rt, "v");
    wait(&mut rt, |rt| has(rt, "code-path"));
    assert!(rect(&rt, "graph")[3] < alone - 80.0);
}

/// Without a graphics adapter this says so and passes.
#[test]
fn pointing_at_a_node_dims_what_is_not_connected_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut stepper = match app(State::default()).headless_stepper(Default::default()) {
        Ok(stepper) => stepper,
        Err(why) => return eprintln!("nothing is drawn here: {why}"),
    };
    macro_rules! until {
        ($done:expr) => {
            for turn in 0.. {
                stepper.step_frame().unwrap();
                if turn > 30 && $done(stepper.runtime_mut()) {
                    break;
                }
                assert!(turn < 2000, "it did not happen");
                std::thread::sleep(std::time::Duration::from_millis(3));
            }
        };
    }
    until!(|rt: &mut Runtime<State>| rt.state.jobs.handle().is_some());
    let project = scanned(dir.path());
    let handle = stepper.runtime_mut().state.jobs.handle().unwrap();
    handle.update(move |s, tx| {
        s.opened(project, tx);
        s.go(chennai_gui::state::Section::Explore);
        s.explore.add_flows("flows", flows());
        let node = |id: &str| Node { id: id.into(), label: format!("node {id}"), kind: "method".into(), ..Default::default() };
        let edges = vec![Edge { from: "a".into(), to: "b".into(), kind: "call".into() }];
        s.set_graph(Graph { nodes: vec![node("a"), node("b"), node("c")], edges, ..Default::default() }, tx);
    });
    until!(|rt: &mut Runtime<State>| rt.state.graph().is_some_and(|g| g.view.is_some()));
    let place = |rt: &Runtime<State>, id: &str| {
        let view = rt.state.graph().unwrap().view.clone().unwrap();
        rect(rt, &format!("gn-{}", view.items.iter().position(|i| i.id == id).unwrap()))
    };
    let (a, c) = (place(stepper.runtime_mut(), "a"), place(stepper.runtime_mut(), "c"));
    macro_rules! lone {
        () => {{
            let picture = stepper.read_rgba_buffer().unwrap();
            let [x, y, w, h] = c.map(|v| v as usize);
            let rows = (y..y + h).map(|row| (row * picture.width as usize + x) * 4);
            rows.flat_map(|from| picture.bytes[from..from + w * 4].to_vec()).collect::<Vec<u8>>()
        }};
    }
    let before = lone!();
    stepper.runtime_mut().pointer_move(a[0] + a[2] / 2.0, a[1] + a[3] / 2.0);
    until!(|rt: &mut Runtime<State>| rt.state.graph().is_some_and(|g| g.over.is_some()));
    assert!(lone!() != before, "the node on its own was not dimmed");
}
