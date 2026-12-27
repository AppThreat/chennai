//! Pictures of graphs and of the palette over a blurred window, for looking at. They are only
//! made when asked for:
//!
//! ```text
//! CHENNAI_GUI_SHOTS=/path/for/the/pictures cargo test --test shots_graph -- --ignored
//! ```

mod support;

use chennai::graph::{Edge, Graph, Node};
use chennai::model::{Flow, FlowSet, FlowStep};
use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::state::settings::Theme;
use chennai_gui::state::{Section, State};
use rune::Runtime;
use std::path::{Path, PathBuf};
use support::*;

const HANDLER: &str = r#"package main

import (
	"database/sql"
	"net/http"
	"os/exec"
)

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	name := r.URL.Query().Get("name")
	if !allowed(host) {
		http.Error(w, "no", 403)
		return
	}
	target := normalise(host)
	command := "ping -c 1 " + target
	out, err := exec.Command("sh", "-c", command).Output()
	if err != nil {
		log(err)
	}
	query := "select id from hosts where name = '" + name + "'"
	rows, _ := db.Query(query)
	render(w, out, rows)
}
"#;

fn step(kind: &str, file: &str, line: i64, code: &str) -> FlowStep {
    FlowStep { kind: kind.into(), code: code.into(), method: "ping".into(), file: file.into(), line, ..Default::default() }
}

fn flows() -> FlowSet {
    let flow = |id, steps: Vec<FlowStep>, sink: &str| Flow { id, source: "query".into(), sink: sink.into(), length: steps.len() as i64, steps, ..Default::default() };
    let one = vec![
        step("source", "handler.go", 10, "host := r.URL.Query().Get(\"host\")"),
        step("sanitizer", "handler.go", 12, "allowed(host)"),
        step("propagation", "handler.go", 16, "target := normalise(host)"),
        step("external", "strings.go", 8, "strings.ToLower(value)"),
        step("propagation", "handler.go", 17, "command := \"ping -c 1 \" + target"),
        step("sink", "handler.go", 18, "exec.Command(\"sh\", \"-c\", command)"),
    ];
    let two = vec![
        step("source", "handler.go", 11, "name := r.URL.Query().Get(\"name\")"),
        step("propagation", "handler.go", 22, "query := \"select id ... '\" + name + \"'\""),
        step("sink", "handler.go", 23, "db.Query(query)"),
    ];
    let three = vec![
        step("source", "handler.go", 10, "host := r.URL.Query().Get(\"host\")"),
        step("propagation", "handler.go", 16, "target := normalise(host)"),
        step("sink", "handler.go", 20, "log(err)"),
    ];
    let flows = vec![flow(1, one, "exec.Command"), flow(2, two, "db.Query"), flow(3, three, "log")];
    FlowSet { title: "Data flows".into(), total: 3, shown: 3, offset: 0, limit: 0, capped: false, next_offset: None, flows }
}

/// A call graph in which each function calls some of those after it.
fn calls(nodes: usize, files: usize) -> Graph {
    let names = ["handle", "parse", "validate", "load", "render", "query", "encode", "write", "check", "fetch"];
    let things = ["User", "Order", "Token", "Config", "Report", "Session"];
    let name = |i: usize| format!("{}{}", names[i % names.len()], things[(i / 3) % things.len()]);
    let file = |i: usize| format!("pkg/{}/{}.go", ["api", "auth", "store", "view"][i % files % 4], things[i % files % 6].to_lowercase());
    let node = |i: usize| Node {
        id: format!("m{i}"),
        label: name(i),
        kind: match i {
            0 => "source".into(),
            i if i + 1 == nodes => "sink".into(),
            i if i % 23 == 11 => "sanitizer".into(),
            _ => "method".into(),
        },
        file: file(i),
        line: (10 + i * 3 % 40) as u32,
        more: Vec::new(),
    };
    let mut edges = Vec::new();
    for i in 1..nodes {
        edges.push(Edge { from: format!("m{}", (i - 1) / 3), to: format!("m{i}"), kind: "call".into() });
        if i % 7 == 0 && i + 5 < nodes {
            edges.push(Edge { from: format!("m{i}"), to: format!("m{}", i + 5), kind: "call".into() });
        }
    }
    Graph { title: "Calls from handleUser".into(), nodes: (0..nodes).map(node).collect(), edges, cut: false }
}

fn source(root: &Path) {
    std::fs::write(root.join("handler.go"), HANDLER).unwrap();
    std::fs::write(root.join("strings.go"), "package main\n\nfunc normalise(value string) string {\n\treturn strings.ToLower(value)\n}\n").unwrap();
    let body: String = (1..80).map(|i| format!("func line{i}() {{ call{i}() }}\n")).collect();
    for i in 0..24 {
        let file = calls(60, 6).nodes[i % 60].file.clone();
        std::fs::create_dir_all(root.join(&file).parent().unwrap()).unwrap();
        std::fs::write(root.join(file), &body).unwrap();
    }
}

#[test]
#[ignore = "makes pictures; see the top of the file"]
fn write_the_screenshots_of_graphs() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    std::fs::create_dir_all(&shots).unwrap();
    for (theme, size, tag) in [
        (Theme::Light, SIZE, "light"),
        (Theme::Dark, SIZE, "dark"),
        (Theme::Light, MIN, "light-small"),
        (Theme::Dark, MIN, "dark-small"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        source(dir.path());
        let mut state = State::default();
        state.settings.theme = theme;
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();
        macro_rules! frames {
            ($count:expr) => {
                for _ in 0..$count {
                    stepper.step_frame().unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            };
        }
        macro_rules! act {
            ($change:expr) => {{
                let handle = stepper.runtime_mut().state.jobs.handle().unwrap();
                handle.update($change);
                frames!(12);
            }};
        }
        macro_rules! until {
            ($done:expr) => {
                for turn in 0.. {
                    frames!(1);
                    if $done(stepper.runtime_mut()) {
                        break;
                    }
                    assert!(turn < 3000, "it did not happen");
                }
            };
        }
        macro_rules! shot {
            ($what:expr) => {{
                frames!(60);
                let picture = stepper.read_rgba_buffer().unwrap();
                let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
                std::fs::write(shots.join(format!("{}-{tag}.png", $what)), png).unwrap();
            }};
        }
        until!(|rt: &mut Runtime<State>| rt.state.jobs.handle().is_some());
        let project = scanned(dir.path());
        act!(move |s, tx| s.opened(project, tx));
        act!(|s, _| {
            s.go(Section::Explore);
            s.explore.add_flows("dataflows", flows());
            s.toasts.clear();
        });
        act!(|s, tx| s.show_as_graph(true, tx));
        until!(|rt: &mut Runtime<State>| rt.state.graph().is_some_and(|g| g.view.is_some()));
        shot!("flow");
        act!(|s, tx| {
            s.over_graph(Some(chennai_gui::state::graph::Over::Item(2)));
            let _ = tx;
        });
        shot!("flow-hover");
        act!(|s, tx| {
            s.over_graph(None);
            s.set_graph(calls(60, 6), tx);
        });
        until!(|rt: &mut Runtime<State>| rt.state.graph().is_some_and(|g| g.view.is_some()));
        shot!("calls");
        act!(|s, tx| s.choose_node(Some(1), tx));
        act!(|s, tx| s.zoom_graph(1.7, tx));
        shot!("calls-zoomed");
        act!(|s, tx| s.set_graph(calls(600, 24), tx));
        until!(|rt: &mut Runtime<State>| rt.state.graph().is_some_and(|g| g.view.is_some()));
        shot!("grouped");
        act!(|s, tx| s.toggle_node_group(1, tx));
        until!(|rt: &mut Runtime<State>| rt.state.graph().is_some_and(|g| g.view.as_ref().is_some_and(|v| v.items.len() > 30)));
        shot!("grouped-open");
        act!(|s, _| s.open_palette());
        shot!("palette");
        act!(|s, _| {
            s.palette.open = None;
            s.keys_shown = true;
        });
        shot!("keys");
    }
}
