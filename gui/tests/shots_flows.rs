//! Pictures of data flows, as a list and as a graph, and of the path of a finding, for looking at.
//! They are only made when asked for:
//!
//! ```text
//! CHENNAI_GUI_SHOTS=/path/for/the/pictures cargo test --test shots_flows -- --ignored
//! ```

mod support;

use chennai::model::{Flow, FlowSet, FlowStep};
use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::state::settings::Theme;
use chennai_gui::state::{Section, State};
use rune::Runtime;
use std::path::PathBuf;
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
    // The flow of a finding of the scan.
    let four = vec![step("source", "app.go", 4, "r.URL.Query().Get(\"host\")"), step("sink", "app.go", 20, "exec.Command(\"sh\", \"-c\", cmd)")];
    let flows = vec![flow(1, one, "exec.Command"), flow(2, two, "db.Query"), flow(3, three, "log"), flow(4, four, "exec.Command")];
    FlowSet { title: "Data flows".into(), total: 4, shown: 4, offset: 0, limit: 0, capped: false, next_offset: None, flows }
}

#[test]
#[ignore = "makes pictures; see the top of the file"]
fn write_the_screenshots_of_flows() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    std::fs::create_dir_all(&shots).unwrap();
    for (theme, size, tag) in [
        (Theme::Light, SIZE, "light"),
        (Theme::Dark, SIZE, "dark"),
        (Theme::Light, MIN, "light-small"),
        (Theme::Dark, MIN, "dark-small"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("handler.go"), HANDLER).unwrap();
        std::fs::write(dir.path().join("strings.go"), "package strings\n".repeat(12)).unwrap();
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
        act!(|s, _| s.go(Section::Findings));
        shot!("finding");
        act!(|s, tx| {
            s.go(Section::Explore);
            s.explore.add_flows("dataflows", flows());
            s.choose_flow(0, tx);
            s.toasts.clear();
        });
        until!(|rt: &mut Runtime<State>| rt.state.explore.doc.is_some());
        shot!("list");
        act!(|s, _| {
            s.tick_flow(0);
            s.tick_flow(1);
            s.tick_flow(3);
        });
        shot!("ticked");
        act!(|s, tx| s.ask_flow_reason(tx));
        shot!("dismiss");
        act!(|s, tx| {
            s.explore.flow_reason.as_mut().unwrap().text = rune::TextEdit::new("only used by tests");
            s.dismiss_flows_with_reason(tx);
            s.toggle_aside(tx);
            s.toasts.clear();
        });
        shot!("aside");
        act!(|s, tx| {
            s.choose_flow(2, tx);
            s.toggle_explainer(tx);
        });
        shot!("explained");
        act!(|s, tx| {
            s.toggle_explainer(tx);
            s.toggle_aside(tx);
            s.app_mut().unwrap().undo_flows();
            s.command(tx, |_| {});
            s.choose_flow(0, tx);
        });
        frames!(30);
        act!(|s, tx| s.show_as_graph(true, tx));
        until!(|rt: &mut Runtime<State>| rt.state.graph().is_some_and(|g| g.view.is_some()));
        shot!("graph");
        act!(|s, tx| {
            let line = |line| move |i: &chennai_gui::state::graph::Item| i.line == line;
            let items = &s.graph().unwrap().view.as_ref().unwrap().items;
            let (sink, shared) = (items.iter().position(line(20)), items.iter().position(line(16)));
            s.choose_node(sink, tx);
            s.choose_node(shared, tx);
        });
        shot!("graph-node");
        act!(|s, tx| s.ask_flow_reason(tx));
        shot!("graph-dismiss");
        act!(|s, _| s.explore.flow_reason = None);
        act!(|s, tx| s.toggle_flow_scope(tx));
        until!(|rt: &mut Runtime<State>| rt.state.graph().is_some_and(|g| g.view.is_some()));
        shot!("graph-one");
    }
}
