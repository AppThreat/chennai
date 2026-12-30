//! Pictures of the panel that explains a flow, for looking at. They are only made when asked for:
//!
//! ```text
//! CHENNAI_GUI_SHOTS=/path/for/the/pictures cargo test --test shots_explainer -- --ignored
//! ```

mod support;
#[path = "support/model.rs"]
mod model;

use chennai::agent::explain_flow::Answer;
use chennai::app::App;
use chennai::config::Config;
use chennai::graph::{Edge, Graph, Node};
use chennai::model::{Flow, FlowSet, FlowStep};
use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::state::settings::Theme;
use chennai_gui::state::{Section, State};
use rune::Runtime;
use std::path::PathBuf;
use support::*;

fn flows() -> FlowSet {
    let step = |kind: &str, line: i64, code: &str| FlowStep {
        kind: kind.into(),
        code: code.into(),
        method: "handler".into(),
        file: "app.go".into(),
        line,
        ..Default::default()
    };
    let start = || step("source", 4, "host := r.URL.Query().Get(\"host\")");
    let end = || step("sink", 20, "exec.Command(\"sh\", \"-c\", cmd)");
    let flow = |id, source: &str, sink: &str, steps: Vec<FlowStep>| Flow {
        id,
        source: source.into(),
        sink: sink.into(),
        source_tags: vec!["framework-input".into()],
        length: steps.len() as i64,
        steps,
        ..Default::default()
    };
    let flows = vec![
        flow(1, "host", "exec.Command", vec![start(), step("", 9, "cmd := \"ping \" + host"), step("check", 12, "allowed(cmd)"), end()]),
        Flow { sub_flow_of: Some(1), ..flow(2, "cmd", "exec.Command", vec![step("source", 9, "cmd := \"ping \" + host"), end()]) },
        flow(3, "name", "exec.Command", vec![step("source", 30, "name := r.FormValue(\"name\")"), end()]),
        flow(4, "host", "log", vec![start(), step("sink", 25, "log(host)")]),
        flow(5, "user", "render", vec![step("source", 40, "user := session.User()"), step("", 12, "allowed(user)"), step("sink", 44, "render(user)")]),
    ];
    FlowSet { title: "Data flows".into(), total: 5, shown: 5, flows, ..Default::default() }
}

fn calls() -> Graph {
    let node = |(id, line): (&str, u32)| Node { id: id.into(), label: format!("{id}()"), kind: "method".into(), file: "app.go".into(), line, more: Vec::new() };
    let nodes = [("main", 2), ("serve", 6), ("handler", 10), ("allowed", 20), ("normalise", 25), ("run", 30), ("log", 40)];
    let edge = |(from, to): (&str, &str)| Edge { from: from.into(), to: to.into(), kind: "call".into() };
    let edges = [("main", "serve"), ("serve", "handler"), ("main", "handler"), ("handler", "allowed"), ("handler", "normalise"), ("handler", "run"), ("run", "log")];
    Graph { title: "Calls".into(), nodes: nodes.map(node).to_vec(), edges: edges.map(edge).to_vec(), cut: false }
}

#[test]
#[ignore = "makes pictures; see the top of the file"]
fn write_the_screenshots_of_the_explanation() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    std::fs::create_dir_all(&shots).unwrap();
    for (theme, size, tag, with_model) in [
        (Theme::Light, SIZE, "light", true),
        (Theme::Dark, SIZE, "dark", true),
        (Theme::Dark, (1600.0, 900.0), "dark-wide", true),
        (Theme::Light, MIN, "light-small", true),
        (Theme::Light, SIZE, "light-no-model", false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut state = State::default();
        state.settings.theme = theme;
        state.explaining = Some(true);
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
        let mut project = scanned(dir.path());
        if with_model {
            let (openai, name) = (Some("openai"), Some("made-up"));
            let address = model::server();
            let config = Config::load_with_base_url(openai, name, name, Some(&address), true, None, false, None, None, None);
            let mut core = App::new(None, "demo".into(), Default::default(), None);
            std::mem::swap(&mut core, &mut project.driver.app);
            core.enable_agent();
            core.waker = stepper.runtime_mut().state.waker.clone();
            let reports = dir.path().join(".chen/chennai-reports");
            project.driver = chennai::driver::Driver::new(core, config, Some(dir.path().display().to_string()), reports);
        }
        act!(move |s, tx| s.opened(project, tx));
        act!(|s, tx| {
            s.go(Section::Explore);
            s.explore.add_flows("dataflows", flows());
            s.choose_flow(0, tx);
            s.toasts.clear();
        });
        shot!("flow");
        if with_model {
            act!(|s, tx| s.ask_explainer(tx));
            until!(|rt: &mut Runtime<State>| rt.state.explained().is_some_and(|e| matches!(rt.state.explanation(&e), Some(Answer::Done { .. }))));
            shot!("flow-explained");
        }
        act!(|s, tx| s.show_as_graph(true, tx));
        until!(|rt: &mut Runtime<State>| rt.state.graph().is_some_and(|g| g.view.is_some()));
        shot!("graph-of-flows");
        act!(|s, tx| s.set_graph(calls(), tx));
        until!(|rt: &mut Runtime<State>| rt.state.graph().is_some_and(|g| g.view.is_some()));
        act!(|s, tx| s.choose_node(Some(2), tx));
        shot!("calls");
    }
}
