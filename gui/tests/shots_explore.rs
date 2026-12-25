//! Pictures of Explore and Agent over real projects, for looking at. They are only made when asked
//! for:
//!
//! ```text
//! CHENNAI_GUI_PROJECT=/path/of/a/copy CHENNAI_GUI_SHOTS=/path/for/the/pictures \
//!     cargo test --test shots_explore -- --ignored --nocapture
//! ```
//!
//! The project is opened as the program opens it, which writes its analysis into it. No model is
//! asked: the conversation of the Agent pictures is made up.

mod support;

use chennai::app::AgentEntry;
use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::args::Args;
use chennai_gui::state::settings::Theme;
use chennai_gui::state::start::Phase;
use chennai_gui::state::{Section, State};
use rune::Runtime;
use std::path::PathBuf;

/// A conversation as a run leaves it, about a file of the project.
fn conversation(file: &str) -> Vec<AgentEntry> {
    let answer = format!(
        "## Command execution\n\nThe request parameter reaches a shell in `{file}:20`. The flow is short:\n\n\
         1. The handler reads the parameter.\n2. It is joined into a command line and run.\n\n\
         ```java\nString cmd = request.getParameter(\"cmd\");\nRuntime.getRuntime().exec(cmd);\n```\n\n\
         | Where | What |\n|---|---|\n| {file}:20 | the sink |\n| {file}:12 | the source |\n\n\
         Pass the values as separate arguments. See [the advisory](https://example.invalid/a).\n"
    );
    vec![
        AgentEntry::UserQuery("Where can input from a request run a command?".into()),
        AgentEntry::Thinking("The sinks of command execution come first, then the flows into them.".into()),
        AgentEntry::Text("I will look at the data flows first.\n".into()),
        AgentEntry::ToolCall {
            _id: "1".into(),
            name: "atom_dataflows".into(),
            input: serde_json::json!({"sink": ".*exec.*", "limit": 20}),
            result: Some("2 flows\nflow 1: getParameter -> exec".into()),
            is_error: false,
        },
        AgentEntry::ToolCall {
            _id: "2".into(),
            name: "read_file".into(),
            input: serde_json::json!({"path": file}),
            result: Some("10\tString cmd = request.getParameter(\"cmd\");".into()),
            is_error: false,
        },
        AgentEntry::Text(answer),
        AgentEntry::Usage { input_tokens: 18_234, output_tokens: 1_204 },
        AgentEntry::Done,
    ]
}

#[test]
#[ignore = "makes pictures of a real project; see the top of the file"]
fn write_the_screenshots_of_explore_and_agent() {
    let project = PathBuf::from(std::env::var_os("CHENNAI_GUI_PROJECT").expect("CHENNAI_GUI_PROJECT"));
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    let engine = std::env::var("CHENNAI_GUI_ENGINE").ok();
    std::fs::create_dir_all(&shots).unwrap();
    let name = project.file_name().unwrap().to_string_lossy().into_owned();
    let _process = chennai::startup::prepare_process(None, || {}).unwrap();
    chennai::startup::use_rules(&[]).unwrap();

    for (theme, size, tag) in [
        (Theme::Light, SIZE, "light"),
        (Theme::Dark, SIZE, "dark"),
        (Theme::Light, MIN, "light-small"),
        (Theme::Dark, MIN, "dark-small"),
    ] {
        let mut state = State::new(Args { engine: engine.clone(), ..Default::default() });
        state.settings.theme = theme;
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();

        macro_rules! until {
            ($done:expr) => {
                for turn in 0.. {
                    stepper.step_frame().unwrap();
                    let rt = stepper.runtime_mut();
                    if turn > 4 && $done(rt) {
                        break;
                    }
                    assert!(turn < 60_000, "it did not happen");
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            };
        }
        macro_rules! shot {
            ($what:expr) => {{
                for _ in 0..90 {
                    stepper.step_frame().unwrap();
                }
                let picture = stepper.read_rgba_buffer().unwrap();
                let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
                std::fs::write(shots.join(format!("{name}-{}-{tag}.png", $what)), png).unwrap();
            }};
        }
        macro_rules! act {
            ($change:expr) => {{
                let handle = stepper.runtime_mut().state.jobs.handle().unwrap();
                handle.update($change);
                for _ in 0..6 {
                    stepper.step_frame().unwrap();
                }
            }};
        }
        // Run a line and wait for what comes of it.
        macro_rules! run {
            ($line:expr) => {{
                act!(|s, tx| {
                    s.explore.line.text = $line.into();
                    s.submit_line(tx);
                    s.go(Section::Explore);
                });
                until!(|rt: &mut Runtime<State>| rt.state.app().is_some_and(|a| a.pending.is_none()));
                for _ in 0..30 {
                    stepper.step_frame().unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                act!(|s, _| s.toasts.clear());
                let app = stepper.runtime_mut().state.app().unwrap();
                eprintln!(
                    "{name} {}: status {:?}, rows {:?}, flows {:?}, failure {:?}",
                    $line,
                    app.status,
                    app.output.as_ref().map(|t| (t.columns.clone(), t.rows.len())),
                    app.flows.as_ref().map(|f| f.flows.len()),
                    app.failure.as_ref().map(|f| f.message.lines().next().unwrap_or_default().to_string())
                );
            }};
        }

        until!(|rt: &mut Runtime<State>| rt.state.jobs.handle().is_some());
        let path = project.clone();
        act!(move |s, _| chennai_gui::bridge::open(s, path));
        until!(|rt: &mut Runtime<State>| {
            rt.state.start.question.is_some() || matches!(rt.state.start.phase, Phase::Failed(_) | Phase::Open)
        });
        if let Some(question) = &stepper.runtime_mut().state.start.question {
            let yes = !question.text.to_lowercase().contains("install");
            act!(move |s, _| s.start.answer(yes));
            until!(|rt: &mut Runtime<State>| matches!(rt.state.start.phase, Phase::Failed(_) | Phase::Open));
        }
        assert!(!matches!(stepper.runtime_mut().state.start.phase, Phase::Failed(_)), "the start failed");
        until!(|rt: &mut Runtime<State>| {
            rt.state.app().is_some_and(|a| {
                a.init_phase == chennai::app::InitPhase::Ready
                    && !matches!(a.findings.progress, chennai::findings::Progress::Waiting | chennai::findings::Progress::Running)
            })
        });
        act!(|s, _| {
            s.go(Section::Explore);
            s.toasts.clear();
        });
        shot!("explore-start");

        run!("dataflows");
        shot!("explore-flows");
        act!(|s, tx| s.move_flow(1, tx));
        act!(|s, tx| s.move_flow_step(-1, tx));
        shot!("explore-flow-step");

        run!("endpoints");
        shot!("explore-endpoints");
        act!(|s, tx| s.choose_row(0, tx));
        for _ in 0..60 {
            stepper.step_frame().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        shot!("explore-endpoint-row");

        if stepper.runtime_mut().state.app().is_some_and(|a| a.engine.is_some()) {
            run!("atom.method");
            act!(|s, tx| {
                s.explore.line.text.clear();
                s.sort_table("c0", rune_kit::SortDir::Ascending);
                if let Some(t) = s.explore.table_mut() {
                    t.filter.text = "exec".into();
                }
                s.filter_table(tx);
            });
            act!(|s, tx| {
                let row = s.explore.table().and_then(|t| t.order.first().copied()).unwrap_or(0);
                s.choose_row(row, tx);
            });
            for _ in 0..200 {
                stepper.step_frame().unwrap();
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            shot!("explore-methods-row");
            run!("atom.method.nmae");
            shot!("explore-failure");
        }
        run!("packages");
        shot!("explore-packages");
        act!(|s, tx| {
            s.explore.line.focused = true;
            tx.focus("explore-line", false);
            s.explore.line.text = "ca".into();
            s.line_changed();
        });
        shot!("explore-completion");

        act!(|s, tx| {
            s.explore.line.text.clear();
            s.explore.suggestions = None;
            s.go(Section::Agent);
            tx.focus("question", false);
        });
        shot!("agent-no-model");
        let file = stepper
            .runtime_mut()
            .state
            .explore
            .spot
            .as_ref()
            .map_or_else(|| "README.md".to_string(), |s| s.file.clone());
        act!(|s, _| {
            if let Some(project) = &mut s.project {
                project.driver.app.enable_agent();
            }
        });
        shot!("agent-start");
        act!(|s, _| {
            s.agent.question.text = "/".into();
        });
        shot!("agent-commands");
        act!(move |s, _| {
            s.agent.question.text.clear();
            if let Some(project) = &mut s.project {
                let app = &mut project.driver.app;
                app.agent_transcript = conversation(&file);
                app.agent_total_in = 18_234;
                app.agent_total_out = 1_204;
                app.report_path = Some(project.path.join(".chen/chennai-reports/chennai_report_20261225_101500.md"));
            }
            s.refresh();
        });
        shot!("agent-answer");
        act!(|s, _| {
            s.toggle_block(1);
            s.toggle_block(3);
        });
        act!(|_, tx| tx.scroll_to_y("transcript", 0.0));
        shot!("agent-tools");
        act!(|s, _| s.link = Some("https://example.invalid/advisory?id=1&from=answer".into()));
        shot!("agent-link");
    }
}
