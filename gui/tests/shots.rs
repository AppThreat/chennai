//! Pictures of the window over real projects, for looking at. They are not compared with
//! anything, so they are only made when asked for:
//!
//! ```text
//! CHENNAI_GUI_PROJECT=/path/of/a/copy CHENNAI_GUI_SHOTS=/path/for/the/pictures \
//!     cargo test --test shots -- --ignored --nocapture
//! ```
//!
//! The project is opened as the program opens it, which writes its analysis into it.

mod support;

use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::args::Args;
use chennai_gui::state::settings::Theme;
use chennai_gui::state::start::Phase;
use chennai_gui::state::{Section, State};
use rune::Runtime;
use std::path::PathBuf;

#[test]
#[ignore = "makes pictures of a real project; see the top of the file"]
fn write_the_screenshots() {
    let project = PathBuf::from(std::env::var_os("CHENNAI_GUI_PROJECT").expect("CHENNAI_GUI_PROJECT"));
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    let engine = std::env::var("CHENNAI_GUI_ENGINE").ok();
    // Added to the names, so that the pictures of an earlier run stay.
    let suffix = std::env::var("CHENNAI_GUI_SUFFIX").unwrap_or_default();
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
        state.settings.recent = vec![project.clone(), "/work/a/rather/long/way/down/to/the/sources/of/a-project-with-a-long-name".into()];
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();

        macro_rules! until {
            ($done:expr) => {
                for turn in 0.. {
                    stepper.step_frame().unwrap();
                    let rt = stepper.runtime_mut();
                    if turn > 2 && $done(rt) {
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
                std::fs::write(shots.join(format!("{name}-{}-{tag}{suffix}.png", $what)), png).unwrap();
            }};
        }
        macro_rules! act {
            ($change:expr) => {{
                let handle = stepper.runtime_mut().state.jobs.handle().unwrap();
                handle.update($change);
                for _ in 0..4 {
                    stepper.step_frame().unwrap();
                }
            }};
        }

        until!(|rt: &mut Runtime<State>| rt.state.jobs.handle().is_some());
        shot!("welcome");
        let path = project.clone();
        act!(move |s, _| chennai_gui::bridge::open(s, path));
        until!(|rt: &mut Runtime<State>| !rt.state.start.steps.is_empty());
        shot!("starting");
        until!(|rt: &mut Runtime<State>| {
            rt.state.question().is_some() || matches!(rt.state.start.phase, Phase::Failed(_) | Phase::Open)
        });
        if let Some(question) = stepper.runtime_mut().state.question().map(str::to_string) {
            // Making the analysis is agreed to; installing anything is not.
            let yes = !question.to_lowercase().contains("install");
            shot!("question");
            act!(move |s, tx| s.answer(yes, tx));
            shot!("analyzing");
            until!(|rt: &mut Runtime<State>| matches!(rt.state.start.phase, Phase::Failed(_) | Phase::Open));
        }
        if matches!(stepper.runtime_mut().state.start.phase, Phase::Failed(_)) {
            shot!("failed");
            continue;
        }
        until!(|rt: &mut Runtime<State>| {
            let done = rt.state.app().is_some_and(|a| {
                !matches!(a.findings.progress, chennai::findings::Progress::Waiting | chennai::findings::Progress::Running)
            });
            done && (rt.state.findings.doc.is_some() || rt.state.app().is_some_and(|a| a.findings.all.is_empty()))
        });
        act!(|s, _| s.toasts.clear());
        act!(|s, tx| s.select_step(usize::MAX, tx));
        shot!("findings");
        if let Some([x, y, w, h]) = stepper.runtime_mut().elements().iter().find(|e| e.key.as_deref() == Some("more-button")).map(|e| e.rect) {
            let rt = stepper.runtime_mut();
            rt.pointer_move(x + w / 2.0, y + h / 2.0);
            rt.pointer_down(x + w / 2.0, y + h / 2.0);
            rt.pointer_up(x + w / 2.0, y + h / 2.0);
            shot!("more");
            stepper.runtime_mut().key(rune::KeyEvent { key: rune::Key::Escape, mods: rune::Mods::default() });
        }
        use chennai_gui::state::findings::Tab;
        act!(|s, tx| s.show_tab(Tab::Explanation, tx));
        until!(|rt: &mut Runtime<State>| rt.state.findings.explanation.is_some() || rt.state.app().is_none_or(|a| a.findings.all.is_empty()));
        shot!("explanation");
        act!(|s, tx| s.show_tab(Tab::Evidence, tx));
        shot!("evidence");
        act!(|s, tx| {
            s.show_tab(Tab::Path, tx);
            s.move_finding(1, tx);
            let ids: Vec<String> = s.app().map_or_else(Vec::new, |a| a.findings.all.iter().take(3).map(|f| f.id.clone()).collect());
            ids.iter().for_each(|id| s.tick_finding(id));
        });
        shot!("ticked");
        act!(|s, tx| s.ask_reason(tx));
        shot!("dismiss");
        act!(|s, _| {
            s.findings.reason = None;
            s.findings.ticked.clear();
            s.open_palette();
        });
        shot!("palette");
        act!(|s, tx| {
            s.palette.open = None;
            s.findings.filter.text = "nothing has these words".into();
            s.filter_findings(tx);
        });
        shot!("empty");
        act!(|s, tx| {
            s.findings.filter.text.clear();
            s.filter_findings(tx);
            s.go(Section::Overview);
            s.toast("Copied as Markdown", tx);
        });
        shot!("toast");
    }
}
