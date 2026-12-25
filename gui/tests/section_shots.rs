//! Pictures of the Overview, Files and Components sections over real projects, for looking at.
//! They are made when asked for, as those of `shots.rs` are:
//!
//! ```text
//! CHENNAI_GUI_PROJECT=/path/of/a/copy CHENNAI_GUI_SHOTS=/path/for/the/pictures \
//!     cargo test --test section_shots -- --ignored --nocapture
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
fn write_the_screenshots_of_the_sections() {
    let project = PathBuf::from(std::env::var_os("CHENNAI_GUI_PROJECT").expect("CHENNAI_GUI_PROJECT"));
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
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
        let mut state = State::new(Args { engine: std::env::var("CHENNAI_GUI_ENGINE").ok(), ..Default::default() });
        state.settings.theme = theme;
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
        macro_rules! act {
            ($change:expr) => {{
                let handle = stepper.runtime_mut().state.jobs.handle().unwrap();
                handle.update($change);
                for _ in 0..8 {
                    stepper.step_frame().unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }};
        }
        macro_rules! shot {
            ($what:expr) => {{
                act!(|s, _| s.toasts.clear());
                for _ in 0..60 {
                    stepper.step_frame().unwrap();
                }
                let picture = stepper.read_rgba_buffer().unwrap();
                let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
                std::fs::write(shots.join(format!("{name}-{}-{tag}.png", $what)), png).unwrap();
            }};
        }

        until!(|rt: &mut Runtime<State>| rt.state.jobs.handle().is_some());
        let path = project.clone();
        act!(move |s, _| chennai_gui::bridge::open(s, path));
        until!(|rt: &mut Runtime<State>| {
            rt.state.question().is_some() || matches!(rt.state.start.phase, Phase::Failed(_) | Phase::Open)
        });
        if let Some(question) = stepper.runtime_mut().state.question().map(str::to_string) {
            let yes = !question.to_lowercase().contains("install");
            act!(move |s, tx| s.answer(yes, tx));
            until!(|rt: &mut Runtime<State>| matches!(rt.state.start.phase, Phase::Failed(_) | Phase::Open));
        }
        assert!(matches!(stepper.runtime_mut().state.start.phase, Phase::Open));
        until!(|rt: &mut Runtime<State>| {
            rt.state.app().is_some_and(|a| {
                !matches!(a.findings.progress, chennai::findings::Progress::Waiting | chennai::findings::Progress::Running)
            })
        });

        act!(|s, _| s.go(Section::Overview));
        shot!("overview");
        act!(|_, tx| tx.scroll_to_instant("overview", 0.0, 4000.0));
        shot!("overview-end");

        act!(|s, _| s.go(Section::Files));
        until!(|rt: &mut Runtime<State>| rt.state.files.tree.is_some());
        shot!("files-nothing");
        let busiest = stepper.runtime_mut().state.overview.facts.files.first().map(|f| f.0.clone());
        if let Some(file) = busiest {
            act!(move |s, _| s.open_code(&file, None));
            until!(|rt: &mut Runtime<State>| rt.state.files.doc.is_some());
            act!(|s, tx| s.next_finding_here(true, tx));
            shot!("files");
            act!(|s, _| s.only_with_findings());
            shot!("files-only");
            act!(|s, _| {
                s.only_with_findings();
                s.files.filter = rune::TextEdit::new("nothing has these words");
                s.files.list();
            });
            shot!("files-empty");
        }

        act!(|s, _| s.go(Section::Components));
        until!(|rt: &mut Runtime<State>| !rt.state.components.reading);
        shot!("components");
        // A package that the code uses, when there is one.
        act!(|s, tx| {
            let listed = s.components.listed.clone();
            for &at in listed.iter() {
                s.choose_component(at, tx);
                if !s.components.used.is_empty() {
                    tx.scroll_into_view_in("components", format!("line-{at}"));
                    break;
                }
            }
        });
        shot!("components-used");
        act!(|_, tx| tx.scroll_to_instant("component-detail", 0.0, 260.0));
        shot!("components-used-more");
    }
}
