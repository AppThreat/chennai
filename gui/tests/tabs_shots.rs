//! Pictures of the strip of tabs and of the settings page, for looking at. They are not compared with anything, so they
//! are only made when asked for:
//!
//! ```text
//! CHENNAI_GUI_SHOTS=/path/for/the/pictures cargo test --test tabs_shots -- --ignored
//! ```

mod support;
#[path = "support/model.rs"]
mod model;

use chennai::config::Config;
use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::state::settings::Theme;
use chennai_gui::state::agent::Mark;
use chennai_gui::state::explore::Restored;
use chennai_gui::state::{Section, State};
use model::server;
use rune::Tx;
use std::path::PathBuf;
use support::*;

macro_rules! frames {
    ($stepper:ident) => {
        for _ in 0..90 {
            $stepper.step_frame().unwrap();
        }
    };
}

/// Write the window as it is now, light and dark.
macro_rules! picture {
    ($stepper:ident, $shots:ident, $name:expr) => {
        for theme in [Theme::Light, Theme::Dark] {
            let rt = $stepper.runtime_mut();
            rt.state.toasts.clear();
            rt.state.settings.theme = theme;
            rt.invalidate();
            frames!($stepper);
            let picture = $stepper.read_rgba_buffer().unwrap();
            let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
            std::fs::write($shots.join(format!("{}-{}.png", $name, theme.words())), png).unwrap();
        }
    };
}

/// Change the window on its own thread of events, then draw until that is done.
macro_rules! act {
    ($stepper:ident, $change:expr) => {{
        let handle = $stepper.runtime_mut().state.jobs.handle().expect("a connected app");
        handle.update($change);
        for _ in 0..6 {
            $stepper.step_frame().unwrap();
        }
    }};
}

macro_rules! until {
    ($stepper:ident, $done:expr) => {
        for turn in 0.. {
            $stepper.step_frame().unwrap();
            let done: fn(&State) -> bool = $done;
            if turn > 2 && done(&$stepper.runtime_mut().state) {
                break;
            }
            assert!(turn < 2000, "it did not happen");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    };
}

fn ask(question: &'static str) -> impl FnOnce(&mut State, &mut Tx) + Send + 'static {
    move |s, tx| {
        assert!(s.ask(question, tx), "not asked: {question}");
    }
}

#[test]
#[ignore = "writes pictures"]
fn write_the_pictures_of_the_tabs() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    for (size, tag) in [(SIZE, "normal"), (MIN, "small")] {
        let dir = tempfile::tempdir().unwrap();
        let mut stepper = app_sized(State::default(), size).headless_stepper(Default::default()).unwrap();
        frames!(stepper);
        let mut project = scanned(dir.path());
        let address = server();
        let (openai, model) = (Some("openai"), Some("made-up"));
        let config = Config::load_with_base_url(openai, model, model, Some(&address), true, None, false, None, None, None);
        let reports = dir.path().join(".chen/chennai-reports");
        let mut core = chennai::app::App::new(None, "demo".into(), Default::default(), None);
        std::mem::swap(&mut core, &mut project.driver.app);
        core.enable_agent();
        core.waker = stepper.runtime_mut().state.waker.clone();
        project.driver = chennai::driver::Driver::new(core, config, Some(dir.path().display().to_string()), reports);
        act!(stepper, |s, tx| {
            s.opened(project, tx);
            s.go(Section::Agent);
        });
        act!(stepper, ask("never end: trace the host parameter"));
        act!(stepper, |s, tx| s.new_tab(tx));
        act!(stepper, ask("Which handlers run commands?"));
        until!(stepper, |s| !s.app().unwrap().chat.active);
        act!(stepper, |s, tx| s.new_tab(tx));
        act!(stepper, ask("slow: is the redirect safe?"));
        act!(stepper, |s, tx| s.new_tab(tx));
        act!(stepper, ask("refuse this one"));
        until!(stepper, |s| !s.app().unwrap().chat.active);
        act!(stepper, |s, tx| s.new_tab(tx));
        for question in ["never end two", "never end three", "never end four", "never end five"] {
            act!(stepper, ask(question));
            act!(stepper, |s, tx| s.new_tab(tx));
        }
        act!(stepper, |s, tx| s.select_tab(1, tx));
        until!(stepper, |s| s.agent.mark(s.app().unwrap(), 2).is_some_and(|m| m != Mark::Running));
        picture!(stepper, shots, format!("agent-{tag}"));
        act!(stepper, |s, tx| s.list_conversations(tx));
        until!(stepper, |s| s.agent.kept_list.as_ref().is_some_and(|l| l.all.is_some()));
        picture!(stepper, shots, format!("earlier-{tag}"));
        act!(stepper, |s, _| s.agent.kept_list = None);
        // The end of a long strip, where one waits for its turn.
        act!(stepper, |s, tx| s.select_tab(s.agent.tabs.list.len() - 2, tx));
        picture!(stepper, shots, format!("agent-waits-{tag}"));
        act!(stepper, |s, tx| s.select_tab(1, tx));
        act!(stepper, |s, tx| s.rename_conversation(1, tx));
        picture!(stepper, shots, format!("rename-{tag}"));
        act!(stepper, |s, tx| {
            s.finish_rename();
            s.close_tab(0, tx);
        });
        picture!(stepper, shots, format!("close-{tag}"));
        act!(stepper, |s, _| {
            s.agent.closing = None;
            s.go(Section::Files);
        });
        until!(stepper, |s| s.files.tree.is_some());
        act!(stepper, |s, tx| s.show_file("app.go", None, tx));
        act!(stepper, |s, tx| {
            s.new_tab(tx);
            s.new_tab(tx);
            s.select_tab(0, tx);
        });
        until!(stepper, |s| s.files.doc.is_some());
        picture!(stepper, shots, format!("files-{tag}"));
        act!(stepper, |s, tx| {
            s.go(Section::Explore);
            let table = chennai::model::ResultTable {
                title: "Methods".into(),
                columns: vec!["Name".into(), "File".into()],
                rows: vec![vec![cell("handler"), cell("app.go")]],
                total: 1,
                offset: 0,
            };
            s.explore.add_table("atom.method.internal", table, None);
            s.pin_result();
            s.new_tab(tx);
        });
        picture!(stepper, shots, format!("explore-new-{tag}"));
        act!(stepper, |s, _| s.explore.restored = Some(Restored { asked: "atom.method.internal".into(), view: None }));
        picture!(stepper, shots, format!("explore-restored-{tag}"));
        act!(stepper, |s, tx| s.step_tab(-1, tx));
        picture!(stepper, shots, format!("explore-{tag}"));
        // Runs that never end keep their turns with the model, which the whole program shares.
        act!(stepper, |s, _| s.end_projects().into_iter().for_each(|t| drop(t.join())));
    }
}

#[test]
#[ignore = "writes pictures"]
fn write_the_pictures_of_the_settings() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    let config = tempfile::tempdir().unwrap();
    let file = config.path().join("config.toml");
    for (size, tag) in [(SIZE, "normal"), (MIN, "small")] {
        std::fs::write(&file, "model = \"claude-opus-5-5\"\n").unwrap();
        let mut state = State::default();
        state.remember_in(config.path().join("gui.json"));
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();
        frames!(stepper);
        act!(stepper, |s, _| s.show_preferences());
        until!(stepper, |s| s.preferences.as_ref().is_some_and(|p| p.read.is_some()));
        picture!(stepper, shots, format!("settings-{tag}"));
        act!(stepper, |_, tx| tx.scroll_to_instant("settings-body", 0.0, 2000.0));
        picture!(stepper, shots, format!("settings-end-{tag}"));
        std::fs::write(&file, "model = [\n").unwrap();
        act!(stepper, |s, _| {
            s.show_preferences();
            s.show_preferences();
        });
        until!(stepper, |s| s.preferences.as_ref().is_some_and(|p| p.read.is_some()));
        picture!(stepper, shots, format!("settings-broken-{tag}"));
    }
}

fn cell(v: &str) -> chennai::model::Cell {
    chennai::model::Cell { v: v.into(), k: String::new() }
}
