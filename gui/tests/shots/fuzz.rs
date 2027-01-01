//! Pictures of the fuzz targets and runs of a project that chennai has fuzzed, for looking at:
//!
//! ```text
//! CHENNAI_GUI_SHOTS=/path/for/the/pictures CHENNAI_GUI_FUZZED=/path/of/the/project \
//!     cargo test --test shots fuzz:: -- --ignored
//! ```

#![cfg(unix)]

use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::state::settings::Theme;
use chennai_gui::state::{Section, State};
use rune::{Key, KeyEvent, Mods, Tx};
use std::path::PathBuf;
use crate::support::*;

macro_rules! frames {
    ($stepper:ident) => {
        for _ in 0..90 {
            $stepper.step_frame().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    };
}

macro_rules! press {
    ($stepper:ident, $key:expr) => {
        $stepper.runtime_mut().key(KeyEvent { key: $key, mods: Mods::default() });
        frames!($stepper);
    };
}

macro_rules! write {
    ($stepper:ident, $path:expr) => {
        let picture = $stepper.read_rgba_buffer().unwrap();
        let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
        std::fs::write($path, png).unwrap();
    };
}

#[test]
#[ignore = "makes pictures; see the top of the file"]
fn write_the_screenshots_of_fuzz_runs() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    let root = PathBuf::from(std::env::var_os("CHENNAI_GUI_FUZZED").expect("CHENNAI_GUI_FUZZED"));
    std::fs::create_dir_all(&shots).unwrap();
    let dir = tempfile::tempdir().unwrap();
    for (theme, size, tag) in [(Theme::Light, SIZE, "light"), (Theme::Dark, SIZE, "dark"), (Theme::Dark, MIN, "dark-small")] {
        let mut state = State::default();
        state.settings.theme = theme;
        state.settings_file = Some(dir.path().join("gui.json"));
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();
        frames!(stepper);
        let project = project(&root);
        stepper.runtime_mut().state.jobs.handle().unwrap().update(move |s: &mut State, tx: &mut Tx| {
            s.opened(project, tx);
            s.go(Section::Workflows);
        });
        frames!(stepper);
        press!(stepper, Key::Text("f".into()));
        for turn in 0.. {
            stepper.step_frame().unwrap();
            if stepper.runtime_mut().state.workflows.fuzz.as_ref().is_some_and(|f| f.known().is_some()) {
                break;
            }
            assert!(turn < 4000, "it did not happen");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        press!(stepper, Key::Down);
        press!(stepper, Key::Down);
        write!(stepper, shots.join(format!("fuzz-{tag}.png")));
        press!(stepper, Key::Text("a".into()));
        write!(stepper, shots.join(format!("fuzz-ask-{tag}.png")));
    }
}
