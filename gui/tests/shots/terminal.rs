//! Pictures of the Terminal row of the settings, with what this machine has, for looking at. They
//! are only made when asked for, and nothing is opened or written outside of a temporary folder:
//!
//! ```text
//! CHENNAI_GUI_SHOTS=/path/for/the/pictures cargo test --test shots terminal:: -- --ignored
//! ```

use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::args::Args;
use chennai_gui::state::State;
use chennai_gui::state::settings::Theme;
use std::path::PathBuf;

#[test]
#[ignore = "makes pictures; see the top of the file"]
fn write_the_screenshots_of_the_terminal_row() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    std::fs::create_dir_all(&shots).unwrap();
    for (theme, size, tag, flag) in [
        (Theme::Light, SIZE, "light", None),
        (Theme::Dark, SIZE, "dark", None),
        (Theme::Light, MIN, "light-small", Some(chennai::terminals::Choice::Ghostty)),
        (Theme::Dark, MIN, "dark-small", Some(chennai::terminals::Choice::Off)),
    ] {
        let config = tempfile::tempdir().unwrap();
        let mut state = State::new(Args { terminal: flag, ..Default::default() });
        state.settings.theme = theme;
        state.settings_file = Some(config.path().join("gui.json"));
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();
        macro_rules! frames {
            () => {
                for _ in 0..90 {
                    stepper.step_frame().unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            };
        }
        frames!();
        stepper.runtime_mut().state.jobs.handle().unwrap().update(|s, _| s.show_preferences());
        for turn in 0.. {
            stepper.step_frame().unwrap();
            if stepper.runtime_mut().state.preferences.as_ref().is_some_and(|p| p.read.is_some()) {
                break;
            }
            assert!(turn < 60_000);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        frames!();
        stepper.runtime_mut().state.jobs.handle().unwrap().update(|_, tx| tx.scroll_into_view("terminal-line"));
        frames!();
        let picture = stepper.read_rgba_buffer().unwrap();
        let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
        std::fs::write(shots.join(format!("terminal-{tag}.png")), png).unwrap();
    }
}
