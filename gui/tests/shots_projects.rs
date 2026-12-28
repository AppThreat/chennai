//! Pictures of the start page with several projects, for looking at. They are only made when
//! asked for, and nothing is written outside of temporary folders:
//!
//! ```text
//! CHENNAI_GUI_SHOTS=/path/for/the/pictures cargo test --test shots_projects -- --ignored
//! ```

mod support;

use chennai::projects::{Counts, Project, Running, Scan};
use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::state::State;
use chennai_gui::state::settings::Theme;
use std::path::PathBuf;

fn project(path: &str, counts: Option<Counts>) -> Project {
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let mut project = Project::unread(path.into());
    project.read = true;
    project.scan = counts.map(|undecided| Scan { at: now - 3600, undecided: Some(undecided), partial: false });
    project
}

fn projects() -> Vec<Project> {
    let mut shop = project("/work/shop", Some(Counts { critical: 2, high: 5, medium: 1, low: 0 }));
    shop.changed = Some(true);
    shop.running = vec![Running { terminal: "tmux", working: Some("scanning".into()) }];
    let api = project("/work/services/payments-api", Some(Counts { high: 1, low: 4, ..Default::default() }));
    let clean = project("/work/tools", Some(Counts::default()));
    let mut hostile = project("/work/a/very/long/way/down/to/a/folder/with-a-long-name-that-goes-on-and-on", None);
    hostile.foreign = true;
    let never = project("/work/notes", None);
    let mut gone = project("/work/old-site", None);
    gone.gone = true;
    vec![shop, api, clean, hostile, never, gone]
}

#[test]
#[ignore = "makes pictures; see the top of the file"]
fn write_the_pictures_of_the_start_page() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    std::fs::create_dir_all(&shots).unwrap();
    for (theme, size, tag) in [
        (Theme::Light, SIZE, "light"),
        (Theme::Dark, SIZE, "dark"),
        (Theme::Light, MIN, "light-small"),
        (Theme::Dark, MIN, "dark-small"),
    ] {
        let mut state = State::default();
        state.settings.theme = theme;
        state.known.list = projects();
        state.known.read = true;
        state.known.chosen = 1;
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();
        for _ in 0..90 {
            stepper.step_frame().unwrap();
        }
        let picture = stepper.read_rgba_buffer().unwrap();
        let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
        std::fs::write(shots.join(format!("projects-{tag}.png")), png).unwrap();
    }
}
