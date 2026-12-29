//! Pictures of a review and of what is asked around it, for looking at. They are only made when
//! asked for, and nothing is written outside of temporary folders:
//!
//! ```text
//! CHENNAI_GUI_SHOTS=/path/for/the/pictures cargo test --test shots_review -- --ignored
//! ```

#![cfg(unix)]

#[path = "support/made_review.rs"]
mod made;
mod support;

use chennai::reviews::Posted;
use chennai::reviews::github::Open;
use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::state::settings::Theme;
use chennai_gui::state::{Section, State};
use rune::{Key, KeyEvent, Mods, Tx};
use std::path::PathBuf;
use std::sync::Arc;
use support::*;

// The type of the stepper has no public name, so these are macros.
macro_rules! frames {
    ($stepper:ident) => {
        for _ in 0..90 {
            $stepper.step_frame().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    };
}

macro_rules! until {
    ($stepper:ident, $done:expr) => {
        let done = $done;
        for turn in 0.. {
            $stepper.step_frame().unwrap();
            if done(&$stepper.runtime_mut().state) {
                break;
            }
            assert!(turn < 4000, "it did not happen");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        frames!($stepper);
    };
}

macro_rules! update {
    ($stepper:ident, $change:expr) => {
        $stepper.runtime_mut().state.jobs.handle().unwrap().update($change);
        frames!($stepper);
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
fn write_the_screenshots_of_a_review() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    std::fs::create_dir_all(&shots).unwrap();
    for (theme, size, tag) in [
        (Theme::Light, SIZE, "light"),
        (Theme::Dark, SIZE, "dark"),
        (Theme::Light, MIN, "light-small"),
        (Theme::Dark, MIN, "dark-small"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("run.sh");
        support::program::write(&program, made::SCRIPT);
        let root = dir.path().join("shop");
        std::fs::create_dir(&root).unwrap();
        let mut state = State::default();
        state.settings.theme = theme;
        state.settings_file = Some(dir.path().join("gui.json"));
        state.github.pulls = Arc::new(|_| {
            let open = |number, title: &str, author: &str, draft| Open { number, title: title.into(), author: author.into(), draft };
            Ok(vec![
                open(26, "Let a request say how often a host is asked", "someone", false),
                open(24, "Store the hosts in a database of their own, with a key for each of the users who added them", "another", true),
            ])
        });
        state.github.post = Arc::new(|review| {
            let ids: Vec<String> = review.chosen().map(|r| r.id.clone()).collect();
            Ok(Posted { new: ids.len(), ids, url: Some("https://github.com/o/hosts/pull/26#pullrequestreview-1".into()) })
        });
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();
        frames!(stepper);
        let project = scanned(&root);
        update!(stepper, move |s: &mut State, tx: &mut Tx| {
            s.opened(project, tx);
            s.hub.set_program(program);
            s.go(Section::Workflows);
        });
        press!(stepper, Key::Text("e".into()));
        write!(stepper, shots.join(format!("review-ask-{tag}.png")));
        update!(stepper, |s: &mut State, tx: &mut Tx| s.start_review("#26".into(), tx));
        until!(stepper, |s: &State| s.workflow(1).is_some_and(|w| w.status.is_over()));
        write!(stepper, shots.join(format!("review-run-{tag}.png")));
        let folder = stepper.runtime_mut().state.workflow(1).unwrap().folder.clone();
        made::review().save(&folder).unwrap();
        press!(stepper, Key::Enter);
        until!(stepper, |s: &State| s.workflows.review.as_ref().is_some_and(|r| r.page.is_some()));
        write!(stepper, shots.join(format!("review-{tag}.png")));
        press!(stepper, Key::Text("k".into()));
        write!(stepper, shots.join(format!("review-line-{tag}.png")));
        press!(stepper, Key::Text("c".into()));
        press!(stepper, Key::Enter);
        write!(stepper, shots.join(format!("review-add-{tag}.png")));
        press!(stepper, Key::Escape);
        press!(stepper, Key::Text("n".into()));
        press!(stepper, Key::Text("e".into()));
        write!(stepper, shots.join(format!("review-words-{tag}.png")));
        press!(stepper, Key::Escape);
        press!(stepper, Key::Text("P".into()));
        write!(stepper, shots.join(format!("review-post-{tag}.png")));
        update!(stepper, |s: &mut State, tx: &mut Tx| s.post_review(tx));
        until!(stepper, |s: &State| s.posting.is_empty());
        press!(stepper, Key::Text("n".into()));
        write!(stepper, shots.join(format!("review-posted-{tag}.png")));
    }
}
