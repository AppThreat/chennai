//! Pictures of what a newcomer sees first: the welcome page, a project without an atom, the button of
//! the sidebar beside the traffic lights and the agent without a model.
//!
//! ```text
//! CHENNAI_GUI_SHOTS=/path/for/the/pictures cargo test --test shots front_door:: -- --ignored
//! ```

#![cfg(unix)]

use chennai_gui::app::{CHROME, MIN, SIZE, app_sized};
use chennai_gui::state::settings::Theme;
use chennai_gui::state::{Section, State};
use std::path::PathBuf;
use crate::support::*;

/// Paint the buttons of macOS where the window has them, which a window without a screen does not do.
fn paint_lights(bytes: &mut [u8], wide: u32) {
    for ([x, y, w, _], color) in CHROME.traffic_light_rects().unwrap().into_iter().zip([[255, 95, 87], [254, 188, 46], [40, 200, 64]]) {
        let (cx, cy, r) = (x + w / 2.0, y + w / 2.0, w / 2.0);
        for py in (cy - r) as u32..=(cy + r) as u32 {
            for px in (cx - r) as u32..=(cx + r) as u32 {
                if (px as f32 + 0.5 - cx).hypot(py as f32 + 0.5 - cy) <= r {
                    let at = ((py * wide + px) * 4) as usize;
                    bytes[at..at + 3].copy_from_slice(&color);
                }
            }
        }
    }
}

macro_rules! act {
    ($stepper:ident, $change:expr) => {{
        $stepper.runtime_mut().state.jobs.handle().unwrap().update($change);
        for _ in 0..6 {
            $stepper.step_frame().unwrap();
        }
    }};
}

macro_rules! shot {
    ($stepper:ident, $to:expr) => {{
        $stepper.runtime_mut().set_titlebar_inset(CHROME.titlebar_inset());
        for _ in 0..90 {
            $stepper.step_frame().unwrap();
        }
        let mut picture = $stepper.read_rgba_buffer().unwrap();
        paint_lights(&mut picture.bytes, picture.width);
        let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
        std::fs::write($to, png).unwrap();
    }};
}

#[test]
#[ignore = "makes pictures; see the top of the file"]
fn write_the_pictures_of_the_front_door() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    std::fs::create_dir_all(&shots).unwrap();
    let only = std::env::var("CHENNAI_GUI_ONLY").unwrap_or_default();
    for (tag, theme, size) in [("light", Theme::Light, SIZE), ("dark", Theme::Dark, SIZE), ("dark-small", Theme::Dark, MIN)] {
        if !only.is_empty() && only != tag {
            continue;
        }
        let to = |what: &str| shots.join(format!("{what}-{tag}.png"));
        let dir = tempfile::tempdir().unwrap();
        for known in [false, true] {
            let mut state = State::default();
            state.settings.theme = theme;
            if known {
                let roots = ["shop", "billing"].map(|name| dir.path().join(name));
                roots.iter().for_each(|root| std::fs::create_dir_all(root).unwrap());
                state.settings.recent = roots.to_vec();
            }
            state.load_theme();
            let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();
            stepper.step_frame().unwrap();
            shot!(stepper, &to(if known { "welcome-known" } else { "welcome-new" }));
            if !known {
                continue;
            }
            let source = dir.path().join("shop/app.py");
            std::fs::write(source, "print('made up')\n").unwrap();
            let shop = dir.path().join("shop");
            act!(stepper, move |s, _| chennai_gui::bridge::open(s, shop));
            for _ in 0..1500 {
                stepper.step_frame().unwrap();
                if has(stepper.runtime_mut(), "answer-yes") {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            shot!(stepper, &to("question"));
            if has(stepper.runtime_mut(), "answer-no") {
                click(stepper.runtime_mut(), "answer-no");
                std::thread::sleep(std::time::Duration::from_millis(300));
                shot!(stepper, &to("declined"));
            }
        }

        let root = dir.path().join("analyzed");
        std::fs::create_dir(&root).unwrap();
        let project = scanned(&root);
        let mut state = State::default();
        state.settings.theme = theme;
        state.load_theme();
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();
        stepper.step_frame().unwrap();
        act!(stepper, move |s, tx| s.opened(project, tx));
        shot!(stepper, &to("sidebar-open"));
        click(stepper.runtime_mut(), "sidebar-toggle");
        shot!(stepper, &to("sidebar-closed"));
        let config = root.join("gui.json");
        act!(stepper, |s, _| s.go(Section::Agent));
        click(stepper.runtime_mut(), "sidebar-toggle");
        shot!(stepper, &to("no-model"));
        act!(stepper, |s, tx| {
            s.remember_in(config);
            s.open_model_settings(tx);
        });
        shot!(stepper, &to("settings"));
    }
}
