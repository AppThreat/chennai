//! Helpers for headless tests: a window over a made-up project, keys, clicks and the tree of
//! what is on screen.

#![allow(dead_code)]

use chennai::app::App;
use chennai::config::Config;
use chennai::driver::Driver;
use chennai::model::Summary;
use chennai_gui::app::app;
use chennai_gui::state::{Project, State};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use std::path::Path;

pub const SIZE: (f32, f32) = (1200.0, 760.0);

/// A project with no analysis behind it, whose source folder is `root`.
pub fn project(root: &Path) -> Project {
    let core = App::new(None, root.display().to_string(), Summary::default(), None);
    let source = Some(root.display().to_string());
    let mut config = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
    config.enabled = false;
    let driver = Driver::new(core, config, source, root.join(".chen/chennai-reports"));
    Project { driver, name: "demo".into(), path: root.to_path_buf() }
}

pub fn start(state: State) -> Runtime<State> {
    let mut rt = app(state).headless_runtime(SIZE, Env::new(true, 1.0));
    settle(&mut rt);
    rt
}

pub fn settle(rt: &mut Runtime<State>) {
    for _ in 0..6 {
        rt.frame(1.0 / 60.0);
    }
}

/// Open `project` in the window, as the end of a start does.
pub fn open(rt: &mut Runtime<State>, project: Project) {
    let handle = rt.state.jobs.handle().expect("a connected app");
    handle.update(move |s, tx| s.opened(project, tx));
    settle(rt);
}

/// Draw frames until `done`, for up to ten seconds.
pub fn wait(rt: &mut Runtime<State>, done: impl Fn(&Runtime<State>) -> bool) {
    for _ in 0..1000 {
        settle(rt);
        if done(rt) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("it did not happen");
}

pub fn has(rt: &Runtime<State>, key: &str) -> bool {
    rt.elements().iter().any(|e| e.key.as_deref() == Some(key))
}

pub fn click(rt: &mut Runtime<State>, key: &str) {
    let e = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("no element {key}"));
    let [x, y, w, h] = e.rect;
    rt.pointer_move(x + w / 2.0, y + h / 2.0);
    rt.pointer_down(x + w / 2.0, y + h / 2.0);
    rt.pointer_up(x + w / 2.0, y + h / 2.0);
    settle(rt);
}

pub fn press(rt: &mut Runtime<State>, key: Key, mods: Mods) {
    rt.key(KeyEvent { key, mods });
    settle(rt);
}

/// The accessibility tree as text.
pub fn tree(rt: &Runtime<State>) -> String {
    rt.accessibility_json().to_string()
}
