//! The window with a real Ghostty or Rex: it opens a project with its engine, then the terminal
//! interface and an editor, through the same code as a click and a key. It does nothing unless it
//! is asked for with `CHENNAI_LIVE_TERMINAL`, and takes a home of its own so that nothing of the
//! user's is read or written:
//!
//! ```text
//! HOME=/a/new/folder CHENNAI_LIVE_TERMINAL=rex CHENNAI_LIVE_PROJECT=/a/copy/with/app.py \
//!     CHENNAI_LIVE_OUT=/another/folder CHENNAI_ENGINE=/path/to/chennai-engine \
//!     EDITOR='vim -u NONE' PATH=/folder/of/chennai:$PATH cargo test --test live_terminal
//! ```
//!
//! Rex needs `REX_SERVER` to name the socket of the running application when `HOME` differs. The
//! test writes `opened` to the folder of `CHENNAI_LIVE_OUT` when both are open, and waits there
//! for a file `done`, so that the processes can be looked at and left.
//!
//! It has no harness of the tests: a terminal starts this program again with `terminal-run`, which
//! has to come before anything else, as in `chennai-gui`.

mod support;

use chennai_gui::args::Args;
use chennai_gui::state::State;
use chennai_gui::{bridge, views};
use chennai::terminals::Choice;
use rune::{Key, KeyEvent, Mods, Runtime};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use support::*;

/// Draw frames until the message that begins with `begins` or, with none, until `done`. Every
/// message goes to standard error, since one is gone after a few seconds.
fn until(rt: &mut Runtime<State>, what: &str, begins: Option<&str>, done: impl Fn(&Runtime<State>) -> bool) -> String {
    let start = Instant::now();
    let mut seen = BTreeSet::new();
    loop {
        settle(rt);
        for toast in &rt.state.toasts {
            if seen.insert(toast.id) {
                eprintln!("message: {}", toast.text);
            }
            if begins.is_some_and(|b| toast.text.starts_with(b)) {
                return toast.text.clone();
            }
        }
        if begins.is_none() && done(rt) {
            return String::new();
        }
        assert!(start.elapsed() < Duration::from_secs(90), "{what}: {:?}", rt.state.start.phase);
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn main() {
    chennai::terminals::run_if_asked();
    if std::env::var_os("CHENNAI_LIVE_TERMINAL").is_none() {
        println!("not asked for: nothing is opened");
        return;
    }
    the_window_opens_the_terminal_interface_and_an_editor();
    println!("test result: ok. the terminal interface and an editor were opened");
}

fn the_window_opens_the_terminal_interface_and_an_editor() {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name}"));
    let project = PathBuf::from(var("CHENNAI_LIVE_PROJECT"));
    let out = PathBuf::from(var("CHENNAI_LIVE_OUT"));
    let terminal = match var("CHENNAI_LIVE_TERMINAL").as_str() {
        "ghostty" => Choice::Ghostty,
        "rex" => Choice::Rex,
        other => panic!("{other}"),
    };
    let _process = chennai::startup::prepare_process(None, || {}).unwrap();
    chennai::startup::use_rules(&[]).unwrap();
    let args = Args { terminal: Some(terminal), engine: Some(var("CHENNAI_ENGINE")), ..Default::default() };
    let mut state = State::new(args);
    state.remember_in(chennai_gui::state::settings::Settings::file());
    let mut rt = start(state);
    let path = project.clone();
    rt.state.jobs.handle().unwrap().update(move |s, _| bridge::open(s, path));
    until(&mut rt, "the project opens", None, |rt| rt.state.ready() && rt.state.app().is_some_and(|a| a.engine.is_some()));

    rt.state.jobs.handle().unwrap().update(|s, _| s.open_in_terminal_interface());
    let said = until(&mut rt, "the terminal interface", Some("chennai opened"), |_| false);
    std::fs::write(out.join("tui"), said).unwrap();

    rt.state.jobs.handle().unwrap().update(|s, _| s.open_code("app.py", Some(4)));
    until(&mut rt, "the file", None, |rt| rt.state.files.file.is_some());
    rt.state.jobs.handle().unwrap().update(|s, tx| {
        assert!(views::key(s, &KeyEvent { key: Key::Text("e".into()), mods: Mods::default() }, tx));
        s.tick(tx);
    });
    let said = until(&mut rt, "the editor", Some("vim opened"), |_| false);
    std::fs::write(out.join("opened"), said).unwrap();
    let start = Instant::now();
    while !out.join("done").exists() && start.elapsed() < Duration::from_secs(120) {
        settle(&mut rt);
        std::thread::sleep(Duration::from_millis(100));
    }
}
