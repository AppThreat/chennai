//! The keys: none acts behind what is modal.

mod support;

use chennai_gui::state::findings::Tab;
use chennai_gui::state::{Section, State};
use rune::{Key, Mods, Runtime};
use support::*;

fn decided(rt: &Runtime<State>) -> usize {
    rt.state.app().unwrap().findings.all.iter().filter(|f| f.triage.is_some()).count()
}

#[test]
fn no_key_acts_on_the_page_while_something_modal_is_open() {
    for which in ["keys", "link", "more", "question", "palette", "reason"] {
        let dir = tempfile::tempdir().unwrap();
        let mut rt = start(State::default());
        open(&mut rt, scanned(dir.path()));
        match which {
            "keys" => text(&mut rt, "?"),
            "more" => click(&mut rt, "more-button"),
            "palette" => command(&mut rt, 'k'),
            "reason" => text(&mut rt, "x"),
            _ => {
                let question = which == "question";
                rt.state.jobs.handle().unwrap().update(move |s, _| match question {
                    true => s.start.ask("Run the build?".into(), std::sync::mpsc::channel().0),
                    false => s.link = Some("https://example.com".into()),
                });
                settle(&mut rt);
            }
        }
        assert!(rt.state.modal(), "{which}");
        let before = (rt.state.section, rt.state.sidebar.is_open(), rt.state.app().unwrap().findings.list.selected);
        // Without the field of a dialog, which takes what is typed.
        if !matches!(which, "palette" | "reason") {
            text(&mut rt, "axzujkg");
        }
        press(&mut rt, Key::Left, Mods::default());
        command(&mut rt, '2');
        command(&mut rt, '3');
        command(&mut rt, '[');
        command(&mut rt, 'b');
        let after = (rt.state.section, rt.state.sidebar.is_open(), rt.state.app().unwrap().findings.list.selected);
        assert_eq!(decided(&rt), 0, "{which}");
        assert_eq!(after, before, "{which}");
        assert!(rt.state.findings.ticked.is_empty(), "{which}");
        assert!(rt.state.modal(), "{which}");
    }
}

#[test]
fn the_chord_of_the_palette_closes_it_and_the_keys_work_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    command(&mut rt, 'k');
    command(&mut rt, 'k');
    assert!(!rt.state.modal());
    command(&mut rt, '3');
    assert_eq!(rt.state.section, Section::Files);
    command(&mut rt, '2');
    rt.state.jobs.handle().unwrap().update(|s, tx| s.show_tab(Tab::Path, tx));
    settle(&mut rt);
    text(&mut rt, "a");
    assert_eq!(decided(&rt), 1);
}
