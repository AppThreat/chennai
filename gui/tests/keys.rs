//! The keys: none acts behind what is modal.

#[path = "support/made_review.rs"]
mod made;
mod support;

use chennai::graph::{Graph, Node};
use chennai::app::Failure;
use chennai::model::FlowSet;
use chennai::hub::Past;
use chennai::hub::workflow::Record;
use chennai_gui::state::workflows::{Content, Item, Shown};
use chennai_gui::state::findings::Tab;
use chennai_gui::state::{Section, State};
use chennai_gui::views::{self, keys};
use rune::{Key, KeyEvent, Mods, Runtime};
use std::collections::BTreeSet;
use support::*;

fn decided(rt: &Runtime<State>) -> usize {
    rt.state.app().unwrap().findings.all.iter().filter(|f| f.triage.is_some()).count()
}

#[test]
fn no_key_acts_on_the_page_while_something_modal_is_open() {
    for which in ["keys", "link", "more", "close", "palette", "reason"] {
        let dir = tempfile::tempdir().unwrap();
        let mut rt = start(State::default());
        open(&mut rt, scanned(dir.path()));
        match which {
            "keys" => text(&mut rt, "?"),
            "more" => click(&mut rt, "more-button"),
            "palette" => command(&mut rt, 'k'),
            "reason" => text(&mut rt, "x"),
            _ => {
                let close = which == "close";
                rt.state.jobs.handle().unwrap().update(move |s, _| match close {
                    true => s.closing = s.shown,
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
        section(&mut rt, '2');
        section(&mut rt, '3');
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
    section(&mut rt, '3');
    assert_eq!(rt.state.section, Section::Files);
    section(&mut rt, '2');
    rt.state.jobs.handle().unwrap().update(|s, tx| s.show_tab(Tab::Path, tx));
    settle(&mut rt);
    text(&mut rt, "a");
    assert_eq!(decided(&rt), 1);
}

/// The keys that Explore takes while a graph is shown and one of its nodes is chosen.
fn taken_by_a_graph(rt: &mut Runtime<State>) -> Vec<String> {
    let node = |id: &str| Node { id: id.into(), label: id.into(), ..Default::default() };
    let graph = Graph { nodes: vec![node("a"), node("b")], ..Default::default() };
    rt.state.jobs.handle().unwrap().update(|s, tx| {
        s.go(Section::Explore);
        s.app_mut().unwrap().failure = None;
        s.set_graph(graph, tx);
    });
    wait(rt, |rt| rt.state.graph().is_some_and(|g| g.view.is_some()));
    let (tx_taken, taken) = std::sync::mpsc::channel();
    rt.state.jobs.handle().unwrap().update(move |s, tx| {
        for key in ["+", "-", "0", "f", "o", "g", "v", "a", "n", "N"].map(|k| Key::Text(k.into())).into_iter().chain([Key::Enter]) {
            s.go(Section::Explore);
            s.show_as_graph(true, tx);
            s.choose_node(Some(0), tx);
            let name = keys::name(&key);
            if views::key(s, &KeyEvent { key, mods: Mods::default() }, tx) {
                tx_taken.send(name.expect("a key with a name")).unwrap();
            }
        }
    });
    settle(rt);
    taken.try_iter().collect()
}

/// The keys of `candidates` that the page of a review takes, of which the one that closes it is last.
fn taken_by_a_review(rt: &mut Runtime<State>, candidates: &[Key]) -> Vec<String> {
    let folder = tempfile::tempdir().unwrap();
    made::review().save(folder.path()).unwrap();
    let past = Past {
        name: "earlier".into(),
        folder: folder.path().to_path_buf(),
        record: Record { workflow: "review".into(), result: Some("done".into()), ..Default::default() },
        running: false,
    };
    rt.state.jobs.handle().unwrap().update(move |s, tx| {
        s.go(Section::Workflows);
        let item = Item::Past(past.folder.clone());
        s.workflows.past = std::sync::Arc::new(vec![past]);
        s.open_result(item, tx);
    });
    wait(rt, |rt| rt.state.workflows.review.as_ref().is_some_and(|r| r.page.is_some()));
    let (tx_taken, taken) = std::sync::mpsc::channel();
    let candidates: Vec<Key> = candidates.iter().filter(|k| **k != Key::Escape).cloned().chain([Key::Escape]).collect();
    rt.state.jobs.handle().unwrap().update(move |s, tx| {
        for key in candidates {
            s.leave_words(tx);
            let name = keys::name(&key);
            if views::key(s, &KeyEvent { key, mods: Mods::default() }, tx) {
                tx_taken.send(name.expect("a key with a name")).unwrap();
            }
        }
        assert!(s.workflows.review.is_none(), "Esc closes the review");
    });
    settle(rt);
    taken.try_iter().collect()
}

/// The keys of `candidates` that the page of fuzz targets takes, of which the one that closes it is last.
fn taken_by_fuzz(rt: &mut Runtime<State>, candidates: &[Key]) -> Vec<String> {
    let (tx_taken, taken) = std::sync::mpsc::channel();
    let candidates: Vec<Key> = candidates.iter().filter(|k| **k != Key::Escape).cloned().chain([Key::Escape]).collect();
    rt.state.jobs.handle().unwrap().update(move |s, tx| {
        s.go(Section::Workflows);
        for key in candidates {
            if s.workflows.fuzz.is_none() {
                s.open_fuzz(tx);
            }
            let name = keys::name(&key);
            if views::key(s, &KeyEvent { key, mods: Mods::default() }, tx) {
                tx_taken.send(name.expect("a key with a name")).unwrap();
            }
        }
        assert!(s.workflows.fuzz.is_none(), "Esc closes the page");
    });
    settle(rt);
    taken.try_iter().collect()
}

/// Each key that a section takes is in the list that `?` shows, and each listed one is taken.
#[test]
fn the_list_of_keys_and_what_the_sections_take_agree() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    rt.state.jobs.handle().unwrap().update(|s, _| s.go(Section::Files));
    wait(&mut rt, |rt| rt.state.files.tree.is_some());
    let mut candidates: Vec<Key> = (' '..='~').map(|c| Key::Text(c.to_string())).collect();
    candidates.extend([Key::Up, Key::Down, Key::Left, Key::Right, Key::Enter, Key::Escape]);
    candidates.extend([Key::Home, Key::End, Key::PageUp, Key::PageDown, Key::Tab, Key::Backspace, Key::Delete]);
    for section in Section::ALL {
        let (tx_taken, taken) = std::sync::mpsc::channel();
        let offered = candidates.clone();
        rt.state.jobs.handle().unwrap().update(move |s, tx| {
            s.go(section);
            for key in offered {
                // What a key needs in order to do something.
                match section {
                    Section::Findings => s.tick_finding("some"),
                    Section::Files => s.files.cursor = Some("app.go".into()),
                    Section::Explore => {
                        s.explore.add_flows("flows", FlowSet { title: "Flows".into(), total: 0, shown: 0, offset: 0, limit: 0, capped: false, next_offset: Default::default(), flows: Vec::new() });
                        let failure = Failure { what: "a command".into(), message: "it failed".into(), scroll: 0 };
                        s.app_mut().unwrap().failure = Some(failure);
                    }
                    // The keys of the list, of the tree and of the results of dep-scan.
                    Section::Components => {
                        s.show_security(key == Key::Text("o".into()));
                        s.show_as_tree(!matches!(&key, Key::Text(t) if matches!(t.as_str(), "s" | "d")), tx);
                    }
                    Section::Agent => s.app_mut().unwrap().chat.active = true,
                    // A patch is open, whose files and lines have keys.
                    // And an earlier run that was partial is chosen, for its coverage.
                    Section::Workflows => {
                        let record = Record { workflow: "scan".into(), result: Some("partial".into()), ..Default::default() };
                        let folder = std::path::PathBuf::from("earlier");
                        s.workflows.past = std::sync::Arc::new(vec![Past { name: "earlier".into(), folder: folder.clone(), record, running: false }]);
                        s.workflows.chosen = Some(Item::Past(folder.clone()));
                        // One key is of the page of a comparison, the others are of the runs.
                        s.close_comparison();
                        s.close_fuzz();
                        if key == Key::Text("u".into()) {
                            s.compare_run(Item::Past(folder), tx);
                        }
                        let content = Some(std::sync::Arc::new(Content::Patch(Default::default())));
                        s.workflows.shown = Some(Shown { title: "Result".into(), item: Item::Now(1), content, file: 0 });
                    }
                    _ => {}
                }
                // A round of triage has keys of its own.
                if let Some(app) = s.app_mut() {
                    app.end_triage();
                }
                if s.findings.ticked.is_empty() && section == Section::Findings {
                    s.tick_finding("some");
                }
                s.go(section);
                let name = keys::name(&key);
                if views::key(s, &KeyEvent { key, mods: Mods::default() }, tx) {
                    tx_taken.send(name.expect("a key with a name")).unwrap();
                }
            }
        });
        settle(&mut rt);
        let mut taken: BTreeSet<String> = taken.try_iter().collect();
        if section == Section::Explore {
            taken.extend(taken_by_a_graph(&mut rt));
        }
        if section == Section::Workflows {
            taken.extend(taken_by_a_review(&mut rt, &candidates));
            taken.extend(taken_by_fuzz(&mut rt, &candidates));
        }
        let listed: BTreeSet<String> = keys::KEYS
            .iter()
            .filter(|l| l.section == Some(section) && !l.triage)
            .flat_map(|l| l.keys.iter().map(|k| k.to_string()))
            .collect();
        assert_eq!(taken, listed, "{}", section.title());
    }
}
