//! The settings page: what it shows of the file, what a change writes and what applies at once.

mod support;

use chennai_gui::state::State;
use rune::{Key, Mods, Runtime};
use std::path::Path;
use support::*;

const FILE: &str = "# my settings\nsandbox = \"auto\"\nmodel = \"m1\" # for now\n\n[limits]\nworkflows = 1\n";

fn primary() -> Mods {
    let mut mods = Mods::default();
    (mods.cmd, mods.ctrl) = (cfg!(target_os = "macos"), !cfg!(target_os = "macos"));
    mods
}

fn change(rt: &mut Runtime<State>, change: impl FnOnce(&mut State, &mut rune::Tx) + Send + 'static) {
    rt.state.jobs.handle().expect("a connected app").update(change);
    settle(rt);
}

fn window(config: &Path) -> Runtime<State> {
    let mut state = State::default();
    state.remember_in(config.join("gui.json"));
    start(state)
}

fn file(config: &Path) -> String {
    std::fs::read_to_string(config.join("config.toml")).unwrap_or_default()
}

fn settings(rt: &mut Runtime<State>) {
    press(rt, Key::Command(','), primary());
    wait(rt, |rt| rt.state.preferences.as_ref().is_some_and(|p| p.read.is_some()));
}

#[test]
fn the_page_changes_the_file_and_keeps_what_is_in_it() {
    let config = tempfile::tempdir().unwrap();
    std::fs::write(config.path().join("config.toml"), FILE).unwrap();
    let mut rt = window(config.path());
    // Without a project too.
    settings(&mut rt);
    let shown = tree(&rt);
    for words in ["Conversations at once", "Workflows at once", "Model calls at once", "Analyzers at once", "Open the file", "Theme"] {
        assert!(shown.contains(words), "{words}: {shown}");
    }
    assert!(shown.contains("variable ANTHROPIC") || shown.contains("variable OPENAI") || shown.contains("--api-key"), "{shown}");
    click(&mut rt, "conversations-more");
    click(&mut rt, "conversations-more");
    click(&mut rt, "workflows-more");
    wait(&mut rt, |_| file(config.path()).contains("conversations_at_once = 6") && file(config.path()).contains("workflows = 2"));
    assert_eq!(file(config.path()), "# my settings\nsandbox = \"auto\"\nmodel = \"m1\" # for now\n\n[limits]\nworkflows = 2\nconversations_at_once = 6\n");
    wait(&mut rt, |rt| rt.state.hub.limits.conversations == 6 && rt.state.hub.limits.workflows == 2);
    click(&mut rt, "keep-conversations");
    // The page is longer than the window.
    change(&mut rt, |_, tx| tx.scroll_into_view("effort-line"));
    click(&mut rt, "effort-2");
    wait(&mut rt, |_| file(config.path()).contains("conversations = false\neffort = \"high\""));
    assert!(file(config.path()).contains("model = \"m1\" # for now"));
    change(&mut rt, |_, tx| tx.scroll_into_view("memory-line"));
    click(&mut rt, "memory-1");
    wait(&mut rt, |_| file(config.path()).contains("memory_store = \"git-notes\""));
    // The theme works and is not put into that file. It is at the end of the page.
    change(&mut rt, |_, tx| tx.scroll_into_view("theme-line"));
    click(&mut rt, "settings-theme");
    wait(&mut rt, |rt| rt.state.themes.picker.as_ref().is_some_and(|p| !p.reading));
    text(&mut rt, "dracula");
    press(&mut rt, Key::Enter, Mods::default());
    assert_eq!(rt.state.theme_name(), "Dracula");
    assert!(!file(config.path()).contains("Dracula"));
    assert!(rt.state.preferences.is_some(), "the settings stay open below the themes");
    press(&mut rt, Key::Escape, Mods::default());
    assert!(rt.state.preferences.is_none());
    // The file is read again when the page is opened.
    std::fs::write(config.path().join("config.toml"), "[limits]\nanalyzers = 7\n").unwrap();
    settings(&mut rt);
    assert!(tree(&rt).contains("7 analyzers at once"));
    press(&mut rt, Key::Command(','), primary());
    assert!(rt.state.preferences.is_none());
}

/// Whether the element with `key` is inside the visible part of the page.
fn is_in_sight(rt: &Runtime<State>, key: &str) -> bool {
    let (page, there) = (rect(rt, "settings-body"), rect(rt, key));
    there[1] + 1.0 >= page[1] && there[1] + there[3] <= page[1] + page[3] + 1.0
}

#[test]
fn a_page_without_a_model_leads_to_the_field_of_the_model() {
    let config = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(config.path());
    open(&mut rt, scanned(dir.path()));
    change(&mut rt, |s, _| s.go(chennai_gui::state::Section::Agent));
    click(&mut rt, "model-settings");
    wait(&mut rt, |rt| has(rt, "model") && is_in_sight(rt, "model") && is_in_sight(rt, "model-end"));
    // It has the focus, so what is typed is the model.
    text(&mut rt, "made-up");
    press(&mut rt, Key::Enter, Mods::default());
    wait(&mut rt, |_| file(config.path()).contains("model = \"made-up\""));

    // The message about the agent leads there too.
    change(&mut rt, |s, tx| {
        s.preferences = None;
        s.go(chennai_gui::state::Section::Findings);
        s.ask_agent(tx);
    });
    let toast = rt.state.toasts.last().unwrap();
    assert!(toast.model && toast.text.contains("no model"), "{}", toast.text);
    change(&mut rt, State::open_model_settings);
    wait(&mut rt, |rt| has(rt, "model") && is_in_sight(rt, "model"));
}

#[test]
fn open_projects_follow_what_applies_at_once() {
    let config = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(config.path());
    open(&mut rt, scanned(dir.path()));
    assert!(rt.state.app().unwrap().keeps_conversations());
    settings(&mut rt);
    click(&mut rt, "keep-conversations");
    wait(&mut rt, |rt| !rt.state.app().unwrap().keeps_conversations());
}

#[test]
fn a_file_that_cannot_be_read_is_left_alone() {
    let config = tempfile::tempdir().unwrap();
    std::fs::write(config.path().join("config.toml"), "model = [\n").unwrap();
    let mut rt = window(config.path());
    settings(&mut rt);
    assert!(tree(&rt).contains("it is not changed here"), "{}", tree(&rt));
    change(&mut rt, |s, _| s.toggle_keep());
    assert_eq!(file(config.path()), "model = [\n");
}
