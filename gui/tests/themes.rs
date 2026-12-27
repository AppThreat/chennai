//! Themes: the picker over the window, what it keeps and goes back to, and the names that the
//! settings take.

mod support;

use chennai_gui::state::State;
use chennai_gui::state::settings::Theme;
use chennai_gui::state::themes::Places;
use rune::{Key, Mods, Runtime};
use std::path::Path;
use support::*;

/// A window whose only themes are the built-in ones and those in `themes` of `dir`.
fn window(dir: &Path) -> Runtime<State> {
    let themes = dir.join("themes");
    std::fs::create_dir_all(&themes).unwrap();
    std::fs::write(themes.join("Paper"), "background = fafafa\nforeground = #202020\n").unwrap();
    std::fs::write(themes.join("Broken"), "background = no colour\n").unwrap();
    let mut state = State::default();
    state.themes.places = Places { themes: vec![themes], configs: Vec::new() };
    let mut rt = start(state);
    let settings = dir.join("gui.json");
    rt.state.jobs.handle().unwrap().update(move |s, _| s.remember_in(settings));
    settle(&mut rt);
    open(&mut rt, scanned(dir));
    rt
}

fn kept(dir: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(dir.join("gui.json")).unwrap_or_else(|_| "{}".into())).unwrap()
}

fn picker(rt: &Runtime<State>) -> &chennai_gui::state::picker::Picker {
    rt.state.themes.picker.as_ref().expect("an open picker")
}

fn find(rt: &mut Runtime<State>, words: &str) {
    wait(rt, |rt| rt.state.themes.picker.as_ref().is_some_and(|p| !p.reading));
    text(rt, words);
}

#[test]
fn moving_through_the_picker_shows_a_theme_enter_keeps_it_and_escape_goes_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    click(&mut rt, "theme");
    find(&mut rt, "nord");
    // The window has the theme before it is kept.
    assert_eq!(rt.state.settings.scheme, "Nord");
    assert!(rt.state.themes.scheme.is_some() && has(&rt, "theme-list"));
    press(&mut rt, Key::Escape, Mods::default());
    assert_eq!(rt.state.settings.scheme, "");
    assert!(rt.state.themes.scheme.is_none() && rt.state.themes.picker.is_none());
    wait(&mut rt, |rt| !has(rt, "theme-list"));

    click(&mut rt, "theme");
    find(&mut rt, "paper");
    press(&mut rt, Key::Enter, Mods::default());
    assert!(rt.state.themes.picker.is_none());
    assert_eq!(rt.state.theme_name(), "Paper");
    wait(&mut rt, |_| kept(dir.path())["scheme"] == "Paper");
    assert!(tree(&rt).contains("Theme: Paper"), "{}", tree(&rt));

    // The next start reads it.
    let mut again = State::default();
    again.themes.places = rt.state.themes.places.clone();
    again.remember_in(dir.path().join("gui.json"));
    assert_eq!((again.theme_name().as_str(), again.themes.problem), ("Paper", None));
    assert_eq!(again.themes.scheme.unwrap().dark.background, 0xfafafa);
}

#[test]
fn the_arrows_move_and_light_and_dark_can_be_listed_alone() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    click(&mut rt, "theme");
    find(&mut rt, "");
    let all = picker(&rt).shown.len();
    let first = picker(&rt).at;
    press(&mut rt, Key::Down, Mods::default());
    assert_eq!(picker(&rt).at, first + 1);
    press(&mut rt, Key::Up, Mods::default());
    assert_eq!(picker(&rt).at, first);
    click(&mut rt, "theme-shade-1");
    let light = picker(&rt).shown.len();
    assert!(light > 1 && light < all, "{light} of {all}");
    assert!(picker(&rt).shown.iter().all(|i| picker(&rt).rows[*i].choice.0 != Theme::Dark));
    press(&mut rt, Key::Escape, Mods::default());
    assert_eq!(rt.state.settings.theme, Theme::System);
}

#[test]
fn a_theme_that_cannot_be_read_is_told_and_does_not_take_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    click(&mut rt, "theme");
    find(&mut rt, "broken");
    assert_eq!(rt.state.settings.scheme, "");
    assert!(tree(&rt).contains("Broken, cannot be used") && !rt.state.toasts.is_empty(), "{}", tree(&rt));

    let mut state = State::default();
    state.themes.places = rt.state.themes.places.clone();
    state.settings.scheme = "Broken".into();
    state.load_theme();
    assert!(state.themes.scheme.is_none());
    assert!(state.themes.problem.unwrap().contains("not a colour"));
}

#[test]
fn the_palette_has_the_picker_too() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    command(&mut rt, 'k');
    text(&mut rt, "change the theme");
    press(&mut rt, Key::Enter, Mods::default());
    wait(&mut rt, |rt| has(rt, "theme-list"));
    assert!(rt.state.themes.picker.is_some());
}
