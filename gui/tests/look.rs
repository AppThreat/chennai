//! Code in the window: its size, long lines, the marks beside the scroll bar and selecting more
//! than one line.

mod support;

use chennai_gui::state::State;
use rune::{Key, Mods, Runtime};
use support::*;

/// A window on the code of the first finding.
fn window() -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    wait(&mut rt, |rt| has(rt, "L20"));
    (dir, rt)
}

#[test]
fn the_size_of_code_is_changed_from_the_keyboard() {
    let (_dir, mut rt) = window();
    let usual = rect(&rt, "L20")[3];
    command(&mut rt, '=');
    command(&mut rt, '+');
    assert_eq!(rt.state.settings.code_size, 15.0);
    wait(&mut rt, |rt| rect(rt, "L20")[3] > usual);
    command(&mut rt, '-');
    assert_eq!(rt.state.settings.code_size, 14.0);
    command(&mut rt, '0');
    assert_eq!(rt.state.settings.code_size, 0.0);
    wait(&mut rt, |rt| rect(rt, "L20")[3] == usual);
}

#[test]
fn a_long_line_is_reached_sideways_or_wrapped() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    let project = scanned(dir.path());
    let long = format!("call({})", "argument, ".repeat(60));
    std::fs::write(dir.path().join("app.go"), format!("{long}\nshort\n")).unwrap();
    open(&mut rt, project);
    wait(&mut rt, |rt| has(rt, "L1"));
    let [_, _, wide, height] = rect(&rt, "L1");
    assert!(wide > rect(&rt, "code")[2], "the line does not reach beyond the view");
    press(&mut rt, Key::Text("w".into()), Mods::default());
    assert!(rt.state.settings.wrap);
    // The line takes more rows, within the width of the view.
    wait(&mut rt, |rt| rect(rt, "L1")[3] > height && rect(rt, "L1")[2] <= rect(rt, "code")[2]);
}

#[test]
fn a_mark_beside_the_scroll_bar_brings_its_line_into_view() {
    let (_dir, mut rt) = window();
    click(&mut rt, "step-0");
    let before = rect(&rt, "L20")[1];
    click(&mut rt, "code-mark-20");
    wait(&mut rt, |rt| rect(rt, "L20")[1] != before);
    let [_, top, _, height] = rect(&rt, "code");
    let at = rect(&rt, "L20")[1];
    assert!(at > top && at < top + height, "{at} in {top}+{height}");
}

#[test]
fn several_lines_of_code_are_selected_and_copied() {
    let (_dir, mut rt) = window();
    let [x, _, _, _] = rect(&rt, "code");
    let row = |rt: &Runtime<State>, line: &str| rect(rt, line)[1] + rect(rt, line)[3] / 2.0;
    let (from, to) = (row(&rt, "L21"), row(&rt, "L23"));
    rt.pointer_move(x + 90.0, from);
    rt.pointer_down(x + 90.0, from);
    rt.pointer_move(x + 300.0, to);
    rt.pointer_up(x + 300.0, to);
    settle(&mut rt);
    command(&mut rt, 'c');
    let copied = rt.take_copy_request().expect("something copied").to_string();
    let lines: Vec<&str> = copied.lines().collect();
    assert_eq!(lines.len(), 3, "{copied:?}");
    assert!(lines[1].contains("call_22(x)"), "{copied:?}");
}
