//! The findings: the list, what it can be narrowed to, decisions and the code.

mod support;

use chennai::agent::finding::Severity;
use chennai_gui::state::State;
use chennai_gui::state::findings::Tab;
use rune::{Key, Mods, Runtime};
use support::*;

fn chosen(rt: &Runtime<State>) -> String {
    rt.state.app().and_then(|a| a.selected_finding()).map(|f| f.title.clone()).unwrap_or_default()
}

fn set_aside(rt: &Runtime<State>) -> usize {
    rt.state.app().map_or(0, |a| a.findings.all.iter().filter(|f| chennai::findings::set_aside(f)).count())
}

fn opened() -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    wait(&mut rt, |rt| rt.state.findings.doc.is_some());
    (dir, rt)
}

#[test]
fn the_list_the_path_and_the_code_of_the_chosen_finding_are_shown() {
    let (_dir, rt) = opened();
    let tree = tree(&rt);
    for part in ["Untrusted input reaches a shell command", "Untrusted input reaches a redirect", "High", "source", "sink", "Left out"] {
        assert!(tree.contains(part), "no {part:?}");
    }
    assert!(has(&rt, "code") && has(&rt, "step-1") && has(&rt, "accept"));
    assert!(!tree.contains('\u{202e}'), "a character that reorders text must not reach the screen");
}

#[test]
fn keys_move_over_findings_and_the_steps_of_a_path() {
    let (_dir, mut rt) = opened();
    assert_eq!(chosen(&rt), "Untrusted input reaches a shell command");
    press(&mut rt, Key::Down, Mods::default());
    assert_eq!(chosen(&rt), "Untrusted input reaches a redirect");
    press(&mut rt, Key::Up, Mods::default());
    press(&mut rt, Key::Right, Mods::default());
    assert_eq!(rt.state.app().unwrap().findings.places.selected, 1);
    command(&mut rt, '[');
    assert_eq!(chosen(&rt), "Untrusted input reaches a redirect");
}

#[test]
fn several_findings_are_dismissed_with_one_reason_and_undone_together() {
    let (_dir, mut rt) = opened();
    text(&mut rt, " j ");
    assert_eq!(rt.state.findings.ticked.len(), 2);
    text(&mut rt, "x");
    assert!(has(&rt, "reason"));
    text(&mut rt, "only used by tests");
    press(&mut rt, Key::Enter, Mods::default());
    assert_eq!(set_aside(&rt), 2);
    assert!(rt.state.findings.ticked.is_empty());
    assert!(tree(&rt).contains("Set aside"));
    text(&mut rt, "u");
    assert_eq!(set_aside(&rt), 0);
}

#[test]
fn the_list_is_narrowed_by_words_and_severity() {
    let (_dir, mut rt) = opened();
    let shown = |rt: &Runtime<State>| rt.state.app().unwrap().findings.visible.len();
    text(&mut rt, "/redirect");
    assert_eq!(shown(&rt), 1);
    for _ in 0..8 {
        press(&mut rt, Key::Backspace, Mods::default());
    }
    assert_eq!(shown(&rt), 3);
    click(&mut rt, "chip-High");
    assert_eq!(rt.state.app().unwrap().findings.severities, [Severity::High]);
    assert_eq!(shown(&rt), 1);
}

#[test]
fn the_finding_in_words_and_what_it_rests_on_have_their_tabs() {
    let (_dir, mut rt) = opened();
    let handle = rt.state.jobs.handle().unwrap();
    handle.update(|s, tx| s.show_tab(Tab::Evidence, tx));
    settle(&mut rt);
    assert!(tree(&rt).contains("Fingerprint"));
    handle.update(|s, tx| s.show_tab(Tab::Explanation, tx));
    wait(&mut rt, |rt| rt.state.findings.explanation.is_some());
    assert!(has(&rt, "Explanation"));
}

#[test]
fn the_palette_finds_a_finding_and_a_file() {
    let (_dir, mut rt) = opened();
    command(&mut rt, 'k');
    assert!(has(&rt, "palette-query"));
    text(&mut rt, "redirect");
    press(&mut rt, Key::Enter, Mods::default());
    assert!(rt.state.palette.open.is_none(), "{:?}", rt.state.palette.open.as_ref().map(|o| (o.query.text.clone(), o.items.first().cloned())));
    assert_eq!(chosen(&rt), "Untrusted input reaches a redirect");
    command(&mut rt, 'k');
    wait(&mut rt, |rt| !rt.state.palette.files.is_empty());
    text(&mut rt, "app.go");
    assert!(rt.state.palette.open.as_ref().unwrap().items.iter().any(|i| i.what == "Show the file"));
    press(&mut rt, Key::Escape, Mods::default());
    assert!(rt.state.palette.open.is_none());
}

#[test]
fn the_line_of_the_chosen_step_is_scrolled_to_when_its_file_arrives() {
    let dir = tempfile::tempdir().unwrap();
    let mut project = scanned(dir.path());
    // A step far down in a second file, which has not been read when it is chosen.
    let code: Vec<String> = (1..=900).map(|i| format!("line_{i}()")).collect();
    std::fs::write(dir.path().join("far.go"), code.join("\n")).unwrap();
    let mut far = finding("Untrusted input reaches a file name", Severity::Critical, 700, &[]);
    far.sink.file = "far.go".into();
    far.id = "F-far".into();
    project.driver.app.findings.all.push(far);
    project.driver.app.findings.set_filter("");
    let mut rt = start(State::default());
    open(&mut rt, project);
    wait(&mut rt, |rt| rt.state.findings.doc.is_some());
    let handle = rt.state.jobs.handle().unwrap();
    handle.update(|s, tx| s.select_finding("F-far", tx));
    wait(&mut rt, |rt| rt.state.findings.doc.as_ref().is_some_and(|d| d.file == "far.go"));
    wait(&mut rt, |rt| has(rt, "L700"));
}
