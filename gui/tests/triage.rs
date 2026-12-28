//! A round of triage in the window: the undecided findings one at a time.

mod support;

use chennai::findings::Counts;
use chennai_gui::state::{Section, State};
use rune::{Key, Mods, Runtime};
use support::*;

fn opened() -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    wait(&mut rt, |rt| rt.state.findings.doc.is_some());
    (dir, rt)
}

fn chosen(rt: &Runtime<State>) -> String {
    rt.state.app().and_then(|a| a.selected_finding()).map(|f| f.title.clone()).unwrap_or_default()
}

fn counts(rt: &Runtime<State>) -> Counts {
    rt.state.app().unwrap().round.as_ref().unwrap().counts()
}

#[test]
fn each_finding_is_decided_in_turn_and_the_end_says_what_was_done() {
    let (_dir, mut rt) = opened();
    text(&mut rt, "T");
    assert!(rt.state.in_triage() && has(&rt, "triage-position") && !has(&rt, "list-pane"));
    for part in ["Triage", "1 of 3", "shell command", "app.go:20", "Why it is dangerous", "source", "sink"] {
        assert!(tree(&rt).contains(part), "no {part:?}");
    }
    assert!(has(&rt, "code") && has(&rt, "step-1") && !tree(&rt).contains('\u{202e}'));
    text(&mut rt, "n");
    assert_eq!(rt.state.app().unwrap().findings.places.selected, 1);
    text(&mut rt, "p");
    assert_eq!(rt.state.app().unwrap().findings.places.selected, 0);

    text(&mut rt, "a");
    assert_eq!(chosen(&rt), "Untrusted input reaches a redirect");
    // A reason is asked for, and typed letters are not keys of the round.
    text(&mut rt, "x");
    assert!(has(&rt, "reason"));
    text(&mut rt, "only a test");
    press(&mut rt, Key::Enter, Mods::default());
    assert!(!rt.state.modal() && chosen(&rt).contains("code that is run"));
    assert_eq!((counts(&rt).accepted, counts(&rt).dismissed), (1, 1));
    // Back a step, then skip the last.
    text(&mut rt, "u");
    assert_eq!((counts(&rt).dismissed, chosen(&rt).contains("redirect")), (0, true));
    click(&mut rt, "triage-postpone");
    click(&mut rt, "triage-skip");
    assert!(has(&rt, "triage-end"));
    assert!(tree(&rt).contains("All 3 findings of this round are done. 1 is still undecided."));
    press(&mut rt, Key::Enter, Mods::default());
    assert!(!rt.state.in_triage() && has(&rt, "list-pane"));
}

#[test]
fn a_round_is_started_from_the_button_and_the_palette_and_left_with_escape() {
    let (_dir, mut rt) = opened();
    click(&mut rt, "start-triage");
    assert!(rt.state.in_triage());
    // Without a step there is no summary to show.
    press(&mut rt, Key::Escape, Mods::default());
    assert!(!rt.state.in_triage());

    section(&mut rt, '1');
    command(&mut rt, 'k');
    text(&mut rt, "triage");
    assert!(tree(&rt).contains("Triage the findings (T)"));
    press(&mut rt, Key::Enter, Mods::default());
    assert!(rt.state.in_triage() && rt.state.section == Section::Findings);
    text(&mut rt, "s");
    press(&mut rt, Key::Escape, Mods::default());
    assert!(has(&rt, "triage-end") && tree(&rt).contains("Left after 1 of 3 findings"));
    press(&mut rt, Key::Escape, Mods::default());
    assert!(!rt.state.in_triage());
}

#[test]
fn a_round_stays_while_another_page_is_looked_at() {
    let (_dir, mut rt) = opened();
    text(&mut rt, "Ts");
    let title = chosen(&rt);
    section(&mut rt, '3');
    section(&mut rt, '2');
    assert!(rt.state.in_triage() && chosen(&rt) == title);
    // A finding that is asked for elsewhere ends the round.
    let id = rt.state.app().unwrap().findings.all[0].id.clone();
    rt.state.jobs.handle().unwrap().update(move |s, tx| s.show_finding(&id, tx));
    settle(&mut rt);
    assert!(!rt.state.in_triage() && has(&rt, "list-pane"));
}
