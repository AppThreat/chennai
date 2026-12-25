//! The findings: the list, what it can be narrowed to, decisions and the code.

mod support;

use chennai::agent::finding::Severity;
use chennai_gui::app::MIN;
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
    wait(&mut rt, |rt| rt.state.palette.open.as_ref().unwrap().items.iter().any(|i| i.what == "Show the file"));
    // Each file is listed once, however many searches were started while it was typed.
    let files = rt.state.palette.open.as_ref().unwrap().items.iter().filter(|i| i.what == "Show the file").count();
    assert_eq!(files, 1);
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

#[test]
fn the_actions_are_one_row_in_the_smallest_window_and_the_first() {
    for size in [MIN, SIZE] {
        let dir = tempfile::tempdir().unwrap();
        let mut rt = start_sized(size);
        open(&mut rt, scanned(dir.path()));
        wait(&mut rt, |rt| rt.state.findings.doc.is_some());
        let keys = ["accept", "dismiss", "postpone", "ask", "editor", "more-button"];
        let boxes = keys.map(|key| rect(&rt, key));
        assert!(boxes.iter().all(|b| b[1] == boxes[0][1]), "{size:?} {boxes:?}");
        assert!(boxes.windows(2).all(|two| two[0][0] + two[0][2] <= two[1][0]), "{size:?} {boxes:?}");
        assert!(boxes[5][0] + boxes[5][2] <= size.0, "{size:?} {boxes:?}");
        // A path takes a third of the window at most.
        assert!(rect(&rt, "path")[3] <= size.1 / 3.0 + 1.0, "{size:?}");
        // The first heading is right under the grouping.
        assert!(rect(&rt, "findings")[1] - rect(&rt, "grouping")[1] < 40.0, "{size:?}");
    }
}

#[test]
fn the_menu_of_further_actions_has_the_copies() {
    let (_dir, mut rt) = opened();
    click(&mut rt, "more-button");
    let tree = tree(&rt);
    assert!(tree.contains("Copy path") && tree.contains("Copy as Markdown"), "{tree}");
}

#[test]
fn the_palette_names_the_keys_of_the_window_and_leaves_out_what_it_does_not_have() {
    let (_dir, mut rt) = opened();
    command(&mut rt, 'k');
    let names: Vec<String> = rt.state.palette.open.as_ref().unwrap().items.iter().map(|i| i.name.clone()).collect();
    // Ctrl+S saves in the terminal, not here. Elsewhere than on macOS the window has Ctrl keys too.
    assert!(names.iter().all(|n| !n.contains("Ctrl+S)") && !n.starts_with("Quit") && !n.starts_with("Next view")), "{names:?}");
    assert!(names.iter().any(|n| n == "Save a report"), "{names:?}");
}

#[test]
fn escape_and_a_click_elsewhere_close_the_menu_of_further_actions() {
    let (_dir, mut rt) = opened();
    click(&mut rt, "more-button");
    assert!(rt.state.findings.more);
    press(&mut rt, Key::Escape, Mods::default());
    assert!(!rt.state.findings.more, "Escape");
    click(&mut rt, "more-button");
    click(&mut rt, "count");
    assert!(!rt.state.findings.more, "a click elsewhere");
}

#[test]
fn ticked_findings_that_the_filter_hides_are_decided_about_and_said() {
    let (_dir, mut rt) = opened();
    text(&mut rt, " j j ");
    assert_eq!(rt.state.findings.ticked.len(), 3);
    text(&mut rt, "/redirect");
    assert!(tree(&rt).contains("3 ticked, 2 hidden by the filter"));
    click(&mut rt, "ticked-dismiss");
    assert!(tree(&rt).contains("Dismiss 3 findings, 2 hidden by the filter"));
    text(&mut rt, "only tests");
    press(&mut rt, Key::Enter, Mods::default());
    assert_eq!(set_aside(&rt), 3);
    assert!(rt.state.findings.ticked.is_empty());
}

#[test]
fn the_palette_decides_about_the_ticked_findings() {
    let (_dir, mut rt) = opened();
    text(&mut rt, " j ");
    assert_eq!(rt.state.findings.ticked.len(), 2);
    command(&mut rt, 'k');
    text(&mut rt, "postpone");
    press(&mut rt, Key::Enter, Mods::default());
    assert_eq!(set_aside(&rt), 2);
}

#[test]
fn a_reason_dismisses_the_finding_that_it_was_asked_about() {
    let (_dir, mut rt) = opened();
    text(&mut rt, "j");
    let asked = chosen(&rt);
    text(&mut rt, "x");
    text(&mut rt, "only tests");
    command(&mut rt, '[');
    // Also when something other than a key chooses another finding meanwhile.
    let other = rt.state.app().unwrap().findings.all.iter().find(|f| f.title != asked).map(|f| f.id.clone()).unwrap();
    rt.state.jobs.handle().unwrap().update(move |s, tx| s.select_finding(&other, tx));
    settle(&mut rt);
    assert_ne!(chosen(&rt), asked);
    rt.state.jobs.handle().unwrap().update(|s, tx| s.dismiss_with_reason(tx));
    settle(&mut rt);
    let decided: Vec<_> = rt.state.app().unwrap().findings.all.iter().filter(|f| f.triage.is_some()).map(|f| f.title.clone()).collect();
    assert_eq!(decided, [asked]);
}

#[test]
fn the_finding_in_words_follows_a_decision_and_its_undo() {
    let (_dir, mut rt) = opened();
    rt.state.jobs.handle().unwrap().update(|s, tx| s.show_tab(Tab::Explanation, tx));
    let says = |rt: &Runtime<State>| {
        rt.state.findings.explanation.as_ref().is_some_and(|(_, lines)| lines.iter().any(|l| l.text.starts_with("Decision:")))
    };
    wait(&mut rt, |rt| rt.state.findings.explanation.is_some());
    assert!(!says(&rt));
    text(&mut rt, "a");
    wait(&mut rt, says);
    text(&mut rt, "u");
    wait(&mut rt, |rt| !says(rt));
}

#[test]
fn nothing_of_the_page_is_cut_off_at_the_bottom() {
    let (_dir, rt) = opened();
    // Also where the window draws the menu bar itself, above the page.
    let [_, y, _, h] = rect(&rt, "count");
    assert!(y + h <= SIZE.1, "the count ends at {}", y + h);
}

#[test]
fn an_older_analysis_is_said_on_the_findings_and_the_overview() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    let mut project = scanned(dir.path());
    let note = "This analysis is older than the code: files have changed since it was made.";
    project.driver.app.analysis.note = Some(note.into());
    open(&mut rt, project);
    for section in ["overview", "findings"] {
        click(&mut rt, &format!("nav-{section}"));
        assert!(has(&rt, "older-analysis"), "{section}");
        assert!(tree(&rt).contains(note), "{section}");
    }
}
