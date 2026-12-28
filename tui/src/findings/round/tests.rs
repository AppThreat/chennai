use super::*;
use crate::agent::finding::{Finding, Severity};
use crate::agent::triage::Decisions;
use crate::findings::tests::finding;
use crate::model::Summary;

fn of(line: u32, title: &str) -> Finding {
    let steps = [("a.py", 1, "name"), ("a.py", line, "open(name)")];
    let mut finding = finding(title, ("a.py", line), Severity::High, &steps);
    finding.code_digest = Some("code".into());
    finding.id = format!("F-{title}");
    finding.fingerprint = format!("v1:{title}");
    finding
}

fn choose(app: &mut App, title: &str) {
    let id = app.findings.all.iter().find(|f| f.title == title).unwrap().id.clone();
    app.findings.pick(&id);
}

/// An app with three findings in a file that exists, the second chosen.
fn app() -> (tempfile::TempDir, App) {
    let dir = tempfile::tempdir().unwrap();
    let code: Vec<String> = (1..=20).map(|i| format!("call_{i}(x)")).collect();
    std::fs::write(dir.path().join("a.py"), code.join("\n")).unwrap();
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    app.focus = Panel::Output;
    app.open_findings(dir.path(), vec![of(5, "One"), of(9, "Two"), of(12, "Three")]);
    choose(&mut app, "Two");
    (dir, app)
}

fn title(app: &App) -> &str {
    &app.findings.selected().unwrap().title
}

#[test]
fn a_round_starts_at_the_chosen_finding_and_goes_on_with_each_decision() {
    let (dir, mut app) = app();
    app.start_triage();
    assert!(app.in_triage());
    assert_eq!((title(&app), app.round.as_ref().unwrap().position()), ("Two", (1, 3)));
    assert!(app.round.as_ref().unwrap().words.iter().any(|l| l.text.starts_with("Why it is dangerous")));

    app.triage_accept();
    assert_eq!((title(&app), app.round.as_ref().unwrap().position()), ("Three", (2, 3)));
    app.ask_reason();
    app.type_reason('r');
    app.triage_dismiss();
    assert_eq!(title(&app), "One");
    app.triage_skip();
    let round = app.round.as_ref().unwrap();
    assert!(round.at_end());
    assert_eq!(round.counts(), Counts { accepted: 1, dismissed: 1, postponed: 0, skipped: 1 });
    assert_eq!((round.handled(), round.undecided()), (3, 1));
    let kept = std::fs::read_to_string(dir.path().join(".chen/triage.json")).unwrap();
    assert!(kept.contains("\"accepted\"") && kept.contains("\"dismissed\""), "{kept}");
    assert!(Decisions::load(dir.path()).is_ok());

    // Leaving puts the list where it was, with the finding that was chosen.
    app.triage_leave();
    assert!(app.round.is_none());
    assert_eq!(title(&app), "Two");
    assert!(app.status.starts_with("triage: 1 accepted"), "{}", app.status);
}

#[test]
fn undo_takes_back_one_step_and_goes_to_its_finding() {
    let (_dir, mut app) = app();
    app.start_triage();
    app.triage_postpone();
    app.triage_skip();
    app.triage_undo();
    assert_eq!((title(&app), app.round.as_ref().unwrap().counts().skipped), ("Three", 0));
    app.triage_undo();
    assert_eq!(title(&app), "Two");
    assert!(app.selected_finding().unwrap().triage.is_none(), "{}", app.status);
    assert_eq!(app.round.as_ref().unwrap().counts(), Counts::default());
    app.triage_undo();
    assert_eq!(app.status, "nothing to undo in this round");
}

#[test]
fn a_decision_that_cannot_be_kept_does_not_go_on() {
    let (dir, mut app) = app();
    app.start_triage();
    app.findings.set_root(dir.path().join("gone"));
    app.triage_accept();
    assert_eq!(app.round.as_ref().unwrap().position(), (1, 3));
    assert!(app.status.starts_with("not recorded"), "{}", app.status);
}

#[test]
fn a_round_takes_the_filter_and_only_what_is_undecided() {
    let (_dir, mut app) = app();
    choose(&mut app, "One");
    app.accept_finding();
    app.findings.set_filter("Three");
    app.start_triage();
    assert_eq!((title(&app), app.round.as_ref().unwrap().position()), ("Three", (1, 1)));
    // Leaving a round in which nothing was done goes straight back.
    app.triage_leave();
    assert_eq!((app.round.is_none(), app.status.as_str()), (true, "triage left"));
    app.findings.set_filter("One");
    app.start_triage();
    assert!(app.round.is_none());
    assert_eq!(app.status, "no undecided finding matches the search (Esc: all)");
}

#[test]
fn the_key_and_the_command_start_a_round_and_the_key_for_fixes_opens_the_page() {
    let (dir, mut app) = app();
    let press = |app: &mut App, c| {
        let key = crossterm::event::KeyEvent::new(crossterm::event::KeyCode::Char(c), crossterm::event::KeyModifiers::NONE);
        crate::keys::handle_key(app, key, dir.path());
    };
    press(&mut app, 'T');
    assert!(app.in_triage());
    press(&mut app, 's');
    assert_eq!(title(&app), "Three");
    press(&mut app, 'F');
    assert!(app.fix.is_some());
    press(&mut app, 'q');
    assert!(app.fix.is_none() && app.in_triage());
    press(&mut app, 'q');
    press(&mut app, 'q');
    assert!(app.round.is_none() && !app.should_quit);
    app.execute(":triage");
    assert!(app.in_triage(), "{}", app.status);
}

/// The same finding as a rescan reports it after its code was edited.
fn edited(line: u32, title: &str) -> Finding {
    let mut finding = of(line, title);
    finding.code_digest = Some("edited".into());
    finding.remediation = Some("Use the new helper.".into());
    finding
}

#[test]
fn the_words_of_a_round_follow_a_finding_whose_code_changed() {
    let (_dir, mut app) = app();
    app.start_triage();
    app.merge_findings(vec![edited(9, "Two")]);
    let words = &app.round.as_ref().unwrap().words;
    assert!(words.iter().any(|l| l.text.contains("Use the new helper.")));
}

#[test]
fn a_reason_is_dropped_when_the_code_that_it_is_about_changed() {
    let (_dir, mut app) = app();
    app.ask_reason();
    app.merge_findings(vec![edited(9, "Two")]);
    assert_eq!(app.findings.asking, None);
}

#[test]
fn taking_a_decision_back_writes_none_about_code_that_has_changed() {
    let (dir, mut app) = app();
    app.accept_finding();
    app.findings.asking = Some("a test".into());
    app.dismiss_finding();
    app.findings.pick("F-Two");
    app.merge_findings(vec![edited(9, "Two")]);
    app.undo_decision();
    let two = app.findings.all.iter().find(|f| f.id == "F-Two").unwrap();
    assert_eq!(two.triage, None, "{}", app.status);
    let kept = std::fs::read_to_string(dir.path().join(".chen/triage.json")).unwrap();
    assert!(!kept.contains("\"accepted\""), "{kept}");
}

#[test]
fn a_step_about_a_finding_that_is_gone_is_not_said_to_be_taken_back() {
    let (_dir, mut app) = app();
    app.start_triage();
    app.triage_accept();
    app.findings.refreshing = true;
    let rest = vec![of(5, "One"), of(12, "Three")];
    app.finish_scan(Ok(crate::findings::Outcome { findings: rest, left_out: Vec::new(), complete: true }));
    app.triage_undo();
    assert!(app.status.contains("not in the new analysis"), "{}", app.status);
    assert_eq!(app.round.as_ref().unwrap().counts().accepted, 1);
}
