use crate::agent::finding::Severity;
use crate::app::{App, Panel};
use crate::findings::tests::finding;
use crate::model::Summary;
use crate::ui::testing::{SIZES, drawn, lines_of};
use crate::ui::theme::Theme;

fn app() -> (tempfile::TempDir, App) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.py"), "x = 1\nname = request.args[\"n\"]\nopen(name)\n").unwrap();
    let steps = [("a.py", 2, "request.args[\"n\"]"), ("a.py", 3, "open(name)")];
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    app.focus = Panel::Output;
    let found = |title: &str, line| {
        let mut finding = finding(title, ("a.py", line), Severity::High, &steps);
        finding.code_digest = Some("code".into());
        finding.id = format!("F-{line}");
        finding.fingerprint = format!("v1:{line}");
        finding
    };
    app.open_findings(dir.path(), vec![found("A path is opened", 3), found("Another", 2)]);
    app.start_triage();
    (dir, app)
}

#[test]
fn a_round_shows_the_finding_why_its_path_and_its_code_at_every_size() {
    let (_dir, mut app) = app();
    for theme in [Theme::dark(), Theme::no_color()] {
        for (width, height) in SIZES {
            let text = lines_of(&drawn(&mut app, &theme, width, height)).join("\n");
            for part in [
                "Triage 1 of 2", "HIGH", "A path is opened", "a.py:3", "Why it is dangerous", "Path 2/2", "open(name)",
                "0 accepted", " a ", "accept",
            ] {
                assert!(text.contains(part), "{width}x{height} has no {part:?}:\n{text}");
            }
        }
    }
    let text = lines_of(&drawn(&mut app, &Theme::dark(), 200, 60)).join("\n");
    assert!(text.contains("How it is usually fixed") && text.contains("What is known"), "{text}");
}

#[test]
fn the_words_can_take_the_room_and_the_end_says_what_was_done() {
    let (_dir, mut app) = app();
    app.toggle_triage_words();
    let text = lines_of(&drawn(&mut app, &Theme::dark(), 80, 24)).join("\n");
    assert!(text.contains("How it is usually fixed") && !text.contains("Path 2/2"), "{text}");
    app.triage_accept();
    assert!(app.status.starts_with("accepted"), "{}", app.status);
    app.triage_leave();
    let text = lines_of(&drawn(&mut app, &Theme::no_color(), 80, 24)).join("\n");
    assert!(text.contains("Left after 1 of 2 findings. 1 is still undecided."), "{text}");
    assert!(text.contains("1 accepted") && text.contains("back to the list"), "{text}");
}
