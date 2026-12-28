use crate::agent::diff::diff;
use crate::agent::finding::Severity;
use crate::agent::report::Report;
use crate::app::App;
use crate::compare::Page;
use crate::compare::tests::{a, report_in};
use crate::model::Summary;
use crate::ui::testing::{SIZES, drawn, lines_of};
use crate::ui::theme::Theme;

fn compared() -> App {
    let dir = tempfile::tempdir().unwrap();
    let read = |name: &str, findings| {
        let folder = dir.path().join(name);
        report_in(&folder, findings);
        Report::read(&folder.join("report.json")).unwrap().0
    };
    let old = read("old", vec![a("gone", 2, Severity::Low)]);
    let new = read("new", vec![a("came\x1b]0;x\x07", 3, Severity::Critical)]);
    let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
    app.compare = Some(Box::new(Page::of(diff(&old, &new))));
    app
}

#[test]
fn the_comparison_is_drawn_with_its_words_at_every_size_and_without_color() {
    let mut app = compared();
    for theme in [Theme::dark(), Theme::no_color()] {
        for (width, height) in SIZES {
            let buffer = drawn(&mut app, &theme, width, height);
            let lines = lines_of(&buffer);
            let text = lines.join("\n");
            for word in ["Compare", "New  1", "No longer reported  1", "Unchanged", "came", "gone", "Critical"] {
                assert!(text.contains(word), "{width}: {word}\n{text}");
            }
            assert!(!text.contains('\u{1b}'));
            assert!(lines.last().unwrap().contains("save"), "{text}");
        }
    }
    let page = app.compare.as_ref().unwrap();
    assert!(!page.rows.is_empty() && !page.chips.is_empty());
    // Clicks: a severity filters, a line is chosen.
    let (area, _) = page.chips[0].clone();
    app.click_compare(area.x, area.y);
    assert_eq!(app.compare.as_ref().unwrap().severities, [Severity::Critical]);
}

#[test]
fn a_comparison_is_drawn_at_the_smallest_sizes() {
    let mut app = compared();
    for width in [1, 2, 3, 5, 8, 13, 20, 33, 49, 80] {
        for height in 1..=13 {
            drawn(&mut app, &Theme::dark(), width, height);
        }
    }
    let page = app.compare.as_mut().unwrap();
    page.sides = vec![crate::compare::Side::file("a".repeat(200).into())];
    page.picker = Some(Default::default());
    for width in [1, 3, 8, 20, 80] {
        for height in [1, 3, 6, 24] {
            drawn(&mut app, &Theme::no_color(), width, height);
        }
    }
}
