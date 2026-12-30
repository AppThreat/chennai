use crate::app::App;
use crate::findings::tests::finding;
use crate::agent::finding::Severity;
use crate::model::Summary;
use crate::ui::testing::{SIZES, drawn, lines_of};
use crate::ui::theme::Theme;
use crate::findings::Pane;
use ratatui::style::Color;

#[test]
fn only_the_findings_that_are_shown_are_put_into_words() {
    let found = (1..=2_000).map(|i| finding("One", ("a.go", i), Severity::High, &[("a.go", i, "run(1)")]));
    let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
    app.open_findings(std::path::Path::new("."), found.collect());
    super::MADE.set(0);
    drawn(&mut app, &Theme::dark(), 120, 40);
    assert!((1..40).contains(&super::MADE.get()), "{}", super::MADE.get());
}

#[test]
fn the_code_of_a_finding_is_highlighted() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.go"), "package a\n\treturn run(1)\n").unwrap();
    let theme = Theme::dark();
    for (width, height) in SIZES {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.open_findings(dir.path(), vec![finding("One", ("a.go", 2), Severity::High, &[("a.go", 2, "run(1)")])]);
        let screen = drawn(&mut app, &theme, width, height);
        let lines = lines_of(&screen);
        let row = lines.iter().position(|l| l.contains("\u{258c} 2     return run(1)")).unwrap_or_else(|| {
            panic!("{width}x{height}:\n{}", lines.join("\n"))
        });
        let column = lines[row].find("return").map(|at| lines[row][..at].chars().count()).unwrap();
        assert_eq!(screen[(column as u16, row as u16)].fg, theme.keyword);
    }
}

/// A finding whose file has a long path and wide characters, with another that has a short
/// name, in a folder of its own.
fn awkward() -> (tempfile::TempDir, App) {
    let dir = tempfile::tempdir().unwrap();
    let long = "services/payment_gateway/internal/handlers/\u{6ce8}\u{6587}/very_long_file_name_of_orders.go";
    let code = "x := \"\u{6f22}\u{5b57}\u{6f22}\u{5b57}\"\n".repeat(5);
    std::fs::create_dir_all(dir.path().join(long).parent().unwrap()).unwrap();
    std::fs::write(dir.path().join(long), code).unwrap();
    let wide = "Untrusted input reaches \u{6f22}\u{5b57}".repeat(6);
    let mut two = finding("Two", ("a.go", 12345), Severity::Low, &[("a.go", 12345, "y")]);
    two.cwe = Some("CWE-1021".into());
    let one = finding(&wide, (long, 3), Severity::Critical, &[(long, 3, "run(\"\u{6f22}\u{5b57}\")")]);
    let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
    app.open_findings(dir.path(), vec![one, two]);
    (dir, app)
}

/// The column of the last cell of `needle` in the row, counted in cells.
fn ends_at(row: &str, needle: &str) -> usize {
    let at = row.find(needle).unwrap_or_else(|| panic!("no {needle} in {row}"));
    row[..at + needle.len()].chars().count()
}

#[test]
fn cwe_and_line_stand_in_columns_and_the_chosen_row_fills_the_list() {
    let theme = Theme::dark();
    for (width, height) in SIZES {
        let (_dir, mut app) = awkward();
        let screen = drawn(&mut app, &theme, width, height);
        let lines = lines_of(&screen);
        let list = app.findings.list_area.unwrap();
        let rows: Vec<usize> = app.findings.list_rows.iter().map(|(y, _)| *y as usize).collect();
        let row_with = |needle: &str| {
            let found = rows.iter().find(|&&y| lines[y].contains(needle));
            &lines[*found.unwrap_or_else(|| panic!("{width}x{height}: {needle}\n{}", lines.join("\n")))]
        };
        let (first, second) = (row_with("CRIT"), row_with("LOW "));
        assert_eq!(ends_at(first, "CWE-78"), ends_at(second, "CWE-1021"), "{width}x{height}");
        assert_eq!(ends_at(first, ":3"), ends_at(second, ":12345"), "{width}x{height}");
        // The heading keeps the name of the file, however long its path is.
        row_with("very_long_file_name_of_orders.go");
        // The bar is at the left edge, and the fill goes to the right edge.
        let y = *rows.iter().find(|&&y| lines[y].contains("CRIT")).unwrap() as u16;
        let inner = list.x + 1..list.x + list.width - 1;
        assert_eq!(screen[(inner.start, y)].symbol(), "\u{258c}");
        for x in inner.start..inner.end {
            let cell = &screen[(x, y)];
            // Cells behind a wide character are not drawn, and the badge has its own fill.
            if cell.symbol() != " " || x + 1 == inner.end {
                assert!([theme.selection, theme.critical].contains(&cell.bg), "{width}x{height} at {x}");
            }
        }
        // The border on the right of every row of the screen is where it belongs.
        for &y in &rows {
            let edge = screen[(width - 1, y as u16)].symbol();
            assert!("\u{2502}\u{2524}\u{2590}".contains(edge), "{width}x{height} row {y}: {edge}");
        }
    }
}

#[test]
fn the_findings_have_no_color_without_colors_and_still_show_what_is_chosen() {
    let theme = Theme::no_color();
    for (width, height) in SIZES {
        let (_dir, mut app) = awkward();
        let screen = drawn(&mut app, &theme, width, height);
        for cell in screen.content() {
            assert_eq!((cell.fg, cell.bg), (Color::Reset, Color::Reset), "{:?}", cell.symbol());
        }
        let text = lines_of(&screen).join("\n");
        assert!(text.contains("\u{258c} CRIT") && text.contains("crit 1") && text.contains("low 1"), "{text}");
        assert!(text.contains('\u{250f}'), "the panel with the focus has a thick border");
    }
}

#[test]
fn a_click_on_a_line_that_two_panels_share_goes_to_the_one_below_or_to_the_right() {
    let (_dir, mut app) = awkward();
    drawn(&mut app, &Theme::dark(), 120, 40);
    let code = app.findings.code_area.unwrap();
    app.on_click(code.x + 3, code.y);
    assert_eq!(app.findings.pane, Pane::Code);
    let path = app.findings.path_area.unwrap();
    app.on_click(path.x, path.y + 1);
    assert_eq!(app.findings.pane, Pane::Path);
    for &(y, place) in &app.findings.path_rows.clone() {
        app.on_click(path.x + 4, y);
        assert_eq!(app.findings.places.selected, place);
    }
    drawn(&mut app, &Theme::dark(), 80, 24);
    let (tab, pane) = app.findings.tab_areas[2];
    assert!(!app.findings.list_area.unwrap().contains((tab.x, tab.y).into()));
    app.on_click(tab.x + 1, tab.y);
    assert_eq!(app.findings.pane, pane);
}
