//! The Summary panel: the counts of the atom, each with a bar for how large it is beside the
//! others.

use super::bar::grouped;
use super::draw::{self, Framed, cut, fit_path, width_of};
use super::{render_scrollbar, theme::Theme};
use crate::app::{App, Panel};
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// The longest bar.
const BAR: usize = 40;

/// The height that the panel takes of a screen of `height` rows: that of its rows, and no more
/// than 42 in a hundred of them.
pub(super) fn summary_height(app: &App, height: u16) -> u16 {
    let more = usize::from(!app.trend.series.is_empty());
    let wanted = app.summary.rows.len().saturating_add(3 + more).min(usize::from(u16::MAX)) as u16;
    // The last row is the one that is shared with the panel below.
    wanted.min((u32::from(height) * 42 / 100) as u16).max(5)
}

pub(super) fn summary_panel(app: &App, area: Rect) -> Framed {
    let path = fit_path(&one_line(&app.atom_path), (area.width as usize / 2).saturating_sub(2));
    Framed::new(area, " Summary ", app.focus == Panel::Summary).note(format!(" {path} "))
}

/// A bar of `count` out of `most` in at most `room` columns, in half columns.
fn bar(count: i64, most: i64, room: usize) -> String {
    if count <= 0 || most <= 0 || room == 0 {
        return String::new();
    }
    let halves = ((count as f64 / most as f64) * (room * 2) as f64).round().max(1.0) as usize;
    let mut out = "\u{2501}".repeat(halves / 2);
    if !halves.is_multiple_of(2) {
        out.push('\u{2578}');
    }
    out
}

pub(super) fn render_summary(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Summary;
    let inner = summary_panel(app, area).inner();
    let width = inner.width as usize;

    // The findings over the kept runs have the last line.
    let trend = app.trend.line(width.saturating_sub(1)).filter(|_| inner.height > 2);
    let viewport = (inner.height as usize).saturating_sub(1 + usize::from(trend.is_some())); // minus header
    app.summary_state.visible = viewport;
    // The rows below the header, for clicks and the wheel.
    app.summary_rows_area = Some(Rect {
        x: inner.x,
        y: inner.y + 1,
        width: inner.width,
        height: viewport as u16,
    });

    let rows = &app.summary.rows;
    let len = rows.len();
    let scroll = app.summary_state.scroll.min(len);
    let end = (scroll + viewport).min(len);

    let longest = rows.iter().map(|r| width_of(&one_line(&r.label))).max().unwrap_or(0);
    let digits = rows.iter().map(|r| grouped(r.count).len()).max().unwrap_or(0).max("Count".len());
    let names = longest.max("Node Type".len()).min(width.saturating_sub(digits + 4));
    let room = width.saturating_sub(names + digits + 6).min(BAR);
    let most = rows.iter().map(|r| r.count).max().unwrap_or(0);
    let padded = |text: &str| {
        let text = cut(text, names);
        let pad = " ".repeat(names.saturating_sub(width_of(&text)));
        format!("{text}{pad}")
    };

    let dim = Style::default().fg(theme.dim);
    let mut lines = vec![Line::styled(format!(" {}  {:>digits$}", padded("Node Type"), "Count"), dim)];
    lines.extend(rows[scroll..end].iter().enumerate().map(|(i, r)| {
        let spans = vec![
            Span::styled(padded(&one_line(&r.label)), Style::default().fg(theme.text)),
            Span::raw("  "),
            Span::styled(format!("{:>digits$}", grouped(r.count)), Style::default().fg(theme.text)),
            Span::raw("  "),
            Span::styled(bar(r.count, most, room), Style::default().fg(theme.secondary)),
        ];
        draw::row(theme, spans, width, scroll + i == app.summary_state.selected, focused)
    }));
    frame.render_widget(Paragraph::new(lines), inner);
    if let Some(trend) = trend {
        let at = Rect { y: inner.bottom() - 1, height: 1, ..inner };
        frame.render_widget(Paragraph::new(Line::styled(format!(" {}", cut(&trend, width.saturating_sub(1))), dim)), at);
    }
    render_scrollbar(frame, area, theme, len, scroll, viewport);
}

#[cfg(test)]
mod tests {
    use crate::app::{App, Panel};
    use crate::ui::testing::{drawn, lines_of, rendered_text};
    use crate::ui::theme::Theme;
    use crate::model::Summary;

    #[test]
    fn summary_collapses_when_result_shown_and_unfocused() {
        use crate::model::{Cell, ResultTable, SummaryRow};
        let summary = Summary {
            language: "PYTHONSRC".into(),
            version: "1".into(),
            rows: vec![SummaryRow { label: "Files".into(), count: 1484 }],
        };
        let mut app = App::new(None, "x.atom".into(), summary, None);
        app.output = Some(std::sync::Arc::new(ResultTable {
            title: "Methods".into(),
            columns: vec!["Name".into()],
            rows: vec![vec![Cell { v: "main".into(), k: "name".into() }]],
            total: 1,
            offset: 0,
        }));
        app.recompute_table_view();

        // Output focused: the panel gives way to the bar at the top, which has its counts.
        app.focus = Panel::Output;
        let bar = lines_of(&drawn(&mut app, &Theme::dark(), 100, 40)).remove(0);
        assert!(bar.contains("\u{25b8} 1,484 files"), "{bar}");
        assert!(!rendered_text(&mut app).contains("Node Type"));

        // A click on the bar opens it again.
        app.on_click(20, 0);
        assert_eq!(app.focus, Panel::Summary);
        let text = rendered_text(&mut app);
        assert!(text.contains("Node Type"));
        assert!(!text.contains('\u{25b8}'));
    }

    #[test]
    fn the_findings_over_the_kept_runs_have_a_line_in_words() {
        use crate::model::SummaryRow;
        use crate::trend::{Point, Series, Trend};
        let row = |label: &str| SummaryRow { label: label.into(), count: 3 };
        let summary = Summary { language: "GO".into(), version: "1".into(), rows: vec![row("Files"), row("Calls")] };
        let mut app = App::new(None, "x.atom".into(), summary, None);
        app.focus = Panel::Summary;
        let without = lines_of(&drawn(&mut app, &Theme::no_color(), 80, 24)).join("\n");
        assert!(!without.contains("Scans:"), "{without}");
        let point = |n| Point { folder: "x".into(), when: String::new(), counts: [n, 0, 0, 0, 0], complete: true };
        let series = Series { kind: "scan", scope: String::new(), points: vec![point(8), point(4)] };
        app.trend = std::sync::Arc::new(Trend { series: vec![series] });
        let text = lines_of(&drawn(&mut app, &Theme::no_color(), 80, 24)).join("\n");
        assert!(text.contains("Scans: \u{2588}\u{2585} 8, 4 open"), "{text}");
        // The rows are all there beside it.
        assert!(text.contains("Files") && text.contains("Calls"), "{text}");
    }

    #[test]
    fn counts_end_in_one_column_and_every_drawn_row_is_clickable() {
        use crate::model::SummaryRow;
        use crate::ui::testing::SIZES;
        let row = |label: &str, count| SummaryRow { label: label.into(), count };
        for (width, height) in SIZES {
            for theme in [Theme::dark(), Theme::no_color()] {
                let summary = Summary {
                    language: "PYTHONSRC".into(),
                    version: "1".into(),
                    rows: vec![row("Files", 8), row("\u{6f22}\u{5b57} methods", 1567), row("Calls", 51200)],
                };
                let mut app = App::new(None, "x.atom".into(), summary, None);
                let screen = drawn(&mut app, &theme, width, height);
                let area = app.summary_rows_area.unwrap();
                // Where the count of a row ends, in columns of the terminal.
                let ends: Vec<u16> = (area.y..area.y + 3)
                    .map(|y| {
                        let digit = |x: &u16| screen[(*x, y)].symbol().chars().all(|c| c.is_ascii_digit());
                        (area.x..area.right()).rev().find(digit).unwrap()
                    })
                    .collect();
                assert!(ends.iter().all(|x| *x == ends[0]), "{width}x{height}: {ends:?}");
                let lines = lines_of(&screen);
                assert!(lines[area.y as usize + 2].contains("51,200"));
                assert!(lines[area.y as usize + 2].contains('\u{2501}'));
                for i in 0..3 {
                    app.on_click(area.x + 1, area.y + i);
                    assert_eq!(app.summary_state.selected, i as usize);
                }
            }
        }
    }
}
