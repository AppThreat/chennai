//! The Summary panel: the counts of the atom, or one line of them.

use super::{header_row, panel_block, render_scrollbar, row_style, theme::Theme};
use crate::app::{App, Panel};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Style;
use ratatui::text::Span;
use ratatui::widgets::{Cell, Row, Table};
use ratatui::Frame;

pub(super) fn render_summary(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Summary;
    let block = panel_block(
        format!(" Atom Summary ({}) ", app.atom_path),
        focused,
        theme,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let viewport = inner.height.saturating_sub(1) as usize; // minus header
    app.summary_state.visible = viewport;
    // Region occupied by data rows (below the header) — used for mouse hit-testing.
    app.summary_rows_area = Some(Rect {
        x: inner.x,
        y: inner.y + 1,
        width: inner.width,
        height: viewport as u16,
    });

    let len = app.summary.rows.len();
    let scroll = app.summary_state.scroll;
    let end = (scroll + viewport).min(len);

    let rows: Vec<Row> = app.summary.rows[scroll..end]
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let sel = scroll + i == app.summary_state.selected;
            Row::new(vec![
                Cell::from(r.label.clone()),
                Cell::from(Span::styled(r.count.to_string(), Style::default().fg(theme.accent))),
            ])
            .style(row_style(sel, focused, theme))
        })
        .collect();

    let table = Table::new(rows, [Constraint::Fill(3), Constraint::Fill(1)])
        .header(header_row(&["Node Type", "Count"], theme))
        .column_spacing(2);
    frame.render_widget(table, inner);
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
}
