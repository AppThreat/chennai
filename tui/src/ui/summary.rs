//! The Summary panel: the counts of the atom, or one line of them.

use super::{header_row, panel_block, render_scrollbar, row_style, theme::Theme};
use crate::app::{App, Panel};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table};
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

/// One-line summary shown when the panel is collapsed: language + a few top counts + a hint.
pub(super) fn render_summary_collapsed(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    app.summary_rows_area = None; // no rows to hit-test while collapsed
    let counts = app
        .summary
        .rows
        .iter()
        .take(4)
        .map(|r| format!("{} {}", r.label, r.count))
        .collect::<Vec<_>>()
        .join(" · ");
    let line = Line::from(vec![
        Span::styled("▸ Atom Summary ", Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
        Span::styled(counts, Style::default().fg(theme.fg)),
        Span::styled("  (Tab/click to expand)", Style::default().fg(theme.muted)),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

#[cfg(test)]
mod tests {
    use crate::app::{App, Panel};
    use crate::ui::testing::rendered_text;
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

        // Output focused → summary collapses to the one-line hint, no full table header.
        app.focus = Panel::Output;
        let text = rendered_text(&mut app);
        assert!(text.contains("Tab/click to expand"));
        assert!(!text.contains("Node Type"));

        // Focusing the summary expands it again.
        app.focus = Panel::Summary;
        let text = rendered_text(&mut app);
        assert!(text.contains("Node Type"));
        assert!(!text.contains("Tab/click to expand"));
    }
}
