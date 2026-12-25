//! A result as a table.

use super::{shorten, header_row, panel_block, render_scrollbar, row_style, theme::Theme};
use crate::app::{App, Panel};
use crate::model::Cell as ModelCell;
use crate::views::one_line;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

pub(super) fn style_for_kind(kind: &str, theme: &Theme) -> Style {
    match kind {
        "name" => Style::default().fg(theme.accent).add_modifier(Modifier::BOLD),
        "code" => Style::default().fg(theme.code),
        "path" => Style::default().fg(theme.link).add_modifier(Modifier::UNDERLINED),
        "num" => Style::default().fg(theme.num),
        _ => Style::default().fg(theme.fg),
    }
}

pub(super) fn column_weight(name: &str) -> u16 {
    match name {
        "Code" | "Full Name" | "Symbol" | "Imported Entity" | "Caller" | "Calls" | "Description" => 4,
        "Package" | "Path" | "Handler" => 3,
        "File" | "Name" | "Value" => 2,
        "Line Count" | "Methods" | "Size" | "Count" | "Line" | "Uses" | "Method" | "Severity" => 1,
        _ => 2,
    }
}

pub(super) fn render_output_table(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output && !app.detail_focused;

    // Title includes the live filter (with a caret while editing) and the visible/total counts.
    let title = match &app.output {
        Some(t) => {
            let filter = if app.table_filter_edit {
                format!("  /{}_", app.table_filter)
            } else if !app.table_filter.is_empty() {
                format!("  /{}", app.table_filter)
            } else {
                String::new()
            };
            format!(
                " Output — {} ({}/{}){} ",
                t.title,
                app.table_visible.len(),
                t.rows.len(),
                filter
            )
        }
        None => " Output ".to_string(),
    };
    let block = panel_block(title, focused, theme);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(table) = app.output.as_ref() else {
        let show_questions = app.non_atom
            || (!app.starter_questions.is_empty() && app.agent_enabled);
        if show_questions {
            let lang = if !app.summary.language.is_empty() {
                &app.summary.language
            } else {
                app.project_language.as_deref().unwrap_or("the")
            };
            let heading_lines = vec![
                Line::from(Span::styled(
                    format!("How can I help you with the {lang} project today?"),
                    Style::default().fg(theme.muted),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "Try asking:",
                    Style::default().fg(theme.header).add_modifier(Modifier::BOLD),
                )),
            ];

            let selected = if app.focus == Panel::Output && app.output.is_none() {
                app.output_state.selected
            } else {
                usize::MAX
            };
            let qs = &app.starter_questions;

            // Compact single-line list: a heading block, then one left-aligned row per
            // question with a `❯` marker on the selected item.
            let heading_h = 3u16;
            let q_inner_h = heading_h + qs.len() as u16;
            let q_area_height = (q_inner_h + 2).min(inner.height);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Fill(1), Constraint::Length(q_area_height)])
                .split(inner);

            let q_area = chunks[1];
            let outer_block = Block::default()
                .borders(Borders::ALL)
                .border_type(if focused { BorderType::Thick } else { BorderType::Plain })
                .border_style(Style::default().fg(theme.input_border))
                .style(Style::default().bg(theme.input_bg));
            let q_inner = outer_block.inner(q_area);
            frame.render_widget(outer_block, q_area);

            let heading_area = Rect {
                x: q_inner.x,
                y: q_inner.y,
                width: q_inner.width,
                height: heading_h,
            };
            frame.render_widget(
                Paragraph::new(heading_lines).alignment(Alignment::Left),
                heading_area,
            );

            let list_top = q_inner.y + heading_h;
            for (i, q) in qs.iter().enumerate() {
                let is_sel = i == selected;
                let text_color = if is_sel { theme.accent } else { theme.fg };
                let marker = if is_sel { "❯ " } else { "  " };
                let mut style = Style::default().fg(text_color);
                if is_sel {
                    style = style.add_modifier(Modifier::BOLD);
                }
                let line = Line::from(vec![
                    Span::styled(marker, style.add_modifier(Modifier::BOLD)),
                    Span::styled(q.label.as_str(), style),
                ]);
                let row_area = Rect {
                    x: q_inner.x,
                    y: list_top + i as u16,
                    width: q_inner.width,
                    height: 1,
                };
                frame.render_widget(Paragraph::new(line).alignment(Alignment::Left), row_area);
            }

            app.starter_questions_area = Some(Rect {
                x: q_inner.x,
                y: list_top,
                width: q_inner.width,
                height: qs.len() as u16,
            });
        } else {
            let hint = Paragraph::new(vec![
                Line::from(Span::styled(
                    "Select a Summary row (Enter / double-click) or type a query in the REPL.",
                    Style::default().fg(theme.muted),
                )),
                Line::from(Span::styled(
                    "Press r for data flows · / to filter · 1-9 to sort by column.",
                    Style::default().fg(theme.muted),
                )),
            ]);
            frame.render_widget(hint, inner);
        }
        return;
    };

    let viewport = inner.height.saturating_sub(1) as usize; // minus header
    app.output_state.visible = viewport;
    let len = app.table_visible.len();
    let scroll = if len == 0 { 0 } else { app.output_state.scroll.min(len.saturating_sub(1)) };
    let end = (scroll + viewport).min(len);

    // Header labels carry a sort arrow on the active sort column.
    let col_names: Vec<String> = table
        .columns
        .iter()
        .enumerate()
        .map(|(i, c)| match app.table_sort {
            Some((sc, asc)) if sc == i => format!("{c} {}", if asc { "▲" } else { "▼" }),
            _ => c.clone(),
        })
        .collect();
    let col_refs: Vec<&str> = col_names.iter().map(String::as_str).collect();
    let constraints: Vec<Constraint> =
        table.columns.iter().map(|c| Constraint::Fill(column_weight(c))).collect();

    // Mirror the Table's column layout so header clicks can be mapped to a column for sorting.
    let col_rects = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(constraints.clone())
        .spacing(1)
        .split(inner);
    app.table_header_cells = col_rects
        .iter()
        .map(|r| Rect { x: r.x, y: inner.y, width: r.width, height: 1 })
        .collect();

    let rows: Vec<Row> = app.table_visible[scroll..end]
        .iter()
        .enumerate()
        .map(|(i, &row_idx)| {
            let sel = scroll + i == app.output_state.selected;
            let cs: Vec<Cell> = table.rows[row_idx]
                .iter()
                .enumerate()
                .map(|(column, cell): (usize, &ModelCell)| {
                    // A path that does not fit keeps the file name.
                    let room = col_rects.get(column).map_or(usize::MAX, |r| r.width as usize);
                    let is_path = cell.k == "path" || matches!(table.columns.get(column).map(String::as_str), Some("File" | "Path"));
                    let text = if is_path { shorten(&cell.v, room) } else { cell.v.clone() };
                    Cell::from(Span::styled(text, style_for_kind(&cell.k, theme)))
                })
                .collect();
            Row::new(cs).style(row_style(sel, focused, theme))
        })
        .collect();

    let widget = Table::new(rows, constraints)
        .header(header_row(&col_refs, theme))
        .column_spacing(1);
    frame.render_widget(widget, inner);
    render_scrollbar(frame, area, theme, len, scroll, viewport);

    if len == 0 && inner.height > 1 {
        let message = if table.rows.is_empty() {
            let asked = one_line(&app.asked);
            let asked = if asked.is_empty() { one_line(&table.title) } else { asked };
            format!("There are no rows for the query: {asked}")
        } else {
            format!("No row matches /{}. Press / and erase it to see all rows.", one_line(&app.table_filter))
        };
        let below = Rect { y: inner.y + 1, height: inner.height - 1, ..inner };
        let message = Paragraph::new(message).style(Style::default().fg(theme.muted)).wrap(Wrap { trim: true });
        frame.render_widget(message, below);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::testing::{SIZES, drawn, rendered_text, text_of};
    use crate::ui::theme::Theme;
    use crate::model::{Cell, ResultTable, Summary};

    #[test]
    fn renders_output_table_with_line_count_column() {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.output = Some(ResultTable {
            title: "Methods".into(),
            columns: vec!["Name".into(), "File".into(), "Line Count".into()],
            rows: vec![vec![
                Cell { v: "main".into(), k: "name".into() },
                Cell { v: "a.c".into(), k: "path".into() },
                Cell { v: "12".into(), k: "num".into() },
            ]],
            total: 1,
            offset: 0,
        });
        app.recompute_table_view();
        app.focus = Panel::Output;
        let text = rendered_text(&mut app);
        assert!(text.contains("Output — Methods"));
        assert!(text.contains("Line Count"));
        assert!(text.contains("main"));
        assert!(text.contains("a.c"));
    }

    fn methods_table_app() -> App {
        use crate::model::{Cell, ResultTable};
        let row = |n: &str, lc: &str| {
            vec![
                Cell { v: n.into(), k: "name".into() },
                Cell { v: lc.into(), k: "num".into() },
            ]
        };
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.output = Some(ResultTable {
            title: "Methods".into(),
            columns: vec!["Name".into(), "Line Count".into()],
            rows: vec![row("charlie", "30"), row("alpha", "100"), row("bravo", "9")],
            total: 3,
            offset: 0,
        });
        app.recompute_table_view();
        app.focus = Panel::Output;
        app
    }

    #[test]
    fn table_filter_narrows_visible_rows() {
        let mut app = methods_table_app();
        assert_eq!(app.table_visible.len(), 3);
        app.start_table_filter();
        for c in "alp".chars() {
            app.table_filter_input(c);
        }
        assert_eq!(app.table_visible.len(), 1);
        let text = rendered_text(&mut app);
        assert!(text.contains("alpha"));
        assert!(!text.contains("charlie"));
        assert!(text.contains("/alp"));
    }

    #[test]
    fn clicking_a_column_header_sorts_by_it() {
        let mut app = methods_table_app();
        // Render once so the header-cell rects are populated.
        let _ = rendered_text(&mut app);
        assert!(!app.table_header_cells.is_empty());
        // Click within the second column's header cell.
        let cell = app.table_header_cells[1];
        app.on_click(cell.x + 1, cell.y);
        assert_eq!(app.table_sort, Some((1, true)));
        let order: Vec<&str> =
            app.table_visible.iter().map(|&i| app.output.as_ref().unwrap().rows[i][1].v.as_str()).collect();
        assert_eq!(order, vec!["9", "30", "100"]);
        // Clicking the same header again flips the direction.
        app.on_click(cell.x + 1, cell.y);
        assert_eq!(app.table_sort, Some((1, false)));
    }

    #[test]
    fn table_sort_orders_rows_numerically_and_lexically() {
        let mut app = methods_table_app();
        // Sort by Line Count (column 1): numeric, ascending → 9, 30, 100.
        app.sort_by_column(1);
        let order: Vec<&str> =
            app.table_visible.iter().map(|&i| app.output.as_ref().unwrap().rows[i][1].v.as_str()).collect();
        assert_eq!(order, vec!["9", "30", "100"]);
        // Toggle to descending.
        app.sort_by_column(1);
        let order: Vec<&str> =
            app.table_visible.iter().map(|&i| app.output.as_ref().unwrap().rows[i][1].v.as_str()).collect();
        assert_eq!(order, vec!["100", "30", "9"]);
        // Sort by Name (column 0): lexicographic ascending.
        app.sort_by_column(0);
        let names: Vec<&str> =
            app.table_visible.iter().map(|&i| app.output.as_ref().unwrap().rows[i][0].v.as_str()).collect();
        assert_eq!(names, vec!["alpha", "bravo", "charlie"]);
    }

    #[test]
    fn a_table_without_rows_says_for_which_query() {
        for (width, height) in SIZES {
            let mut app = methods_table_app();
            app.table_filter = "zzz".into();
            app.recompute_table_view();
            let screen = text_of(&drawn(&mut app, &Theme::dark(), width, height));
            assert!(screen.contains("No row matches /zzz"), "{width}x{height}");
            app.output.as_mut().unwrap().rows.clear();
            app.table_filter.clear();
            app.asked = "atom.call.name(\"none\")".into();
            app.recompute_table_view();
            let screen = text_of(&drawn(&mut app, &Theme::dark(), width, height));
            assert!(screen.contains("There are no rows for the query: atom.call.name(\"none\")"), "{width}x{height}");
        }
    }
}
