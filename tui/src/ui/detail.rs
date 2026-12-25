//! The details of a row, beside its table.

use super::{code, header_row, panel_block, render_scrollbar, table::{column_weight, style_for_kind}, theme::Theme};
use crate::app::{App, Panel};
use crate::model::Cell as ModelCell;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table};
use ratatui::Frame;

pub(super) fn render_node_detail(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output && app.detail_focused;
    // Borrowed, not copied: the rows and the code of a large method are megabytes.
    let Some(detail) = &app.detail else { return };

    let title = if detail.child_title.is_empty() {
        " Detail ".to_string()
    } else {
        format!(" Detail — {} ", detail.child_title)
    };
    let block = panel_block(title, focused, theme);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let props_height = (detail.props.len() as u16 + 1).min(inner.height / 3);
    let has_code = app.detail_source.is_some();
    let constraints = if has_code {
        vec![
            Constraint::Length(props_height),
            Constraint::Percentage(40),
            Constraint::Min(3),
        ]
    } else {
        vec![
            Constraint::Length(props_height),
            Constraint::Min(3),
        ]
    };
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(inner);

    let prop_lines: Vec<Line> = detail.props.iter().map(|p| {
        Line::from(vec![
            Span::styled(format!("{}: ", p.label), Style::default().fg(theme.muted)),
            Span::styled(p.value.clone(), Style::default().fg(theme.fg)),
        ])
    }).collect();
    frame.render_widget(Paragraph::new(prop_lines), sections[0]);

    let child_area = sections[1];
    app.detail_child_area = Some(child_area); // for mouse hit-testing
    let child_rows_count = detail.child_rows.len();
    let child_viewport = child_area.height.saturating_sub(1) as usize; // minus header
    app.detail_child_visible = child_viewport;
    let child_scroll = if child_rows_count > 0 {
        app.detail_child_scroll.min(child_rows_count - 1)
    } else { 0 };
    app.detail_child_scroll = child_scroll;
    let end = (child_scroll + child_viewport).min(child_rows_count);

    let has_call_tree = !detail.call_tree.is_empty();
    if has_call_tree {
        // Render call-graph tree instead of a flat table.
        let tree_nodes = &detail.call_tree;
        let tree_total = tree_nodes.len();
        let tree_scroll = if tree_total > 0 {
            app.detail_child_scroll.min(tree_total - 1)
        } else { 0 };
        app.detail_child_scroll = tree_scroll;
        let tree_end = (tree_scroll + child_viewport).min(tree_total);

        let tree_lines: Vec<Line> = if tree_scroll < tree_end {
            tree_nodes[tree_scroll..tree_end].iter().map(|node| {
                let indent = "│   ".repeat(node.depth.saturating_sub(1));
                let connector = if node.depth == 0 { "" } else { "├─ " };
                let loc = if !node.file.is_empty() {
                    let short_file = node.file.rsplit('/').next().unwrap_or(&node.file);
                    if node.line.is_empty() {
                        format!("  {}", short_file)
                    } else {
                        format!("  {}:{}", short_file, node.line)
                    }
                } else {
                    String::new()
                };
                // Shorten label: keep last two segments of full name
                let short_label = {
                    let parts: Vec<&str> = node.label.split('.').collect();
                    if parts.len() > 2 {
                        format!("…{}", parts[parts.len()-2..].join("."))
                    } else {
                        node.label.clone()
                    }
                };
                let label_style = if node.depth == 0 {
                    Style::default().fg(theme.header).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(theme.accent)
                };
                Line::from(vec![
                    Span::styled(format!("{}{}", indent, connector), Style::default().fg(theme.muted)),
                    Span::styled(short_label, label_style),
                    Span::styled(loc, Style::default().fg(theme.muted)),
                ])
            }).collect()
        } else {
            vec![]
        };

        frame.render_widget(Paragraph::new(tree_lines), child_area);
        render_scrollbar(frame, child_area, theme, tree_total, tree_scroll, child_viewport);
    } else if !detail.child_columns.is_empty() && child_rows_count > 0 {
        let col_refs: Vec<&str> = detail.child_columns.iter().map(String::as_str).collect();
        let constraints_child: Vec<Constraint> =
            detail.child_columns.iter().map(|c| Constraint::Fill(column_weight(c))).collect();

        let rows: Vec<Row> = if child_scroll < end {
            detail.child_rows[child_scroll..end].iter().map(|row| {
                let cs: Vec<Cell> = row.iter().map(|cell: &ModelCell| {
                    Cell::from(Span::styled(cell.v.clone(), style_for_kind(&cell.k, theme)))
                }).collect();
                Row::new(cs)
            }).collect()
        } else {
            vec![]
        };

        let child_table = Table::new(rows, constraints_child)
            .header(header_row(&col_refs, theme))
            .column_spacing(1);
        frame.render_widget(child_table, child_area);
        render_scrollbar(frame, child_area, theme, child_rows_count, child_scroll, child_viewport);
    } else if child_rows_count == 0 && !detail.child_title.is_empty() && !has_call_tree {
        let hint = Paragraph::new(Line::from(Span::styled(
            format!("No {}.", detail.child_title.to_lowercase()),
            Style::default().fg(theme.muted),
        )));
        frame.render_widget(hint, child_area);
    }

    if has_code {
        render_source(frame, app, theme, sections[2]);
    }
}

/// The code under the details, with the numbers that its lines have in the file.
fn render_source(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    app.detail_code_area = Some(area); // for mouse hit-testing
    // Inner height after the TOP border title row.
    let viewport = area.height.saturating_sub(1) as usize;
    app.detail_code_visible = viewport;
    let Some(source) = &app.detail_source else { return };
    let total = source.lines.len();
    let scroll = app.detail_code_scroll.min(total.saturating_sub(1));
    app.detail_code_scroll = scroll;
    let end = (scroll + viewport).min(total);
    let digits = (source.first_line + total).to_string().len().max(4);
    let lines: Vec<Line> = (scroll..end)
        .map(|i| {
            let number = source.first_line + i;
            let chosen = source.chosen == Some(number);
            let mark = if chosen { '>' } else { ' ' };
            let mut spans =
                vec![Span::styled(format!("{mark}{number:digits$} "), Style::default().fg(theme.muted))];
            spans.extend(code::spans(&source.lines[i], &source.marks[i], 0, theme));
            let line = Line::from(spans);
            if chosen { line.style(theme.chosen_line()) } else { line }
        })
        .collect();
    let block = Block::default()
        .borders(Borders::TOP)
        .title(" Source ")
        .border_style(Style::default().fg(theme.muted))
        .title_style(Style::default().fg(theme.header));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    frame.render_widget(Paragraph::new(lines), inner);
    render_scrollbar(frame, area, theme, total, scroll, viewport);
}

#[cfg(test)]
mod tests {
    use crate::app::{App, Panel};
    use crate::model::{Cell, NodeDetail, Prop, ResultTable, Summary};
    use crate::ui::testing::{SIZES, drawn, lines_of};
    use crate::ui::theme::Theme;

    #[test]
    fn the_source_of_a_row_is_shown_with_its_line_numbers_and_marked() {
        let theme = Theme::dark();
        for (width, height) in SIZES {
            let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
            app.output = Some(std::sync::Arc::new(ResultTable {
                title: "Methods".into(),
                columns: vec!["Name".into()],
                rows: vec![vec![Cell { v: "f".into(), k: "name".into() }]],
                total: 1,
                offset: 0,
            }));
            app.recompute_table_view();
            app.focus = Panel::Output;
            app.detail_query_kind = Some("methods".into());
            app.show_detail(NodeDetail {
                props: vec![
                    Prop { label: "File".into(), value: "B.java".into() },
                    Prop { label: "Line".into(), value: "1207\u{2013}1208".into() },
                ],
                code: Some("int f() {\n  return 7; }".into()),
                ..Default::default()
            });
            let screen = drawn(&mut app, &theme, width, height);
            let lines = lines_of(&screen);
            let row = lines.iter().position(|l| l.contains("1208   return 7")).unwrap_or_else(|| {
                panic!("{width}x{height}:\n{}", lines.join("\n"))
            });
            let column = lines[row].chars().position(|c| c == 'r').unwrap() as u16;
            assert_eq!(screen[(column, row as u16)].fg, theme.keyword);
        }
    }
}
