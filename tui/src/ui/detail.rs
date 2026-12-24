//! The details of a row, beside its table.

use super::{header_row, panel_block, render_scrollbar, table::{column_weight, style_for_kind}, theme::Theme};
use crate::app::{App, Panel};
use crate::model::Cell as ModelCell;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table};
use ratatui::Frame;

pub(super) fn render_node_detail(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output && app.detail_focused;
    let detail = match app.detail.as_ref() {
        Some(d) => d.clone(),
        None => return,
    };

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
    let has_code = detail.code.is_some();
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
        let code_area = sections[2];
        app.detail_code_area = Some(code_area); // for mouse hit-testing
        if let Some(code) = &detail.code {
            let code_lines: Vec<&str> = code.lines().collect();
            let code_total = code_lines.len();
            // Inner height after the TOP border title row.
            let code_viewport = code_area.height.saturating_sub(1) as usize;
            app.detail_code_visible = code_viewport;
            let code_scroll = if code_total > 0 {
                app.detail_code_scroll.min(code_total - 1)
            } else { 0 };
            app.detail_code_scroll = code_scroll;
            let code_end = (code_scroll + code_viewport).min(code_total);

            let rendered_lines: Vec<Line> = if code_scroll < code_end {
                code_lines[code_scroll..code_end]
                    .iter()
                    .enumerate()
                    .map(|(i, ln)| {
                        Line::from(vec![
                            Span::styled(
                                format!("{:4} ", code_scroll + i + 1),
                                Style::default().fg(theme.muted),
                            ),
                            Span::styled(ln.to_string(), Style::default().fg(theme.fg)),
                        ])
                    })
                    .collect()
            } else {
                vec![]
            };
            let code_block = Block::default()
                .borders(Borders::TOP)
                .title(" Source ")
                .border_style(Style::default().fg(theme.muted))
                .title_style(Style::default().fg(theme.header));
            let code_inner = code_block.inner(code_area);
            frame.render_widget(code_block, code_area);
            frame.render_widget(Paragraph::new(rendered_lines), code_inner);
            render_scrollbar(frame, code_area, theme, code_total, code_scroll, code_viewport);
        }
    }
}
