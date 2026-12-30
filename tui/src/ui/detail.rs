//! The details of a row, beside its table: what it is and what belongs to it, and below that
//! its source code.

use crate::outside::places;
use super::draw::{self, Framed, width_of};
use super::table::Grid;
use super::{code, render_scrollbar, shorten, theme::Theme};
use crate::app::{App, Panel};
use crate::flows::scope;
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// The frames of the details in `area`: one for the facts, and one below it for the source code
/// where there is some. The two share a line.
pub(super) fn detail_panels(app: &App, area: Rect) -> Vec<Framed> {
    let focused = app.focus == Panel::Output && app.detail_focused;
    let Some(detail) = &app.detail else { return Vec::new() };
    let children = match detail.call_tree.is_empty() {
        true => detail.child_rows.len(),
        false => detail.call_tree.len(),
    };
    let note = match (detail.call_tree.is_empty(), detail.child_title.is_empty()) {
        (false, _) => format!(" {} ", draw::cut(&scope::of_call_tree(&detail.call_tree), usize::from(area.width).saturating_sub(14))),
        (true, true) => String::new(),
        (true, false) => format!(" {} {children} ", one_line(&detail.child_title)),
    };
    if app.detail_source.is_none() {
        return vec![Framed::new(area, " Detail ", focused).note(note)];
    }
    // The facts take what they need, up to a little more than half of the height.
    let wanted = detail.props.len().saturating_add(children).saturating_add(4);
    let high = wanted.min(usize::from(area.height) * 11 / 20).max(5) as u16;
    let [facts, source] =
        Layout::vertical([Constraint::Length(high), Constraint::Min(3)]).spacing(-1).areas(area);
    vec![
        Framed::new(facts, " Detail ", focused).note(note),
        Framed::new(source, " Source ", focused),
    ]
}

/// The content of the frames of [`detail_panels`], which are drawn already.
pub(super) fn render_node_detail(frame: &mut Frame, app: &mut App, theme: &Theme, panels: &[Framed]) {
    // Borrowed, not copied: the rows and the code of a large method are megabytes.
    let Some(detail) = &app.detail else { return };
    let Some(facts) = panels.first() else { return };
    let inner = facts.inner();
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let props_height = (detail.props.len() as u16 + 1).min((inner.height / 2).max(1));
    let [props, child_area] =
        Layout::vertical([Constraint::Length(props_height), Constraint::Min(0)]).areas(inner);

    let names = detail.props.iter().map(|p| width_of(&p.label)).max().unwrap_or(0).min(inner.width as usize / 3);
    let value_room = (inner.width as usize).saturating_sub(names + 4);
    let prop_lines: Vec<Line> = detail
        .props
        .iter()
        .map(|p| {
            let label = draw::cut(&one_line(&p.label), names);
            let pad = " ".repeat(names.saturating_sub(width_of(&label)));
            Line::from(vec![
                Span::styled(format!(" {label}{pad}  "), Style::default().fg(theme.dim)),
                Span::styled(shorten(&one_line(&p.value), value_room), Style::default().fg(theme.text)),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(prop_lines), props);
    let root = app.source_root.as_deref().map(std::path::Path::new);
    let prop = |name| detail.props.iter().position(|p| p.label == name).map(|at| (at, detail.props[at].value.as_str()));
    if let Some((at, file)) = prop("File")
        && (at as u16) < props.height
    {
        let line = prop("Line").and_then(|(_, v)| v.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok());
        let row = Rect { y: props.y + at as u16, height: 1, ..props };
        places::place(frame.buffer_mut(), row, root, file, line);
    }

    app.detail_child_area = Some(child_area); // for mouse hit-testing
    let width = child_area.width as usize;
    let child_rows_count = detail.child_rows.len();
    let child_viewport = child_area.height.saturating_sub(1) as usize; // minus header
    app.detail_child_visible = child_viewport;
    let child_scroll = if child_rows_count > 0 {
        app.detail_child_scroll.min(child_rows_count - 1)
    } else {
        0
    };
    app.detail_child_scroll = child_scroll;
    let end = (child_scroll + child_viewport).min(child_rows_count);
    // The scrollbar is on the border at the right of the facts.
    let track = Rect { x: facts.area.x, width: facts.area.width, ..child_area };
    let track = Rect { y: track.y.saturating_sub(1), height: track.height + 2, ..track };

    if !detail.call_tree.is_empty() {
        // Render call-graph tree instead of a flat table.
        let tree_total = detail.call_tree.len();
        let tree_scroll = app.detail_child_scroll.min(tree_total - 1);
        app.detail_child_scroll = tree_scroll;
        let tree_lines: Vec<Line> = detail
            .call_tree
            .iter()
            .skip(tree_scroll)
            .take(child_area.height as usize)
            .map(|node| {
                let indent = "\u{2502}   ".repeat(node.depth.saturating_sub(1));
                let connector = if node.depth == 0 { "" } else { "\u{251c}\u{2500} " };
                let loc = if !node.file.is_empty() {
                    let short_file = node.file.rsplit('/').next().unwrap_or(&node.file);
                    if node.line.is_empty() {
                        format!("  {short_file}")
                    } else {
                        format!("  {short_file}:{}", node.line)
                    }
                } else {
                    String::new()
                };
                // Shorten label: keep last two segments of full name
                let parts: Vec<&str> = node.label.split('.').collect();
                let short_label = match parts.len() > 2 {
                    true => format!("\u{2026}{}", parts[parts.len() - 2..].join(".")),
                    false => node.label.clone(),
                };
                let label_style = match node.depth {
                    0 => Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
                    _ => Style::default().fg(theme.text),
                };
                Line::from(vec![
                    Span::styled(format!(" {indent}{connector}"), Style::default().fg(theme.faint)),
                    Span::styled(one_line(&short_label), label_style),
                    Span::styled(one_line(&loc), Style::default().fg(theme.secondary)),
                ])
            })
            .collect();
        frame.render_widget(Paragraph::new(tree_lines), child_area);
        for (row, node) in child_area.rows().zip(detail.call_tree.iter().skip(tree_scroll)) {
            places::place(frame.buffer_mut(), row, root, &node.file, node.line.parse().ok());
        }
        render_scrollbar(frame, track, theme, tree_total, tree_scroll, child_area.height as usize);
    } else if !detail.child_columns.is_empty() && child_rows_count > 0 {
        let grid = Grid::new(&detail.child_columns, &detail.child_rows, child_area);
        let mut lines = vec![grid.header(theme, &detail.child_columns, None, width)];
        lines.extend(detail.child_rows[child_scroll..end].iter().map(|row| grid.row(theme, row, width, false, false)));
        frame.render_widget(Paragraph::new(lines), child_area);
        render_scrollbar(frame, track, theme, child_rows_count, child_scroll, child_viewport);
    } else if child_rows_count == 0 && !detail.child_title.is_empty() {
        let headline = format!("No {}: none reported", one_line(&detail.child_title).to_lowercase());
        draw::empty_state(frame, theme, child_area, &headline, &[], &[], 0);
    }

    if let Some(source) = panels.get(1) {
        render_source(frame, app, theme, source);
    }
}

/// The code under the details, with the numbers that its lines have in the file.
fn render_source(frame: &mut Frame, app: &mut App, theme: &Theme, panel: &Framed) {
    app.detail_code_area = Some(panel.area); // for mouse hit-testing
    let inner = panel.inner();
    let viewport = inner.height as usize;
    app.detail_code_visible = viewport;
    let Some(source) = &app.detail_source else { return };
    let total = source.lines.len();
    let scroll = app.detail_code_scroll.min(total.saturating_sub(1));
    app.detail_code_scroll = scroll;
    let end = (scroll + viewport).min(total);
    let digits = (source.first_line + total).to_string().len().max(4);
    let bar = Style::default().fg(theme.accent);
    let lines: Vec<Line> = (scroll..end)
        .map(|i| {
            let number = source.first_line + i;
            let spans = code::spans(&source.lines[i], &source.marks[i], 0, theme);
            let chosen = (source.chosen == Some(number)).then_some(bar);
            code::numbered(theme, number, digits, spans, inner.width as usize, chosen)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
    render_scrollbar(frame, panel.area, theme, total, scroll, viewport);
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

    #[test]
    fn the_details_share_their_borders_with_the_table_and_with_each_other() {
        for (width, height) in SIZES {
            for theme in [Theme::dark(), Theme::no_color()] {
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
                    props: vec![Prop { label: "Full name".into(), value: "\u{6f22}\u{5b57}".repeat(100) }],
                    child_title: "Calls".into(),
                    child_columns: vec!["Name".into(), "Line".into()],
                    code: Some("return 7".into()),
                    ..Default::default()
                });
                let lines = lines_of(&drawn(&mut app, &theme, width, height));
                let all = lines.join("\n");
                assert!(all.contains("No calls: none reported"), "{width}x{height}:\n{all}");
                assert!(!all.contains("\u{2502}\u{2502}") && !all.contains("\u{256e}\u{256d}"), "{all}");
                assert!(all.contains("Source"));
            }
        }
    }
}
