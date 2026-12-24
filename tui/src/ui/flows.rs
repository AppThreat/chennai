//! Data flows: the list of them and the steps of the chosen one.

use super::{panel_block, render_scrollbar, row_style, theme::Theme, truncate};
use crate::app::App;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph};
use ratatui::Frame;

/// Icon + colour for a flow step kind.
pub(super) fn step_decoration(kind: &str, theme: &Theme) -> (&'static str, Style) {
    match kind {
        "source" => ("⊙", Style::default().fg(theme.header).add_modifier(Modifier::BOLD)),
        "sink" => ("◎", Style::default().fg(theme.error).add_modifier(Modifier::BOLD)),
        "sanitizer" => ("✓", Style::default().fg(theme.num).add_modifier(Modifier::BOLD)),
        "external" => ("⌘", Style::default().fg(theme.accent)),
        _ => ("·", Style::default().fg(theme.muted)),
    }
}

/// Render the data-flow master/detail view inside `area`: a flow list on the left, the selected
/// flow's ordered steps on the right.
pub(super) fn render_flows(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, focused: bool) {
    let fs = app.flows.as_ref().expect("render_flows called without a flow set");
    let shown = app.flow_visible.len();
    let title = format!(
        " Flows — {} ({} shown / {} total{}{}) ",
        fs.title,
        shown,
        fs.total,
        if app.show_subflows { "" } else { " · sub-flows hidden" },
        if app.hide_mitigated { " · mitigated hidden" } else { "" },
    );
    let block = panel_block(title, focused, theme);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if shown == 0 {
        // Distinguish "engine returned nothing" from "filters hid everything".
        let msg = if fs.total == 0 {
            "No Reachable Flows found. Check if cdxgen SBOMs were included during atom generation."
        } else {
            "No flows match the current filters. Press s to show sub-flows or m to show mitigated."
        };
        let hint = Paragraph::new(Line::from(Span::styled(msg, Style::default().fg(theme.muted))));
        frame.render_widget(hint, inner);
        return;
    }

    let halves = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(inner);
    let master = halves[0];
    let detail = halves[1];

    render_flow_master(frame, app, theme, master, focused);
    render_flow_detail(frame, app, theme, detail);
}

// (detail rendering lives in render_flow_detail below)

pub(super) fn render_flow_master(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, focused: bool) {
    let viewport = area.height as usize;
    app.flow_state.visible = viewport;
    app.flow_rows_area = Some(area);

    let fs = app.flows.as_ref().unwrap();
    let len = app.flow_visible.len();
    let scroll = app.flow_state.scroll;
    let end = (scroll + viewport).min(len);

    // Split the available width between the source and sink labels (minus badges/arrow/length).
    let budget = (area.width as usize).saturating_sub(14);
    let half = (budget / 2).max(8);

    let lines: Vec<Line> = app.flow_visible[scroll..end]
        .iter()
        .enumerate()
        .map(|(i, &fi)| {
            let f = &fs.flows[fi];
            let sel = scroll + i == app.flow_state.selected;
            let badge = if f.mitigated { "✓" } else { " " };
            let badge_style = if f.mitigated {
                Style::default().fg(theme.num).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.muted)
            };
            let sub = if f.sub_flow_of.is_some() { "↳" } else { " " };
            // ◆ marks flows attributable to a package (purl-tagged), i.e. "reachable".
            let purl = if f.has_purl { "◆" } else { " " };
            let src = truncate(&f.source, half);
            let sink = truncate(&f.sink, half);
            let line = Line::from(vec![
                Span::styled(format!("{sub}{badge} "), badge_style),
                Span::styled(format!("{purl} "), Style::default().fg(theme.accent)),
                Span::styled(src, Style::default().fg(theme.header)),
                Span::styled(" → ", Style::default().fg(theme.muted)),
                Span::styled(sink, Style::default().fg(theme.error)),
                Span::styled(format!("  [{}]", f.length), Style::default().fg(theme.muted)),
            ]);
            line.style(row_style(sel, focused, theme))
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), area);
    render_scrollbar(frame, area, theme, len, scroll, viewport);
}

/// Span list for a single flow step (optionally indented under an expanded group header).
pub(super) fn step_spans<'a>(step: &crate::model::FlowStep, theme: &Theme, indent: bool) -> Vec<Span<'a>> {
    let (icon, icon_style) = step_decoration(&step.kind, theme);
    let lead = if indent { "    " } else { "" };
    let mut spans = vec![
        Span::styled(format!("{lead}{icon} "), icon_style),
        Span::styled(
            format!("{}:{} ", truncate(&step.file, 24), step.line),
            Style::default().fg(theme.link),
        ),
        Span::styled(format!("{} ", truncate(&step.method, 16)), Style::default().fg(theme.muted)),
    ];
    if !step.symbol.is_empty() {
        spans.push(Span::styled(
            format!("{} ", step.symbol),
            Style::default().fg(theme.accent).add_modifier(Modifier::BOLD),
        ));
    }
    spans.push(Span::styled(truncate(&step.code, 56), Style::default().fg(theme.code)));
    if !step.tags.is_empty() {
        spans.push(Span::styled(format!("  [{}]", step.tags.join(",")), Style::default().fg(theme.num)));
    }
    spans
}

/// Kind precedence for choosing the icon of a collapsed group (most significant kind wins).
pub(super) fn kind_rank(kind: &str) -> u8 {
    match kind {
        "sink" => 0,
        "source" => 1,
        "sanitizer" => 2,
        "external" => 3,
        _ => 4,
    }
}

pub(super) fn render_flow_detail(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    app.flow_detail_area = Some(area);
    app.flow_detail_groups.clear();

    let Some(flow) = app.selected_flow().cloned() else {
        return;
    };
    // Reset per-flow expansion state and scroll when the selected flow changes.
    if app.flow_detail_id != Some(flow.id) {
        app.expanded_lines.clear();
        app.flow_detail_id = Some(flow.id);
        app.flow_detail_scroll = 0;
    }

    let tag_str = |tags: &[String]| {
        if tags.is_empty() { String::new() } else { format!("  [{}]", tags.join(", ")) }
    };

    // Build ALL lines unconditionally (scroll window applied below).
    let mut all_lines: Vec<Line> = Vec::new();
    // Group-header positions in the all_lines index (mapped to screen Y after scroll).
    let mut group_positions: Vec<(usize, (String, i64))> = Vec::new();

    all_lines.push(Line::from(vec![
        Span::styled("Source: ", Style::default().fg(theme.muted)),
        Span::styled(truncate(&flow.source, 50), Style::default().fg(theme.header)),
        Span::styled(tag_str(&flow.source_tags), Style::default().fg(theme.num)),
    ]));
    all_lines.push(Line::from(vec![
        Span::styled("Sink:   ", Style::default().fg(theme.muted)),
        Span::styled(truncate(&flow.sink, 50), Style::default().fg(theme.error)),
        Span::styled(tag_str(&flow.sink_tags), Style::default().fg(theme.num)),
    ]));
    if flow.mitigated {
        all_lines.push(Line::from(Span::styled(
            "✓ This flow has a validation/sanitisation step.",
            Style::default().fg(theme.num).add_modifier(Modifier::BOLD),
        )));
    }
    all_lines.push(Line::from(Span::raw("")));

    // Group consecutive steps sharing (file, line); collapse multi-step groups by default.
    let mut groups: Vec<Vec<&crate::model::FlowStep>> = Vec::new();
    for step in &flow.steps {
        match groups.last_mut() {
            Some(g) if g[0].file == step.file && g[0].line == step.line => g.push(step),
            _ => groups.push(vec![step]),
        }
    }

    for group in &groups {
        if group.len() == 1 {
            all_lines.push(Line::from(step_spans(group[0], theme, false)));
            continue;
        }

        let key = (group[0].file.clone(), group[0].line);
        let expanded = app.expanded_lines.contains(&key);
        let rep = group
            .iter()
            .min_by_key(|s| (kind_rank(&s.kind), -(s.code.chars().count() as i64)))
            .unwrap();
        let (icon, icon_style) = step_decoration(&rep.kind, theme);
        let caret = if expanded { "▾" } else { "▸" };

        group_positions.push((all_lines.len(), key.clone()));
        all_lines.push(Line::from(vec![
            Span::styled(format!("{caret} "), Style::default().fg(theme.muted)),
            Span::styled(icon.to_string() + " ", icon_style),
            Span::styled(
                format!("{}:{} ", truncate(&rep.file, 24), rep.line),
                Style::default().fg(theme.link),
            ),
            Span::styled(format!("({}) ", group.len()), Style::default().fg(theme.muted)),
            Span::styled(truncate(&rep.code, 50), Style::default().fg(theme.code)),
        ]));

        if expanded {
            for step in group {
                all_lines.push(Line::from(step_spans(step, theme, true)));
            }
        }
    }

    let total    = all_lines.len();
    let viewport = area.height as usize;
    app.flow_detail_total   = total;
    app.flow_detail_visible = viewport;

    let scroll = if total > 0 { app.flow_detail_scroll.min(total - 1) } else { 0 };
    app.flow_detail_scroll = scroll;
    let end = (scroll + viewport).min(total);

    // Map group-header positions to screen Y for click-to-expand hit-testing.
    for (line_idx, key) in group_positions {
        if line_idx >= scroll && line_idx < end {
            app.flow_detail_groups.push((area.y + (line_idx - scroll) as u16, key));
        }
    }

    let visible: Vec<Line> = all_lines.into_iter().skip(scroll).take(viewport).collect();
    frame.render_widget(Paragraph::new(visible), area);
    render_scrollbar(frame, area, theme, total, scroll, viewport);
}

// ---------------------------------------------------------------------------
// Agent transcript view
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use crate::app::{App, Panel};
    use crate::ui::testing::rendered_text;
    use crate::model::Summary;

    fn flow_app() -> App {
        use crate::model::{Flow, FlowSet, FlowStep};
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        let step = |kind: &str, sym: &str| FlowStep {
            kind: kind.into(),
            code: format!("{sym}_code"),
            method: "handler".into(),
            file: "views.py".into(),
            line: 10,
            symbol: sym.into(),
            tags: if kind == "source" { vec!["framework-input".into()] } else { vec![] },
            ..Default::default()
        };
        let main = Flow {
            id: 0,
            source: "request".into(),
            sink: "execute(q)".into(),
            source_tags: vec!["framework-input".into()],
            sink_tags: vec!["framework-output".into()],
            mitigated: true,
            has_purl: true,
            length: 3,
            sub_flow_of: None,
            steps: vec![step("source", "request"), step("sanitizer", "clean"), step("sink", "q")],
        };
        let sub = Flow {
            id: 1,
            source: "request".into(),
            sink: "execute(q)".into(),
            length: 2,
            sub_flow_of: Some(0),
            steps: vec![step("source", "request"), step("sink", "q")],
            ..Default::default()
        };
        app.flows = Some(FlowSet {
            title: "Reachable flows".into(),
            total: 2,
            shown: 2,
            offset: 0,
            flows: vec![main, sub],
            ..Default::default()
        });
        app.focus = Panel::Output;
        // Mirror what dispatch_flows does.
        app.toggle_subflows(); // show
        app.toggle_subflows(); // hide again -> exercises recompute; leaves sub-flows hidden
        app
    }

    #[test]
    fn flow_view_renders_master_and_detail_with_subflows_hidden() {
        let mut app = flow_app();
        // Sub-flows hidden by default: only the main flow is visible.
        assert_eq!(app.flow_visible.len(), 1);
        let text = rendered_text(&mut app);
        assert!(text.contains("Flows"));
        assert!(text.contains("request"));
        assert!(text.contains("execute(q)"));
        // Detail caption + tags + mitigation banner.
        assert!(text.contains("Source:"));
        assert!(text.contains("framework-input"));
        assert!(text.contains("validation/sanitisation"));
    }

    #[test]
    fn detail_collapses_repeating_lines_and_expands_on_click() {
        use crate::model::{Flow, FlowSet, FlowStep};
        let step = |kind: &str, line: i64, code: &str| FlowStep {
            kind: kind.into(),
            code: code.into(),
            method: "h".into(),
            file: "views.py".into(),
            line,
            symbol: "x".into(),
            ..Default::default()
        };
        let flow = Flow {
            id: 7,
            source: "req".into(),
            sink: "exec".into(),
            length: 5,
            steps: vec![
                step("source", 10, "src"),
                step("propagation", 20, "mid_a"),
                step("propagation", 20, "mid_b"),
                step("propagation", 20, "mid_c"),
                step("sink", 30, "snk"),
            ],
            ..Default::default()
        };
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.flows = Some(FlowSet { title: "F".into(), total: 1, shown: 1, offset: 0, flows: vec![flow], ..Default::default() });
        app.flow_visible = vec![0];
        app.focus = Panel::Output;

        // Collapsed by default: the 3 line-20 steps show as a "(3)" group, individual codes hidden.
        let text = rendered_text(&mut app);
        assert!(text.contains("(3)"));
        assert!(!text.contains("mid_b"));

        // Expanding the line-20 group reveals the individual steps.
        app.expanded_lines.insert(("views.py".to_string(), 20));
        let text = rendered_text(&mut app);
        assert!(text.contains("mid_a"));
        assert!(text.contains("mid_c"));
    }

    #[test]
    fn toggling_subflows_and_mitigated_changes_visible_count() {
        let mut app = flow_app();
        assert_eq!(app.flow_visible.len(), 1); // sub-flow hidden
        app.toggle_subflows();
        assert_eq!(app.flow_visible.len(), 2); // sub-flow now shown
        app.toggle_mitigated();
        // Hiding mitigated removes the (mitigated) main flow, leaving the sub-flow.
        assert_eq!(app.flow_visible.len(), 1);
    }
}
