//! Data flows: the list of them, the steps of the chosen one and the code around the chosen step.

use super::{code, panel_block, render_scrollbar, row_style, shorten, theme::Theme};
use crate::app::{App, FlowPane, StepRow};
use crate::model::FlowStep;
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

/// From this width on, the list, the steps and the code are next to each other.
const THREE: u16 = 150;
/// From this width on, the list is beside the steps and the code.
const TWO: u16 = 100;

/// Icon and style for the kind of a step.
fn step_decoration(kind: &str, theme: &Theme) -> (&'static str, Style) {
    let bold = Style::default().add_modifier(Modifier::BOLD);
    match kind {
        "source" => ("⊙", bold.fg(theme.header)),
        "sink" => ("◎", bold.fg(theme.error)),
        "check" | "sanitizer" => ("?", bold.fg(theme.num)),
        "external" => ("⌘", Style::default().fg(theme.accent)),
        _ => ("·", Style::default().fg(theme.muted)),
    }
}

/// Render the view of the data flows inside `area`.
pub(super) fn render_flows(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, focused: bool) {
    let Some(fs) = app.flows.as_ref() else { return };
    let shown = app.flow_visible.len();
    let title = format!(
        " Flows — {} ({} shown / {} total{}{}) ",
        one_line(&fs.title),
        shown,
        fs.total,
        if app.show_subflows { "" } else { " · sub-flows hidden" },
        if app.hide_mitigated { " · flows with a check hidden" } else { "" },
    );
    let total = fs.total;
    let block = panel_block(title, focused, theme);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    (app.flow_rows_area, app.flow_detail_area) = (None, None);
    app.flow_step_rows.clear();

    if shown == 0 {
        // Distinguish "engine returned nothing" from "filters hid everything".
        let msg = if total == 0 {
            "No Reachable Flows found. Check if cdxgen SBOMs were included during atom generation."
        } else {
            "No flows match the current filters. Press s to show sub-flows or m to show flows with a check."
        };
        let hint = Paragraph::new(Line::from(Span::styled(msg, Style::default().fg(theme.muted))));
        frame.render_widget(hint.wrap(Wrap { trim: true }), inner);
        return;
    }

    let inside = focused && app.flow_pane == FlowPane::Steps;
    let list = focused && app.flow_pane == FlowPane::List;
    // A border on the left sets a part apart from the one before it.
    let beside = |frame: &mut Frame, area: Rect| {
        let block = Block::default().borders(Borders::LEFT).border_style(Style::default().fg(theme.muted));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        inner
    };
    if inner.width >= THREE {
        let [master, steps, code] =
            Layout::horizontal([Constraint::Fill(3), Constraint::Fill(4), Constraint::Fill(4)]).areas(inner);
        render_master(frame, app, theme, master, list);
        let steps = beside(frame, steps);
        render_steps(frame, app, theme, steps, inside);
        let code = beside(frame, code);
        render_code(frame, app, theme, code);
    } else if inner.width >= TWO {
        let [master, right] =
            Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)]).areas(inner);
        render_master(frame, app, theme, master, list);
        let right = beside(frame, right);
        let [steps, code] = Layout::vertical([Constraint::Percentage(50), Constraint::Min(0)]).areas(right);
        render_steps(frame, app, theme, steps, inside);
        render_code(frame, app, theme, code);
    } else {
        // There is room for two of the three, those that the keys are about.
        let [top, bottom] = Layout::vertical([Constraint::Percentage(40), Constraint::Min(0)]).areas(inner);
        if app.flow_pane == FlowPane::List {
            render_master(frame, app, theme, top, list);
            render_steps(frame, app, theme, bottom, inside);
        } else {
            render_steps(frame, app, theme, top, inside);
            render_code(frame, app, theme, bottom);
        }
    }
}

fn render_master(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, focused: bool) {
    let viewport = area.height as usize;
    app.flow_state.visible = viewport;
    app.flow_rows_area = Some(area);

    let Some(fs) = app.flows.as_ref() else { return };
    let len = app.flow_visible.len();
    let selected = app.flow_state.selected;
    let scroll = app.flow_state.scroll.min(selected).max((selected + 1).saturating_sub(viewport.max(1)));
    app.flow_state.scroll = scroll;
    let end = (scroll + viewport).min(len);

    // Split the available width between the source and sink labels (minus badges/arrow/length).
    let budget = (area.width as usize).saturating_sub(14);
    let half = (budget / 2).max(8);

    let lines: Vec<Line> = app.flow_visible[scroll..end]
        .iter()
        .enumerate()
        .map(|(i, &fi)| {
            let f = &fs.flows[fi];
            let badge = if f.has_check() { "?" } else { " " };
            let badge_style = if f.has_check() {
                Style::default().fg(theme.num).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.muted)
            };
            let sub = if f.sub_flow_of.is_some() { "↳" } else { " " };
            // ◆ marks flows attributable to a package (purl-tagged), i.e. "reachable".
            let purl = if f.has_purl { "◆" } else { " " };
            let mut line = Line::from(vec![
                Span::styled(format!("{sub}{badge} "), badge_style),
                Span::styled(format!("{purl} "), Style::default().fg(theme.accent)),
                Span::styled(shorten(&f.source, half), Style::default().fg(theme.header)),
                Span::styled(" → ", Style::default().fg(theme.muted)),
                Span::styled(shorten(&f.sink, half), Style::default().fg(theme.error)),
                Span::styled(format!("  [{}]", f.length), Style::default().fg(theme.muted)),
            ]);
            // Where the flow ends tells flows apart that have the same names.
            if let Some(end) = f.steps.last().filter(|s| !s.file.is_empty()) {
                let end = format!("  {}", place(end));
                if line.width() + end.chars().count() < area.width as usize {
                    line.push_span(Span::styled(end, Style::default().fg(theme.link)));
                }
            }
            line.style(row_style(scroll + i == selected, focused, theme))
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), area);
    render_scrollbar(frame, area, theme, len, scroll, viewport);
}

/// The file name and line of a step. The code beside the steps has the whole path in its title.
fn place(step: &FlowStep) -> String {
    let name = step.file.rsplit(['/', '\\']).next().unwrap_or(&step.file);
    // Line 0 is how an analyzer says that it knows none.
    match step.line {
        0 => shorten(name, 32),
        line => format!("{}:{line}", shorten(name, 32)),
    }
}

/// Span list for a single flow step (optionally indented under an expanded group header).
fn step_spans(step: &FlowStep, theme: &Theme, indent: bool) -> Vec<Span<'static>> {
    let (icon, icon_style) = step_decoration(&step.kind, theme);
    let lead = if indent { "    " } else { "  " };
    let mut spans = vec![
        Span::styled(format!("{lead}{icon} "), icon_style),
        Span::styled(format!("{} ", place(step)), Style::default().fg(theme.link)),
        Span::styled(shorten(&step.code, 56), Style::default().fg(theme.code)),
    ];
    // What a narrow pane cuts off is what matters least.
    if !step.symbol.is_empty() {
        spans.push(Span::styled(
            format!("  {}", step.symbol),
            Style::default().fg(theme.accent).add_modifier(Modifier::BOLD),
        ));
    }
    spans.push(Span::styled(format!(" in {}", shorten(&step.method, 24)), Style::default().fg(theme.muted)));
    if !step.tags.is_empty() {
        spans.push(Span::styled(format!("  [{}]", step.tags.join(",")), Style::default().fg(theme.num)));
    }
    spans
}

fn render_steps(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, focused: bool) {
    app.flow_detail_area = Some(area);
    let rows = app.step_rows();
    let Some(flow) = app.selected_flow() else { return };
    let tag_str = |tags: &[String]| {
        if tags.is_empty() { String::new() } else { format!("  [{}]", tags.join(", ")) }
    };
    let mut lines = vec![
        Line::from(vec![
            Span::styled("Source: ", Style::default().fg(theme.muted)),
            Span::styled(shorten(&flow.source, 50), Style::default().fg(theme.header)),
            Span::styled(tag_str(&flow.source_tags), Style::default().fg(theme.num)),
        ]),
        Line::from(vec![
            Span::styled("Sink:   ", Style::default().fg(theme.muted)),
            Span::styled(shorten(&flow.sink, 50), Style::default().fg(theme.error)),
            Span::styled(tag_str(&flow.sink_tags), Style::default().fg(theme.num)),
        ]),
    ];
    if flow.has_check() {
        lines.push(Line::from(Span::styled(
            "? A check or change is on the way. Read it: it may not be enough.",
            Style::default().fg(theme.num).add_modifier(Modifier::BOLD),
        )));
    }
    lines.push(Line::from(""));
    let head = lines.len();

    let chosen = app.flow_row.min(rows.len().saturating_sub(1));
    for (at, row) in rows.iter().enumerate() {
        let line = match row {
            StepRow::Step(i, indent) => Line::from(step_spans(&flow.steps[*i], theme, *indent)),
            StepRow::Group { count, chosen, open, .. } => {
                let step = &flow.steps[*chosen];
                let (icon, icon_style) = step_decoration(&step.kind, theme);
                let caret = if *open { "▾" } else { "▸" };
                Line::from(vec![
                    Span::styled(format!("{caret} "), Style::default().fg(theme.muted)),
                    Span::styled(format!("{icon} "), icon_style),
                    Span::styled(format!("{} ", place(step)), Style::default().fg(theme.link)),
                    Span::styled(format!("({count}) "), Style::default().fg(theme.muted)),
                    Span::styled(shorten(&step.code, 50), Style::default().fg(theme.code)),
                ])
            }
        };
        // Before the keys go into the steps, none of them is marked.
        lines.push(if app.flow_pane == FlowPane::Steps && at == chosen {
            line.style(row_style(true, focused, theme))
        } else {
            line
        });
    }

    let total = lines.len();
    let viewport = area.height as usize;
    app.flow_detail_total = total;
    app.flow_detail_visible = viewport;
    // The chosen row is in sight, and the first one brings the source and sink with it.
    let mut scroll = app.flow_detail_scroll.min(total.saturating_sub(viewport));
    if app.flow_pane == FlowPane::Steps {
        let at = head + chosen;
        scroll = if chosen == 0 { 0 } else { scroll.min(at).max((at + 1).saturating_sub(viewport.max(1))) };
    }
    app.flow_detail_scroll = scroll;
    for at in 0..rows.len() {
        let line = head + at;
        if line >= scroll && line < scroll + viewport {
            app.flow_step_rows.push((area.y + (line - scroll) as u16, at));
        }
    }

    let visible: Vec<Line> = lines.into_iter().skip(scroll).take(viewport).collect();
    frame.render_widget(Paragraph::new(visible), area);
    render_scrollbar(frame, area, theme, total, scroll, viewport);
}

/// The file of the chosen step around its line.
fn render_code(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let Some((file, line)) = app.chosen_step().map(|s| (s.file.clone(), s.line)) else { return };
    let title = Line::from(format!(
        " {}:{line} ",
        shorten(&one_line(&file), (area.width as usize).saturating_sub(10))
    ));
    let block = Block::default()
        .borders(Borders::TOP)
        .border_style(Style::default().fg(theme.muted))
        .title(title)
        .title_style(Style::default().fg(theme.header));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let muted = Style::default().fg(theme.muted);
    let Some(source) = app.flow_code.as_ref().filter(|c| c.file == file) else { return };
    let lines = match &source.lines {
        Ok(lines) => lines,
        Err(why) => {
            frame.render_widget(Paragraph::new(why.as_str()).style(muted).wrap(Wrap { trim: true }), inner);
            return;
        }
    };
    let marks = app.highlights.of(&file, lines);
    let viewport = inner.height as usize;
    let step = usize::try_from(line).unwrap_or(0).saturating_sub(1);
    let top = step.saturating_sub(viewport / 2).min(lines.len().saturating_sub(viewport));
    let shown = &lines[top..(top + viewport).min(lines.len())];
    let indent = |l: &String| l.len() - l.trim_start().len();
    let shared = shown.iter().filter(|l| !l.trim().is_empty()).map(indent).min().unwrap_or(0);
    let digits = (top + shown.len()).to_string().len();
    let text: Vec<Line> = shown
        .iter()
        .zip(marks.iter().skip(top))
        .enumerate()
        .map(|(i, (text, marks))| {
            let here = top + i == step && line > 0;
            let mark = if here { '>' } else { ' ' };
            let mut spans = vec![Span::styled(format!("{mark}{:digits$} ", top + i + 1), muted)];
            spans.extend(code::spans(text, marks, shared, theme));
            let line = Line::from(spans);
            if here { line.style(theme.chosen_line()) } else { line }
        })
        .collect();
    frame.render_widget(Paragraph::new(text), inner);
    render_scrollbar(frame, area, theme, lines.len(), top, viewport);
}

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
            checks: 1,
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
        assert!(text.contains("it may not be enough"));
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

    #[test]
    fn enter_goes_to_the_steps_and_shows_the_code_of_the_chosen_one() {
        use crate::app::FlowPane;
        use crate::ui::testing::{SIZES, drawn, lines_of};
        use crate::ui::theme::Theme;
        let dir = tempfile::tempdir().unwrap();
        let code: String = (1..=40).map(|i| format!("    value{i} = read({i})\n")).collect();
        std::fs::write(dir.path().join("views.py"), code).unwrap();
        for (width, height) in SIZES {
            let mut app = flow_app();
            app.source_root = Some(dir.path().to_string_lossy().into_owned());
            app.follow_flow();
            app.focus_flow_pane(FlowPane::Steps);
            let theme = Theme::dark();
            let lines = lines_of(&drawn(&mut app, &theme, width, height));
            let all = lines.join("\n");
            assert!(all.contains(">10 value10 = read(10)"), "{width}x{height}:\n{all}");
            assert!(all.contains("views.py:10"));
            // Every row of the steps can be clicked.
            assert_eq!(app.flow_step_rows.len(), app.step_rows().len(), "{width}x{height}");
        }
    }
}
