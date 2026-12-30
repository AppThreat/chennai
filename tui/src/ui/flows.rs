//! Data flows: the list of them, the steps of the chosen one and the code around the chosen step.

use super::draw::{self, Framed, cut, cut_start, width_of};
use super::findings::typed;
use super::{code, flow_words, render_scrollbar, shorten, theme::Theme};
use crate::app::{App, FlowPane, StepRow};
use crate::flows::scope::Listed;
use crate::marks::Role;
use crate::model::{Flow, FlowStep};
use crate::outside::places;
use crate::reviews::counted;
use std::path::Path;
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// From this width on, the list, the steps and the code are next to each other.
pub(super) const THREE: u16 = 150;
/// From this width on, the list is beside the steps and the code.
pub(super) const TWO: u16 = 100;

#[derive(Clone, Copy)]
pub(super) enum Part {
    List,
    Steps,
    Code,
    /// The explanation, in place of the code.
    Words,
}

/// Where the parts are. Neighbours share a line.
fn parts(area: Rect, pane: FlowPane, flows: usize) -> Vec<(Part, Rect)> {
    let beside = |constraints: [Constraint; 2]| {
        let [a, b] = Layout::horizontal(constraints).spacing(-1).areas(area);
        (a, b)
    };
    let above = |area: Rect, constraints: [Constraint; 2]| {
        let [a, b] = Layout::vertical(constraints).spacing(-1).areas(area);
        (a, b)
    };
    if area.width >= THREE {
        let [list, steps, code] =
            Layout::horizontal([Constraint::Fill(3), Constraint::Fill(4), Constraint::Fill(4)])
                .spacing(-1)
                .areas(area);
        vec![(Part::List, list), (Part::Steps, steps), (Part::Code, code)]
    } else if area.width >= TWO {
        let (list, right) = beside([Constraint::Percentage(40), Constraint::Percentage(60)]);
        let (steps, code) = above(right, [Constraint::Percentage(50), Constraint::Min(3)]);
        vec![(Part::List, list), (Part::Steps, steps), (Part::Code, code)]
    } else {
        // There is room for two of the three, those that the keys are about.
        let share = (u32::from(area.height) * 2 / 5) as u16;
        // A short list takes only what it needs, and the steps get the rest.
        let top = match pane {
            FlowPane::List => share.min(u16::try_from(flows.saturating_add(2)).unwrap_or(u16::MAX).max(4)),
            FlowPane::Steps => share,
        };
        let (top, bottom) = above(area, [Constraint::Length(top), Constraint::Min(3)]);
        match pane {
            FlowPane::List => vec![(Part::List, top), (Part::Steps, bottom)],
            FlowPane::Steps => vec![(Part::Steps, top), (Part::Code, bottom)],
        }
    }
}

/// Render the view of the data flows inside `area`.
pub(super) fn render_flows(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, focused: bool) {
    let area = render_reason(frame, app, theme, area, focused);
    let Some(fs) = app.flows.as_ref() else { return };
    let work = &app.flow_work.work;
    let shown = app.flow_visible.len();
    let total = usize::try_from(fs.total).unwrap_or(0);
    let listed = Listed::of_work(fs, app.flow_state.selected, shown, work);
    let mut count = listed.count();
    if let Some(words) = work.ticked_words(&app.flow_visible) {
        count.push_str(&format!(" \u{b7} {words}"));
    }
    let mut notes = match (work.count_aside(), work.show_aside) {
        (0, _) => Vec::new(),
        (aside, false) => vec![format!("{aside} set aside")],
        (aside, true) => vec![format!("{aside} set aside, listed")],
    };
    notes.push(one_line(&fs.title));
    notes.extend(fs.capped.then(|| "the search stopped at a limit".to_string()));
    if !app.show_subflows {
        notes.push("sub-flows hidden".to_string());
    }
    if app.hide_mitigated {
        notes.push("flows with a check hidden".to_string());
    }
    let notes = notes.join(" \u{b7} ");
    (app.flow_rows_area, app.flow_detail_area, app.flow_words_area) = (None, None, None);
    app.flow_step_rows.clear();
    let title = format!(" Flows {count} ");
    // What does not fit beside the title is cut.
    let note = |room: u16| {
        let room = (room as usize).saturating_sub(width_of(&title) + 5);
        match room {
            0..=7 => String::new(),
            _ => format!(" {} ", cut(&notes, room)),
        }
    };

    if shown == 0 {
        let panel = Framed::new(area, title.clone(), focused).note(note(area.width));
        let inner = panel.inner();
        draw::frame_panels(frame, theme, &[panel]);
        // Distinguish "engine returned nothing" from "filters hid everything".
        let (headline, detail, keys): (_, _, &[(&str, &str)]) = if total == 0 {
            (
                "No flows: none reported",
                "Check that the SBOMs of cdxgen were included when the atom was made.",
                &[("^P", "search")],
            )
        } else if listed.aside > 0 {
            (
                "No flow is listed: some are set aside, others may be hidden",
                "Press H to list the flows that are set aside, s to show sub-flows or m to show flows with a check.",
                &[("H", "set aside"), ("s", "sub-flows"), ("m", "checks")],
            )
        } else {
            (
                "No flows match the current filters",
                "Press s to show sub-flows or m to show flows with a check.",
                &[("s", "sub-flows"), ("m", "checks")],
            )
        };
        let detail = crate::views::wrap(detail, draw::column(inner) as usize);
        draw::empty_state(frame, theme, inner, headline, &detail, keys, 0);
        return;
    }

    let here = focused && !app.in_flow_words();
    let inside = here && app.flow_pane == FlowPane::Steps;
    let list = here && app.flow_pane == FlowPane::List;
    let parts = match app.flow_words.open {
        true => flow_words::parts(area),
        false => parts(area, app.flow_pane, shown),
    };
    let rows = app.step_rows();
    let place_of = app.chosen_step().map(|s| (s.file.clone(), s.line));
    let panels: Vec<Framed> = parts
        .iter()
        .map(|&(part, at)| match part {
            Part::List => Framed::new(at, title.clone(), list).note(note(at.width)),
            Part::Steps => {
                let chosen = app.flow_row.min(rows.len().saturating_sub(1));
                // The list can be out of sight, so the title says which flow the steps are of.
                let title = match inside {
                    true => format!(" {} \u{b7} step {} of {} ", listed.place(), chosen + 1, rows.len()),
                    false => format!(" {} \u{b7} {} ", listed.place(), counted(rows.len(), "step")),
                };
                let decided = app.flow_at().and_then(|i| work.aside(i)).map(|t| one_line(&t.words()));
                let room = (at.width as usize).saturating_sub(width_of(&title) + 6);
                let note = decided.filter(|_| room > 8).map_or_else(String::new, |d| format!(" {} ", cut(&d, room)));
                Framed::new(at, title, inside).note(note)
            }
            Part::Code => {
                let room = (at.width as usize).saturating_sub(4);
                let title = place_of.as_ref().map_or_else(Line::default, |(file, line)| {
                    draw::breadcrumb(theme, file, &format!(":{line}"), room)
                });
                Framed::new(at, title, false)
            }
            Part::Words => Framed::new(at, " Explanation ", focused && app.flow_words.focused),
        })
        .collect();
    draw::frame_panels(frame, theme, &panels);
    for (&(part, at), panel) in parts.iter().zip(&panels) {
        match part {
            Part::List => render_master(frame, app, theme, at, panel.inner(), list),
            Part::Steps => render_steps(frame, app, theme, at, panel.inner(), inside),
            Part::Code => render_code(frame, app, theme, at, panel.inner()),
            Part::Words => flow_words::render(frame, app, theme, at, panel.inner()),
        }
    }
    if places::collecting() {
        link(frame, app, &parts);
    }
}

/// Make links of where the code is from, and where each step and the end of each flow are.
fn link(frame: &mut Frame, app: &App, parts: &[(Part, Rect)]) {
    let root = app.source_root.as_deref().map(Path::new);
    let buffer = frame.buffer_mut();
    let place = |buffer: &mut _, at: Rect, step: &FlowStep| {
        let line = u32::try_from(step.line).ok().filter(|&l| l > 0);
        places::place(buffer, at, root, &step.file, line);
    };
    for &(part, at) in parts {
        let row = |y| Rect { y, height: 1, ..at };
        match part {
            Part::Words => {}
            Part::Code => {
                if let Some(step) = app.chosen_step() {
                    place(buffer, row(at.y), step);
                }
            }
            Part::Steps => {
                let (Some(flow), rows) = (app.selected_flow(), app.step_rows()) else { continue };
                for &(y, i) in &app.flow_step_rows {
                    let step = rows.get(i).map(|r| match r {
                        StepRow::Step(at, _) => *at,
                        StepRow::Group { chosen, .. } => *chosen,
                    });
                    if let Some(step) = step.and_then(|at| flow.steps.get(at)) {
                        place(buffer, row(y), step);
                    }
                }
            }
            Part::List => {
                let (Some(flows), Some(rows)) = (&app.flows, app.flow_rows_area) else { continue };
                let shown = app.flow_visible.iter().skip(app.flow_state.scroll).take(rows.height as usize);
                for (y, flow) in (rows.y..).zip(shown.filter_map(|&i| flows.flows.get(i))) {
                    if let Some(step) = flow.steps.last() {
                        place(buffer, row(y), step);
                    }
                }
            }
        }
    }
}

/// The question why flows are dismissed, at the bottom of `area`, with what else it dismisses.
/// Returns what is left of the area.
fn render_reason(frame: &mut Frame, app: &App, theme: &Theme, area: Rect, focused: bool) -> Rect {
    let Some(asked) = &app.flow_work.asking else { return area };
    let width = (area.width as usize).saturating_sub(4).max(1);
    let mut lines: Vec<Line> = Vec::new();
    lines.extend(asked.ends.iter().map(|ends| Line::raw(format!(" {}", cut(ends, width)))));
    for words in asked.plan.words(&app.findings.all) {
        let words = crate::views::wrap(&words, width);
        lines.extend(words.into_iter().map(|l| Line::styled(format!(" {l}"), Style::default().fg(theme.high))));
    }
    // The line that is typed in is always there.
    lines.truncate((area.height as usize).saturating_sub(8));
    lines.push(typed(theme, &asked.reason, area.width.saturating_sub(2)));
    let height = u16::try_from(lines.len()).unwrap_or(u16::MAX).saturating_add(2);
    let [rest, bottom] = Layout::vertical([Constraint::Min(3), Constraint::Length(height)]).areas(area);
    let title = format!(" {}. Why? Enter records, Esc cancels ", asked.short_title());
    let panel = Framed::new(bottom, cut(&title, width), focused);
    let inner = panel.inner();
    draw::frame_panels(frame, theme, &[panel]);
    frame.render_widget(Paragraph::new(lines), inner);
    rest
}

/// The list: what each flow goes from and to, with its length and where it ends at the right.
fn render_master(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, inner: Rect, focused: bool) {
    let viewport = inner.height as usize;
    app.flow_state.visible = viewport;
    app.flow_rows_area = Some(inner);

    let Some(fs) = app.flows.as_ref() else { return };
    let len = app.flow_visible.len();
    let selected = app.flow_state.selected;
    let scroll = app.flow_state.scroll.min(selected).max((selected + 1).saturating_sub(viewport.max(1)));
    app.flow_state.scroll = scroll;
    let end = (scroll + viewport).min(len);
    let width = inner.width as usize;
    let at = &app.flow_visible[scroll..end];
    let shown: Vec<&Flow> = at.iter().map(|&i| &fs.flows[i]).collect();
    let work = &app.flow_work.work;

    let ends = |f: &Flow| f.steps.last().filter(|s| !s.file.is_empty()).map(place).unwrap_or_default();
    // The columns at the right: where a flow ends tells flows apart that have the same names.
    let lengths = shown.iter().map(|f| f.length.to_string().len()).max().unwrap_or(1);
    let widest = shown.iter().map(|f| width_of(&ends(f))).max().unwrap_or(0);
    let places = match width >= 40 {
        true => widest.min(width / 3),
        false => 0,
    };
    let right = lengths + if places > 0 { places + 2 } else { 0 } + 1;
    // The bar, the box of the tick, three marks, the marks of the ends, the arrow and the space before the columns at the right.
    let budget = width.saturating_sub(right + 4 + 4 + 7 + 4);

    let lines: Vec<Line> = shown
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let mark = |on: bool, mark: &str, style: Style| Span::styled(if on { mark } else { " " }.to_string(), style);
            let dim = Style::default().fg(theme.dim);
            let (source, sink) = (one_line(&f.source), one_line(&f.sink));
            // A short name leaves its room to the other one.
            let aside = work.aside(at[i]).is_some();
            let half = budget / 2;
            let source_room = budget.saturating_sub(width_of(&sink).min(half)).max(half);
            let source = shorten(&source, source_room);
            let sink = shorten(&sink, budget.saturating_sub(width_of(&source)));
            let end = |role| {
                let mark = draw::role_mark(theme, role, theme.high);
                Span::styled(format!("{} ", mark.content), mark.style)
            };
            // Both ends of the chosen flow stand out.
            let first = match scroll + i == selected {
                _ if aside => dim,
                true => Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
                false => Style::default().fg(theme.text),
            };
            let last = if aside { dim } else { Style::default().fg(theme.text).add_modifier(Modifier::BOLD) };
            let ticked = work.ticked.contains(&at[i]);
            let tick = match ticked {
                true => Span::styled("[x] ", Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
                false => Span::styled("[ ] ", Style::default().fg(theme.faint)),
            };
            let left = vec![
                tick,
                // That it is set aside is said rather than that it is a part of another flow.
                mark(aside || f.sub_flow_of.is_some(), if aside { "-" } else { "\u{21b3}" }, dim),
                mark(f.has_check(), "?", Style::default().fg(theme.ok).add_modifier(Modifier::BOLD)),
                // A flow that can be laid to a package is reachable.
                mark(f.has_purl, "p", Style::default().fg(theme.accent)),
                Span::raw(" "),
                end(Role::Source),
                Span::styled(source, first),
                Span::styled(" \u{2192} ", Style::default().fg(theme.faint)),
                end(Role::Sink),
                Span::styled(sink, last),
            ];
            let mut end = vec![Span::styled(format!("{:>lengths$}", f.length), dim)];
            if places > 0 {
                let at = cut_start(&ends(f), places);
                let pad = " ".repeat(places.saturating_sub(width_of(&at)));
                end.push(Span::styled(format!("  {pad}{at}"), Style::default().fg(theme.secondary)));
            }
            let spans = draw::apart(left, end, width.saturating_sub(2));
            draw::row(theme, spans, width, scroll + i == selected, focused)
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), inner);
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

/// The word for the role of a step, where it is more than a step on the way.
fn role(kind: &str) -> &'static str {
    match kind {
        "external" => "external",
        _ => Role::of(kind).word().unwrap_or_default(),
    }
}

/// A row of the steps as a place on a path.
struct OnPath<'a> {
    step: &'a FlowStep,
    /// The number of steps of a group and whether it is open.
    group: Option<(usize, bool)>,
    /// Whether it is a step of an opened group.
    indent: bool,
}

/// The parts of a place, with the columns of the role and of the place.
fn stop(theme: &Theme, on: &OnPath, label: usize, place_width: usize, tall: bool, stem: bool) -> draw::Stop {
    let step = on.step;
    let bold = Style::default().add_modifier(Modifier::BOLD);
    let dim = Style::default().fg(theme.dim);
    let kind = role(&step.kind);
    let mark = draw::role_mark(theme, Role::of(&step.kind), theme.high);
    let name = if kind == "source" { bold.fg(theme.text) } else { mark.style };
    let at = cut_start(&place(step), place_width);
    let padding = " ".repeat(place_width.saturating_sub(width_of(&at)));
    let mut beside = Vec::new();
    // The mark of a group stands after the place, so that the marks of all places are in line.
    if let Some((count, open)) = on.group {
        let caret = if open { "\u{25be}" } else { "\u{25b8}" };
        beside.push(Span::styled(format!("({count}) {caret} "), dim));
    }
    // What a narrow panel cuts off is what matters least.
    if !step.symbol.is_empty() && step.symbol != step.code {
        beside.push(Span::styled(format!("{} ", one_line(&step.symbol)), bold.fg(theme.text)));
    }
    if !step.method.is_empty() {
        beside.push(Span::styled(format!("in {}", shorten(&one_line(&step.method), 24)), Style::default().fg(theme.faint)));
    }
    if !step.tags.is_empty() {
        beside.push(Span::raw(" "));
        beside.push(draw::chip(theme, &one_line(&step.tags.join(", "))));
    }
    // The count of a group stays in sight where there is one row only.
    let mut code = Vec::new();
    if !tall && on.group.is_some() {
        code.push(beside.remove(0));
    }
    code.push(Span::styled(one_line(&step.code), Style::default().fg(theme.text)));
    let role = (label > 0).then(|| Span::styled(format!("{kind:label$} "), name));
    draw::Stop {
        mark: Span::styled(format!("{} ", mark.content), mark.style),
        role,
        // The steps of an opened group stand a little to the right.
        at: vec![Span::raw(if on.indent { "  " } else { "" }), Span::styled(at, dim), Span::raw(padding)],
        beside,
        code,
        stem,
    }
}

/// Leave out what a row of `width` columns has no room for, the tags first, and cut the code with
/// an ellipsis.
fn fit(stop: &mut draw::Stop, tall: bool, width: usize) {
    // The column of the bar, the mark and the gap after the place.
    let fixed = 1 + stop.mark.width() + draw::spans_width(&stop.at) + 2;
    let room = match tall {
        true => width.saturating_sub(fixed + stop.role.as_ref().map_or(0, Span::width)),
        false => width.saturating_sub(fixed),
    };
    // In the tall form the code has a row of its own, behind the line of the path.
    let code_room = if tall { width.saturating_sub(4) } else { room };
    let mut left = code_room;
    for span in &mut stop.code {
        if span.width() > left {
            span.content = cut(&span.content, left).into();
        }
        left = left.saturating_sub(span.width());
    }
    let beside_room = match tall {
        true => room,
        false => room.saturating_sub(draw::spans_width(&stop.code) + 2),
    };
    while draw::spans_width(&stop.beside) > beside_room && stop.beside.pop().is_some() {}
}

/// What the flow goes from and to, and what is to be said about a check on the way.
fn head_of(theme: &Theme, flow: &Flow, width: usize) -> Vec<Line<'static>> {
    let dim = Style::default().fg(theme.dim);
    let end = |role, name: &str, what: &str, tags: &[String]| {
        let mut spans = vec![
            Span::raw(" "),
            draw::role_mark(theme, role, theme.high),
            Span::styled(format!(" {name:8}"), dim),
            Span::styled(shorten(&one_line(what), 50), Style::default().fg(theme.text).add_modifier(Modifier::BOLD)),
        ];
        if !tags.is_empty() {
            spans.push(Span::raw("  "));
            spans.push(draw::chip(theme, &one_line(&tags.join(", "))));
        }
        Line::from(spans)
    };
    let mut lines =
        vec![end(Role::Source, "Source", &flow.source, &flow.source_tags), end(Role::Sink, "Sink", &flow.sink, &flow.sink_tags)];
    if flow.has_check() {
        let said = "? Check or change on the way, it may not be enough.";
        let style = Style::default().fg(theme.ok).add_modifier(Modifier::BOLD);
        lines.extend(
            crate::views::wrap(said, width.saturating_sub(2)).into_iter().map(|l| Line::styled(format!(" {l}"), style)),
        );
    }
    lines.push(Line::from(""));
    lines
}

fn render_steps(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, inner: Rect, focused: bool) {
    app.flow_detail_area = Some(inner);
    let rows = app.step_rows();
    let Some(flow) = app.selected_flow() else { return };
    let width = inner.width as usize;
    let viewport = inner.height as usize;
    let mut lines = head_of(theme, flow, width);
    let head = lines.len();

    let on: Vec<OnPath> = rows
        .iter()
        .map(|row| match row {
            StepRow::Step(i, indent) => OnPath { step: &flow.steps[*i], group: None, indent: *indent },
            StepRow::Group { count, chosen, open, .. } => {
                OnPath { step: &flow.steps[*chosen], group: Some((*count, *open)), indent: false }
            }
        })
        .collect();
    // Every step has a row for where it is and one for its code, when all of that fits.
    let tall = head + on.len() * 2 <= viewport;
    let label = if tall { on.iter().map(|o| role(&o.step.kind).len()).max().unwrap_or(0) } else { 0 };
    let place_width = on.iter().map(|o| width_of(&place(o.step))).max().unwrap_or(0).min((width / 2).max(8));

    let chosen = app.flow_row.min(rows.len().saturating_sub(1));
    // Where the lines of each row start.
    let mut starts = Vec::with_capacity(on.len() + 1);
    let sink = on.iter().rposition(|o| o.step.kind == "sink").unwrap_or(on.len().saturating_sub(1));
    for (at, on) in on.iter().enumerate() {
        starts.push(lines.len());
        // Before the keys go into the steps, none of them is marked.
        let selected = app.flow_pane == FlowPane::Steps && at == chosen;
        let mut parts = stop(theme, on, label, place_width, tall, at < sink);
        fit(&mut parts, tall, width);
        lines.extend(draw::stop_lines(theme, parts, tall, width, selected, focused));
    }
    starts.push(lines.len());

    let total = lines.len();
    app.flow_detail_total = total;
    app.flow_detail_visible = viewport;
    // The chosen row is in sight, and the first one brings the source and sink with it.
    let mut scroll = app.flow_detail_scroll.min(total.saturating_sub(viewport));
    if app.flow_pane == FlowPane::Steps {
        let (from, to) = (starts.get(chosen).copied().unwrap_or(0), starts.get(chosen + 1).copied().unwrap_or(0));
        scroll = if chosen == 0 { 0 } else { scroll.min(from).max(to.saturating_sub(viewport.max(1))) };
    }
    app.flow_detail_scroll = scroll;
    for (at, pair) in starts.windows(2).enumerate() {
        for line in pair[0].max(scroll)..pair[1].min(scroll + viewport) {
            app.flow_step_rows.push((inner.y + (line - scroll) as u16, at));
        }
    }

    let visible: Vec<Line> = lines.into_iter().skip(scroll).take(viewport).collect();
    frame.render_widget(Paragraph::new(visible), inner);
    render_scrollbar(frame, area, theme, total, scroll, viewport);
}

/// The file of the chosen step around its line.
fn render_code(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, inner: Rect) {
    let Some((file, line)) = app.chosen_step().map(|s| (s.file.clone(), s.line)) else { return };
    let Some(source) = app.flow_code.as_ref().filter(|c| c.file == file) else { return };
    let lines = match &source.lines {
        Ok(lines) => lines,
        Err(why) => {
            let why = crate::views::wrap(why, draw::column(inner) as usize);
            draw::empty_state(frame, theme, inner, "The code cannot be shown", &why, &[], 0);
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
    let bar = Style::default().fg(theme.high);
    let steps = app.selected_flow().map(|f| f.steps.as_slice()).unwrap_or_default();
    let mark = |number: usize| {
        let here = steps.iter().filter(|s| s.file == file && usize::try_from(s.line) == Ok(number));
        code::mark_of(theme, here.map(|s| Role::of(&s.kind)), theme.high)
    };
    let text: Vec<Line> = shown
        .iter()
        .zip(marks.iter().skip(top))
        .enumerate()
        .map(|(i, (text, marks))| {
            let here = (top + i == step && line > 0).then_some(bar);
            let spans = code::spans(text, marks, shared, theme);
            let number = top + i + 1;
            code::on_path(theme, mark(number), number, digits, spans, inner.width as usize, here)
        })
        .collect();
    frame.render_widget(Paragraph::new(text), inner);
    render_scrollbar(frame, area, theme, lines.len(), top, viewport);
}

#[cfg(test)]
pub(super) mod tests {
    use crate::app::{App, Panel};
    use crate::ui::testing::rendered_text;
    use crate::model::Summary;

    pub(crate) fn flow_app() -> App {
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
        assert!(text.contains("Flows 1 of 2 "));
        assert!(text.contains("Flow 1 of 1 \u{b7} 1 step "), "{text}");
        assert!(text.contains("request"));
        assert!(text.contains("execute(q)"));
        // Detail caption + tags + mitigation banner.
        assert!(text.contains("Source  request"));
        assert!(text.contains("framework-input"));
        assert!(text.contains("it may not be enough"));
    }

    #[test]
    fn the_source_the_sink_and_a_check_have_the_same_marks_in_the_list_the_steps_and_the_code() {
        use crate::marks::Role;
        use crate::ui::testing::{drawn, lines_of};
        use crate::ui::theme::Theme;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("views.py"), "line\n".repeat(40)).unwrap();
        for theme in [Theme::dark(), Theme::no_color()] {
            let mut app = flow_app();
            app.source_root = Some(dir.path().to_string_lossy().into_owned());
            for (step, line) in app.flows.as_mut().unwrap().flows[0].steps.iter_mut().zip([8, 9, 12]) {
                step.line = line;
            }
            app.follow_flow();
            let screen = lines_of(&drawn(&mut app, &theme, 200, 60)).join("\n");
            let [source, sink, check] = [Role::Source, Role::Sink, Role::Check].map(Role::glyph);
            for expected in [
                format!("?p {source} request \u{2192} {sink} execute(q)"),
                format!("{source} source views.py:8"),
                format!("{check} check  views.py:9"),
                format!("{sink} sink   views.py:12"),
                format!("{source} 8 line"),
                format!("{check} 9 line"),
                format!("{sink}12 line"),
            ] {
                assert!(screen.contains(&expected), "{expected}:\n{screen}");
            }
        }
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
            assert!(all.contains("\u{258c}\u{25c6}10 value10 = read(10)"), "{width}x{height}:\n{all}");
            assert!(all.contains("views.py:10"));
            assert!(all.contains("Flow 1 of 1 \u{b7} step 1 of 1"), "{all}");
            // Every row of the steps can be clicked.
            let mut clickable: Vec<usize> = app.flow_step_rows.iter().map(|(_, at)| *at).collect();
            clickable.dedup();
            assert_eq!(clickable, (0..app.step_rows().len()).collect::<Vec<_>>(), "{width}x{height}");
        }
    }

    #[test]
    fn a_click_on_any_line_of_a_step_chooses_it_and_the_list_ends_in_columns() {
        use crate::app::FlowPane;
        use crate::ui::testing::{SIZES, drawn, lines_of};
        use crate::ui::theme::Theme;
        for (width, height) in SIZES {
            for theme in [Theme::dark(), Theme::light(), Theme::no_color()] {
                let mut app = flow_app();
                app.toggle_subflows();
                app.flows.as_mut().unwrap().flows[1].source = "\u{6f22}\u{5b57}".repeat(80);
                let screen = lines_of(&drawn(&mut app, &theme, width, height));
                let rows = app.flow_rows_area.unwrap();
                // Both flows end their rows with the same columns: the length, then the place.
                let ends: Vec<Option<usize>> = (0..2)
                    .map(|i| {
                        let line = &screen[rows.y as usize + i];
                        line.find("views.py:10").map(|at| line[..at].chars().count())
                    })
                    .collect();
                assert!(ends[0].is_some() && ends[1].is_some(), "{width}x{height}: {ends:?}");
                // The buffer has a blank cell behind each wide character, so its characters are columns.
                assert_eq!(ends[0], ends[1], "{width}x{height}");
                app.on_click(rows.x + 2, rows.y);
                assert_eq!(app.flow_pane, FlowPane::List);
                for (y, at) in app.flow_step_rows.clone() {
                    let x = app.flow_detail_area.unwrap().x + 2;
                    app.on_click(x, y);
                    assert_eq!((app.flow_row, app.flow_pane), (at, FlowPane::Steps), "{width}x{height}");
                    drawn(&mut app, &theme, width, height);
                    app.flow_pane = FlowPane::List;
                    drawn(&mut app, &theme, width, height);
                }
            }
        }
    }

    #[test]
    fn flows_that_the_engine_did_not_find_are_said_to_be_none() {
        use crate::ui::testing::{SIZES, drawn, text_of};
        use crate::ui::theme::Theme;
        for (width, height) in SIZES {
            let mut app = flow_app();
            app.flows.as_mut().unwrap().flows.clear();
            app.flows.as_mut().unwrap().total = 0;
            app.flow_visible.clear();
            let screen = text_of(&drawn(&mut app, &Theme::dark(), width, height));
            assert!(screen.contains("No flows: none reported"), "{width}x{height}: {screen}");
        }
    }

    #[test]
    fn a_step_that_is_too_long_is_cut_with_an_ellipsis_and_a_short_list_stays_short() {
        use crate::app::FlowPane;
        use crate::ui::testing::{SIZES, drawn, lines_of};
        use crate::ui::theme::Theme;
        for (width, height) in SIZES {
            let mut app = flow_app();
            for step in &mut app.flows.as_mut().unwrap().flows[0].steps {
                step.code = "\u{6f22}\u{5b57}".repeat(200);
            }
            app.focus_flow_pane(FlowPane::Steps);
            let screen = lines_of(&drawn(&mut app, &Theme::dark(), width, height));
            let area = app.flow_detail_area.unwrap();
            let cut = screen.iter().any(|line| {
                let steps: String = line.chars().skip(area.x as usize).take(area.width as usize).collect();
                steps.contains('\u{6f22}') && steps.trim_end().ends_with('\u{2026}')
            });
            assert!(cut, "{width}x{height}:\n{}", screen.join("\n"));
            if width < 100 {
                app.focus_flow_pane(FlowPane::List);
                drawn(&mut app, &Theme::dark(), width, height);
                assert_eq!(app.flow_rows_area.unwrap().height, 2);
            }
        }
    }
}
