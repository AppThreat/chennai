//! A round of triage over the whole output area: how far it is, the finding, why it is one and how
//! it is fixed, its path and the code of the chosen step.

use super::draw::{self, Framed, badge, breadcrumb, cut, width_of};
use super::findings::{render_code, render_path, render_reason};
use super::theme::Theme;
use super::render_scrollbar;
use crate::agent::explain::Kind;
use crate::app::{App, Panel};
use crate::findings::{Round, found_by_audit, has_path};
use crate::views::{one_line, wrap};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// From this width on, the words are beside the path and the code.
const WIDE: u16 = 100;
/// The rows of the box at the top, with its borders.
const HEAD: u16 = 5;
/// The most columns of the bar that shows how far the round is.
const BAR: usize = 32;

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output;
    let App { findings, highlights, round, .. } = app;
    let Some(round) = round.as_deref_mut() else { return };
    findings.list_rows.clear();
    findings.path_rows.clear();
    findings.tab_areas.clear();
    (findings.list_area, findings.path_area, findings.code_area) = (None, None, None);
    if round.at_end() {
        return end(frame, theme, area, round, focused);
    }
    let area = render_reason(frame, findings, theme, area, focused);
    let [page, foot] = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(area);
    frame.render_widget(Paragraph::new(footer(theme, foot.width as usize, findings.asking.is_some())), foot);

    let head = Rect { height: HEAD.min(page.height), ..page };
    let body = Rect { y: head.bottom().saturating_sub(1), height: (page.bottom() + 1).saturating_sub(head.bottom()), ..page };
    let (number, of) = round.position();
    let title = Line::raw(format!(" Triage {number} of {of} "));
    let mut panels = vec![Framed::new(head, title, focused)];

    let place = findings.selected().and(findings.place());
    let places = findings.places_of_selected().len();
    let wide = body.width >= WIDE;
    // The words, the path and the code.
    let (words, path, code) = if round.full || place.is_none() {
        (body, Rect::default(), Rect::default())
    } else if wide {
        let left = body.width * 9 / 20;
        let words = Rect { width: left, ..body };
        let right = Rect { x: body.x + left - 1, width: body.width - left + 1, ..body };
        let path_height = (places as u16 * 2 + 2).min((right.height / 2).max(4)).min(right.height);
        let (path, code) = stacked(right, path_height);
        (words, path, code)
    } else {
        let path_height = (places.min(3) as u16 + 2).min((body.height / 3).max(3)).min(body.height);
        let (path, rest) = stacked(body, path_height);
        let code_height = (rest.height * 2 / 5).max(5).min(rest.height);
        let (code, words) = stacked(rest, code_height);
        (words, path, code)
    };

    let width = (words.width as usize).saturating_sub(4).max(1);
    let lines = word_lines(theme, round, width);
    let viewport = words.height.saturating_sub(2) as usize;
    round.scroll = round.scroll.min(lines.len().saturating_sub(viewport));
    let below = lines.len().saturating_sub(round.scroll + viewport);
    let note = match (round.full, below) {
        (true, _) => " e: path and code ".to_string(),
        (false, 0) => String::new(),
        (false, n) => format!(" {n} more \u{2193} \u{b7} e: all "),
    };
    if words.height > 2 {
        panels.push(Framed::new(words, " Why, and the usual fix ", false).note(Line::raw(note)));
    }
    let names = format!(" Path {}/{places} ", findings.places.selected + 1);
    if path.height > 2 {
        panels.push(Framed::new(path, Line::raw(names), false).note(Line::raw(" n p ")));
    }
    if code.height > 2
        && let Some(place) = &place
    {
        let line = place.line.map(|l| format!(":{l}")).unwrap_or_default();
        let room = (code.width as usize).saturating_sub(10);
        panels.push(Framed::new(code, " Code ", false).note(breadcrumb(theme, &place.file, &line, room)));
    }
    draw::frame_panels(frame, theme, &panels);

    header(frame, theme, panels[0].inner(), findings.selected(), round);
    if words.height > 2 {
        let inner = Framed::new(words, "", false).inner();
        let shown: Vec<Line> = lines.iter().skip(round.scroll).take(viewport).cloned().collect();
        let at = Rect { x: inner.x + 1.min(inner.width), width: inner.width.saturating_sub(2), ..inner };
        frame.render_widget(Paragraph::new(shown), at);
        render_scrollbar(frame, words, theme, lines.len(), round.scroll, viewport);
    }
    if path.height > 2 {
        findings.path_area = Some(path);
        render_path(frame, findings, theme, Framed::new(path, "", false).inner(), path, false);
    }
    if code.height > 2
        && let Some(place) = place
    {
        findings.code_area = Some(code);
        render_code(frame, findings, highlights, &place, theme, Framed::new(code, "", false).inner(), code);
    }
}

/// `area` in two parts that share a line, the upper one of `height` rows.
fn stacked(area: Rect, height: u16) -> (Rect, Rect) {
    let top = Rect { height: height.min(area.height), ..area };
    let y = top.bottom().saturating_sub(1).max(area.y);
    (top, Rect { y, height: area.bottom().saturating_sub(y), ..area })
}

/// How far the round is, and the finding with its place.
fn header(frame: &mut Frame, theme: &Theme, inner: Rect, finding: Option<&crate::agent::finding::Finding>, round: &Round) {
    let width = (inner.width as usize).saturating_sub(2);
    let (handled, of) = (round.handled(), round.position().1.max(1));
    let counts = round.counts().words();
    let bar = width.saturating_sub(width_of(&counts) + 3).min(BAR);
    let done = bar * handled / of;
    let mut progress = vec![
        Span::styled("\u{2501}".repeat(done), Style::default().fg(theme.accent)),
        Span::styled("\u{2500}".repeat(bar - done), Style::default().fg(theme.line)),
    ];
    if bar > 0 {
        progress.push(Span::raw("   "));
    }
    progress.push(Span::styled(cut(&counts, width), Style::default().fg(theme.dim)));
    let mut lines = vec![Line::from(progress)];
    if let Some(finding) = finding {
        let title = cut(&one_line(&finding.title), width.saturating_sub(5));
        lines.push(Line::from(vec![
            badge(theme, &finding.severity),
            Span::raw(" "),
            Span::styled(title, Style::default().fg(theme.text).add_modifier(Modifier::BOLD)),
        ]));
        let line = finding.sink.line.map(|l| format!(":{l}")).unwrap_or_default();
        let mut about: Vec<String> = finding.cwe.iter().map(|c| one_line(c).to_string()).collect();
        if found_by_audit(finding) {
            about.push("found by an audit".into());
        } else if !finding.asserted {
            about.push("uncertain".into());
        } else if has_path(finding) {
            about.push("path found, not reviewed".into());
        }
        let about = about.join(" \u{b7} ");
        let room = width.saturating_sub(width_of(&about) + 3).max(width / 2);
        let place = draw::fit_path(&one_line(&finding.sink.file), room.saturating_sub(line.len()));
        lines.push(Line::from(vec![
            Span::styled(format!("{place}{line}"), Style::default().fg(theme.secondary)),
            Span::styled(format!("   {about}"), Style::default().fg(theme.dim)),
        ]));
    }
    let at = Rect { x: inner.x + 1.min(inner.width), width: width as u16, ..inner };
    frame.render_widget(Paragraph::new(lines), at);
}

fn word_lines(theme: &Theme, round: &Round, width: usize) -> Vec<Line<'static>> {
    let mut out = Vec::new();
    for line in &round.words {
        let style = match line.kind {
            Kind::Heading => Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
            Kind::Code => Style::default().fg(theme.secondary),
            _ => Style::default().fg(theme.text),
        };
        if line.kind == Kind::Blank {
            out.push(Line::default());
            continue;
        }
        let indent = line.indent.min(4).min(width / 2);
        for part in wrap(&line.text, width - indent) {
            out.push(Line::styled(format!("{:indent$}{part}", ""), style));
        }
    }
    out
}

/// The keys, as many as the line holds.
fn footer(theme: &Theme, width: usize, asking: bool) -> Line<'static> {
    let mut shown: Vec<(&str, &str)> = match asking {
        true => vec![("Enter", "dismiss"), ("Esc", "cancel")],
        false => vec![
            ("a", "accept"),
            ("x", "dismiss"),
            ("z", "postpone"),
            ("s", "skip"),
            ("u", "undo"),
            ("Esc", "leave"),
            ("n p", "path"),
            ("e", "words"),
            ("o", "editor"),
            ("F", "fixes"),
        ],
    };
    loop {
        let mut spans = vec![Span::raw(" ")];
        spans.extend(draw::keys(theme, &shown));
        if draw::spans_width(&spans) <= width || shown.len() <= 1 {
            return Line::from(spans);
        }
        shown.pop();
    }
}

/// What was done in the round.
fn end(frame: &mut Frame, theme: &Theme, area: Rect, round: &Round, focused: bool) {
    let panel = Framed::new(area, " Triage ", focused);
    let inner = panel.inner();
    draw::frame_panels(frame, theme, &[panel]);
    let counts = round.counts();
    let (handled, of) = (round.handled(), round.position().1);
    let mut headline = match handled == of {
        true => format!("All {of} findings of this round are done"),
        false => format!("Left after {handled} of {of} findings"),
    };
    match round.undecided() {
        0 => {}
        1 => headline.push_str(". 1 is still undecided."),
        n => headline.push_str(&format!(". {n} are still undecided.")),
    }
    let detail = [counts.words()];
    let width = draw::column(inner) as usize;
    let detail: Vec<String> = detail.iter().flat_map(|l| wrap(l, width)).collect();
    draw::empty_state(frame, theme, inner, &headline, &detail, &[("Enter", "back to the list"), ("u", "undo")], 0);
}

#[cfg(test)]
mod tests;
