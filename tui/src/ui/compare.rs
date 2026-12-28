//! The comparison of the report of a run with that of another: what is new, what changed, what is
//! no longer reported or not seen, and what stayed, which is folded.

use super::draw::{self, Framed, badge, cut, fit_path, keys, width_of};
use super::theme::Theme;
use super::render_scrollbar;
use crate::app::App;
use crate::compare::{Line as Row, Page, SEVERITIES};
use crate::views::{one_line, wrap};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};

/// The most rows of the notes of a comparison.
const NOTES: usize = 3;

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let App { compare, status, .. } = app;
    let Some(page) = compare.as_deref_mut() else { return };
    frame.render_widget(Clear, area);
    page.rows.clear();
    page.chips.clear();
    page.picker_rows.clear();
    let width = area.width as usize;
    let notes = notes(theme, page, width.saturating_sub(2).max(1));
    let chips = u16::from(page.diff().is_some());
    let [top, noted, chip_row, body, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(notes.len().min(area.height as usize / 4) as u16),
        Constraint::Length(chips),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(area);

    let bold = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    let what = match (&page.new, &page.old) {
        (Some(new), Some(old)) => format!("{} compared with {}", new.words, old.words),
        (Some(new), None) => new.words.clone(),
        _ => String::new(),
    };
    let title = Line::from(vec![
        draw::accent_chip(theme, "Compare"),
        Span::raw(" "),
        Span::styled(cut(&what, width.saturating_sub(11)), bold),
    ]);
    frame.render_widget(Paragraph::new(title), top);
    frame.render_widget(Paragraph::new(notes), noted);
    render_chips(frame, theme, page, chip_row);
    frame.render_widget(Paragraph::new(footer(theme, page, status, foot.width as usize)), foot);
    render_list(frame, theme, page, body);
    if page.picker.is_some() {
        render_picker(frame, theme, page, area);
    }
}

fn notes(theme: &Theme, page: &Page, width: usize) -> Vec<Line<'static>> {
    let style = Style::default().fg(theme.medium);
    let notes = page.diff().into_iter().flat_map(|d| &d.notes);
    let lines = notes.flat_map(|n| wrap(&one_line(n), width));
    lines.take(NOTES).map(|l| Line::styled(format!(" {l}"), style)).collect()
}

/// A switch for each severity that the comparison has, with its key and how many findings have it.
fn render_chips(frame: &mut Frame, theme: &Theme, page: &mut Page, area: Rect) {
    let Some(diff) = page.diff() else { return };
    let count = |severity: &crate::agent::finding::Severity| {
        diff.sections().iter().flat_map(|(_, e)| e.iter()).filter(|e| e.severity == *severity).count()
    };
    let shown: Vec<(usize, usize)> = SEVERITIES
        .iter()
        .enumerate()
        .map(|(i, severity)| (i, count(severity)))
        .filter(|&(i, n)| n > 0 || page.severities.contains(&SEVERITIES[i]))
        .collect();
    let mut x = area.x + 1;
    let mut spans = vec![Span::raw(" ")];
    for (i, n) in shown {
        let severity = SEVERITIES[i].clone();
        let on = page.severities.contains(&severity);
        // Without colors a chosen one is told by its brackets.
        let word = match on {
            true => format!("[{} {severity:?} {n}]", i + 1),
            false => format!(" {} {severity:?} {n} ", i + 1),
        };
        let wide = width_of(&word) as u16;
        if x + wide > area.right() {
            break;
        }
        let mut style = Style::default().fg(theme.severity(&severity));
        if on {
            style = style.bg(theme.selection).add_modifier(Modifier::BOLD);
        }
        spans.push(Span::styled(word, style));
        spans.push(Span::raw(" "));
        page.chips.push((Rect { x, width: wide, height: 1, ..area }, severity));
        x += wide + 1;
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// What is said in place of the list.
fn said(page: &Page) -> Option<String> {
    match &page.result {
        Some(Ok(_)) => None,
        Some(Err(why)) => Some(format!("These reports cannot be compared. {}", one_line(why))),
        None if page.is_reading() => Some("Reading the reports".into()),
        None if page.sides.is_empty() => Some(
            "There is no other scan or audit of this project to compare with. :compare FILE compares the saved \
             report with a report file."
                .into(),
        ),
        None => Some("Press d to choose what to compare with.".into()),
    }
}

fn render_list(frame: &mut Frame, theme: &Theme, page: &mut Page, area: Rect) {
    let panel = Framed::new(area, "", true);
    let inner = panel.inner();
    frame.render_widget(draw::border(theme, true), area);
    let width = (inner.width as usize).saturating_sub(2);
    let at = Rect { x: inner.x + 1.min(inner.width), width: width as u16, ..inner };
    if let Some(said) = said(page) {
        let dim = Style::default().fg(theme.dim);
        let lines: Vec<Line> = wrap(&said, width.max(1)).into_iter().map(|l| Line::styled(l, dim)).collect();
        return frame.render_widget(Paragraph::new(lines), at);
    }
    let lines = page.lines();
    let viewport = inner.height as usize;
    // The chosen line stays in view, and with the first one the heading above it.
    if page.at < page.top {
        page.top = page.at;
    } else if viewport > 0 && page.at >= page.top + viewport {
        page.top = page.at + 1 - viewport;
    }
    page.top = page.top.min(lines.len().saturating_sub(viewport));
    let mut shown = Vec::new();
    for (row, (index, line)) in lines.iter().enumerate().skip(page.top).take(viewport).enumerate() {
        page.rows.push((at.y + row as u16, index));
        shown.push(line_of(theme, page, line, width, index == page.at));
    }
    frame.render_widget(Paragraph::new(shown), at);
    render_scrollbar(frame, area, theme, lines.len(), page.top, viewport);
}

fn line_of(theme: &Theme, page: &Page, line: &Row, width: usize, chosen: bool) -> Line<'static> {
    let dim = Style::default().fg(theme.dim);
    let bold = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    match *line {
        Row::Blank => Line::default(),
        Row::Said(said) => Line::styled(cut(&format!("  {said}"), width), dim),
        Row::More(n) => Line::styled(cut(&format!("  {n} more are in the export (Ctrl+S)."), width), dim),
        Row::Head { name, listed, all } => {
            let count = match listed == all {
                true => all.to_string(),
                false => format!("{listed} of {all}"),
            };
            let mut spans = vec![Span::styled(name.to_string(), bold), Span::styled(format!("  {count}"), dim)];
            if name == "Unchanged" {
                let word = if page.unchanged_open { "  u hides" } else { "  u shows" };
                spans.push(Span::styled(word, Style::default().fg(theme.accent)));
            }
            draw::row(theme, spans, width, chosen, true)
        }
        Row::Entry { section, at } => {
            let Some(entry) = page.entry(section, at) else { return Line::default() };
            let place_line = entry.line.map(|n| format!(":{n}")).unwrap_or_default();
            let room = (width / 2).max(8);
            let place = fit_path(&one_line(&format!("{}{place_line}", entry.file)), room);
            let unasserted = if entry.asserted { "" } else { " (not asserted)" };
            let changes: Vec<String> = entry.changes.iter().map(|c| one_line(c).replace(" -> ", " \u{2192} ")).collect();
            let changes = match changes.is_empty() {
                true => String::new(),
                false => format!("  {}", changes.join(", ")),
            };
            // The bar of the row, the badge and a space on each side of it.
            let left = width.saturating_sub(width_of(&place) + 9);
            let title = cut(&format!("{}{unasserted}{changes}", one_line(&crate::findings::plain_title(&entry.title))), left);
            let gap = left.saturating_sub(width_of(&title)) + 1;
            let spans = vec![
                badge(theme, &entry.severity),
                Span::raw(" "),
                Span::styled(title, Style::default().fg(theme.text)),
                Span::raw(" ".repeat(gap)),
                Span::styled(place, dim),
            ];
            draw::row(theme, spans, width, chosen, true)
        }
    }
}

/// The other reports, over the page.
fn render_picker(frame: &mut Frame, theme: &Theme, page: &mut Page, area: Rect) {
    let Some(picker) = &page.picker else { return };
    let chosen = picker.chosen.min(page.sides.len().saturating_sub(1));
    let width = 60.min(area.width);
    let room = (area.height as usize).saturating_sub(4).clamp(1, 12);
    let height = (page.sides.len().min(room) as u16 + 4).min(area.height);
    let at = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    draw::recede(frame, theme, area);
    frame.render_widget(Clear, at);
    let block = draw::popup(theme).title(Line::styled(" Compare with ", draw::title_style(theme, true)));
    let inner = block.inner(at);
    frame.render_widget(block, at);
    let listed = (inner.height as usize).saturating_sub(2).max(1);
    let top = chosen.saturating_sub(listed - 1);
    let text = (inner.width as usize).saturating_sub(2);
    let mut lines = Vec::new();
    for (row, (i, side)) in page.sides.iter().enumerate().skip(top).take(listed).enumerate() {
        let spans = vec![Span::styled(cut(&side.words, text), Style::default().fg(theme.text))];
        lines.push(draw::row(theme, spans, inner.width as usize, i == chosen, true));
        let y = inner.y + row as u16;
        page.picker_rows.push((Rect { y, height: 1, ..inner }, i));
    }
    lines.push(Line::default());
    lines.push(Line::from(keys(theme, &[("Enter", "compare"), ("\u{2191}\u{2193}", "choose"), ("Esc", "back")])));
    frame.render_widget(Paragraph::new(lines), inner);
}

fn footer(theme: &Theme, page: &Page, status: &str, width: usize) -> Line<'static> {
    let mut shortcuts = vec![("Enter", "open"), ("d", "other run"), ("Ctrl+S", "save"), ("Esc", "close")];
    if page.diff().is_none() {
        shortcuts.retain(|(key, _)| matches!(*key, "d" | "Esc"));
    }
    let mut spans = vec![Span::raw(" ")];
    spans.extend(keys(theme, &shortcuts));
    if !status.is_empty() {
        let used = draw::spans_width(&spans) + 3;
        // What was just done comes first on a narrow screen.
        match width.saturating_sub(used) >= 24 {
            true => spans.push(Span::styled(
                format!("   {}", cut(&one_line(status), width - used)),
                Style::default().fg(theme.dim),
            )),
            false => return Line::styled(cut(&format!(" {}", one_line(status)), width), Style::default().fg(theme.text)),
        }
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests;
