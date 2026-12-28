//! The page of the fixes of a finding: the patches of earlier runs, each with its state and why,
//! and what it changes, old beside new. chennai changes no code, so the page says how to apply one.

use super::draw::{self, keys, width_of};
use super::theme::Theme;
use super::{code, render_scrollbar};
use crate::app::App;
use crate::diff::{Change, Line as DiffLine, Row, sides};
use crate::fix::{File, Page, Proposal, Verdict};
use crate::highlight::Kind;
use crate::views::{one_line, wrap};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};
use unicode_segmentation::UnicodeSegmentation;

/// From this width on, the old code is beside the new one.
const WIDE: u16 = 100;
/// The most rows of the command at the bottom.
const COMMAND: usize = 4;

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let App { fix, status, .. } = app;
    let Some(page) = fix.as_deref_mut() else { return };
    frame.render_widget(Clear, area);
    page.tabs.clear();
    let width = area.width as usize;
    let command = command_lines(theme, page, width.saturating_sub(2).max(1));
    let [top, tabs, body, bottom, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(u16::from(!page.proposals().is_empty())),
        Constraint::Min(0),
        Constraint::Length(command.len().min(area.height as usize / 3) as u16),
        Constraint::Length(1),
    ])
    .areas(area);

    let bold = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    let title = Line::from(vec![
        draw::accent_chip(theme, "Fix"),
        Span::raw(" "),
        Span::styled(draw::cut(&page.about, width.saturating_sub(7)), bold),
    ]);
    frame.render_widget(Paragraph::new(title), top);
    frame.render_widget(Paragraph::new(command), bottom);
    frame.render_widget(Paragraph::new(footer(theme, page, status, foot.width as usize)), foot);
    render_tabs(frame, theme, page, tabs);

    if page.proposals().is_empty() {
        return nothing(frame, theme, page, body);
    }
    let panel = draw::Framed::new(body, "", true);
    let inner = panel.inner();
    frame.render_widget(draw::border(theme, true), body);
    let Some(proposal) = page.proposals().get(page.chosen) else { return };
    let text_width = (inner.width as usize).saturating_sub(2);
    let side_by_side = area.width >= WIDE;
    let items = items(theme, proposal, text_width.max(1), side_by_side);
    let viewport = inner.height as usize;
    let last = items.len().saturating_sub(viewport);
    let longest = proposal.files.iter().flat_map(|f| &f.lines).map(|l| width_of(&l.text)).max().unwrap_or(0);
    let start = page.top.min(last);
    let column = page.column.min(longest.saturating_sub(8));
    let at = Rect { x: inner.x + 1.min(inner.width), width: text_width as u16, ..inner };
    let shown: Vec<Line> = items
        .iter()
        .skip(start)
        .take(viewport)
        .map(|item| item.line(theme, proposal, text_width, column))
        .collect();
    frame.render_widget(Paragraph::new(shown), at);
    let total = items.len();
    render_scrollbar(frame, body, theme, total, start, viewport);
    (page.top, page.column) = (start, column);
}

/// The tabs of the patches, with the chosen one in view.
fn render_tabs(frame: &mut Frame, theme: &Theme, page: &mut Page, area: Rect) {
    if area.height == 0 {
        return;
    }
    let names: Vec<String> = page
        .proposals()
        .iter()
        .enumerate()
        .map(|(i, p)| format!(" {} {} ", i + 1, p.verdict.map_or("not checked here", Verdict::words)))
        .collect();
    let room = area.width as usize;
    // The first tab that is shown, so that the chosen one fits.
    let mut first = 0;
    while first < page.chosen && names[first..=page.chosen].iter().map(|n| width_of(n) + 1).sum::<usize>() > room {
        first += 1;
    }
    let mut x = area.x;
    let mut spans = Vec::new();
    for (i, name) in names.iter().enumerate().skip(first) {
        let width = width_of(name) as u16;
        if x + width > area.right() {
            break;
        }
        let style = match (i == page.chosen, theme.mono) {
            (true, true) => Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD),
            (true, false) => Style::default().bg(theme.accent).fg(theme.ink).add_modifier(Modifier::BOLD),
            (false, _) => Style::default().bg(theme.raised).fg(theme.dim),
        };
        spans.push(Span::styled(name.clone(), style));
        spans.push(Span::raw(" "));
        page.tabs.push((Rect { x, width, ..area }, i));
        x += width + 1;
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// What a row of the page is.
enum Item {
    Text(Line<'static>),
    /// The name of a file of the patch.
    Name(usize),
    /// A line of a file that names a place.
    Place(usize, usize),
    Sides(usize, Option<usize>, Option<usize>),
    One(usize, usize),
}

fn verdict_style(theme: &Theme, verdict: Option<Verdict>) -> Style {
    let color = match verdict {
        Some(Verdict::Verified) => theme.ok,
        Some(Verdict::Reviewed) => theme.ok,
        Some(Verdict::Rejected) => theme.critical,
        _ => theme.medium,
    };
    Style::default().fg(color).add_modifier(Modifier::BOLD)
}

fn wrapped(out: &mut Vec<Item>, text: &str, width: usize, style: Style, indent: usize) {
    let indent = indent.min(width / 2);
    for part in wrap(text, (width - indent).max(1)) {
        out.push(Item::Text(Line::styled(format!("{:indent$}{part}", ""), style)));
    }
}

/// The page from the top: the state and the warnings, the changes, and then all that was said.
fn items(theme: &Theme, proposal: &Proposal, width: usize, side_by_side: bool) -> Vec<Item> {
    let text = Style::default().fg(theme.text);
    let dim = Style::default().fg(theme.dim);
    let bold = text.add_modifier(Modifier::BOLD);
    let mut out = Vec::new();
    wrapped(&mut out, &proposal.title, width, bold, 0);
    let means = match proposal.verdict {
        Some(verdict) => format!("{}: {}", verdict.words(), verdict.means()),
        None => "not checked here: its checks are not known.".to_string(),
    };
    wrapped(&mut out, &means, width, verdict_style(theme, proposal.verdict), 0);
    // Why it was rejected is what a reader looks for first.
    if proposal.verdict == Some(Verdict::Rejected)
        && let Some(why) = proposal.why.first()
    {
        wrapped(&mut out, why, width, text, 2);
    }
    for warning in &proposal.warnings {
        let style = Style::default().fg(theme.medium).add_modifier(Modifier::BOLD);
        wrapped(&mut out, &format!("! {warning}"), width, style, 0);
    }
    out.push(Item::Text(Line::default()));
    for (f, file) in proposal.files.iter().enumerate() {
        out.push(Item::Name(f));
        if side_by_side {
            for row in sides(&file.lines) {
                match row {
                    Row::Head(i) if file.lines[i].text.starts_with("@@") => out.push(Item::Place(f, i)),
                    Row::Head(_) => {}
                    Row::Sides(old, new) => out.push(Item::Sides(f, old, new)),
                }
            }
        } else {
            for (i, line) in file.lines.iter().enumerate() {
                match line.change {
                    Change::Head if line.text.starts_with("@@") => out.push(Item::Place(f, i)),
                    Change::Head => {}
                    _ => out.push(Item::One(f, i)),
                }
            }
        }
        out.push(Item::Text(Line::default()));
    }
    if !proposal.explanation.is_empty() {
        out.push(Item::Text(Line::styled(if proposal.trusted { "What it does" } else { "What the file says it does" }, bold)));
        wrapped(&mut out, &proposal.explanation, width, text, 2);
    }
    if !proposal.why.is_empty() {
        out.push(Item::Text(Line::styled("What was found out", bold)));
        for why in &proposal.why {
            wrapped(&mut out, why, width, text, 2);
        }
    }
    let file = format!("Patch file: {}", one_line(&proposal.path.display().to_string()));
    wrapped(&mut out, &file, width, dim, 0);
    out
}

impl Item {
    fn line(&self, theme: &Theme, proposal: &Proposal, width: usize, column: usize) -> Line<'static> {
        let file = |f: usize| -> Option<&File> { proposal.files.get(f) };
        match *self {
            Item::Text(ref line) => line.clone(),
            Item::Name(f) => file(f).map_or_else(Line::default, |file| {
                let name = draw::cut_start(&file.name, width.saturating_sub(14));
                Line::from(vec![
                    Span::styled(name, Style::default().fg(theme.secondary).add_modifier(Modifier::BOLD)),
                    Span::styled(format!("  +{}", file.added), Style::default().fg(theme.ok)),
                    Span::styled(format!(" -{}", file.removed), Style::default().fg(theme.critical)),
                ])
            }),
            Item::Place(f, i) => {
                let said = file(f).and_then(|f| f.lines.get(i)).map_or("", |l| &l.text);
                Line::styled(draw::cut(said, width), Style::default().fg(theme.faint))
            }
            Item::Sides(f, old, new) => {
                let Some(file) = file(f) else { return Line::default() };
                let digits = digits(file);
                let half = width.saturating_sub(1) / 2;
                let side = |at: Option<usize>, old_side: bool, width: usize| {
                    let line = at.and_then(|i| file.lines.get(i));
                    let numbers = line.and_then(|l| if old_side { l.old } else { l.new });
                    code_side(theme, line, &[numbers], digits, width, column)
                };
                let mut spans = side(old, true, half);
                spans.push(Span::styled("\u{2502}", Style::default().fg(theme.line)));
                spans.extend(side(new, false, width.saturating_sub(half + 1)));
                Line::from(spans)
            }
            Item::One(f, i) => {
                let Some(file) = file(f) else { return Line::default() };
                let line = file.lines.get(i);
                let numbers = [line.and_then(|l| l.old), line.and_then(|l| l.new)];
                Line::from(code_side(theme, line, &numbers, digits(file), width, column))
            }
        }
    }
}

fn digits(file: &File) -> usize {
    let last = file.lines.iter().filter_map(|l| l.old.max(l.new)).max().unwrap_or(0);
    last.to_string().len().max(2)
}

/// One line of code with its numbers and its mark, in `width` columns from the column `skip` of
/// the code on. Without a line the columns are empty.
fn code_side(
    theme: &Theme,
    line: Option<&DiffLine<Kind>>,
    numbers: &[Option<u32>],
    digits: usize,
    width: usize,
    skip: usize,
) -> Vec<Span<'static>> {
    let change = line.map_or(Change::Kept, |l| l.change);
    let (mark, hue) = match (line.is_some(), change) {
        (true, Change::Added) => ("+", Some(theme.ok)),
        (true, Change::Removed) => ("-", Some(theme.critical)),
        _ => (" ", None),
    };
    let number_style = match hue {
        Some(hue) => Style::default().fg(hue).add_modifier(Modifier::BOLD),
        None => Style::default().fg(theme.faint),
    };
    let mut spans = Vec::new();
    for number in numbers {
        let number = number.map(|n| n.to_string()).unwrap_or_default();
        spans.push(Span::styled(format!("{number:>digits$} "), number_style));
    }
    spans.push(Span::styled(mark, number_style));
    spans.push(Span::raw(" "));
    let used = draw::spans_width(&spans);
    if used > width {
        return vec![Span::raw(" ".repeat(width))];
    }
    if let Some(line) = line {
        spans.extend(code_spans(theme, line, width - used, skip));
    }
    let used = draw::spans_width(&spans);
    spans.push(Span::raw(" ".repeat(width.saturating_sub(used))));
    spans
}

/// The code of `line` with its colours, and with the part that differs from the other side marked.
fn code_spans(theme: &Theme, line: &DiffLine<Kind>, width: usize, skip: usize) -> Vec<Span<'static>> {
    let code = line.text.get(1..).unwrap_or_default();
    let inside = line.inside.as_ref().map(|r| r.start.saturating_sub(1)..r.end.saturating_sub(1));
    let style_at = |at: usize| {
        let mut style = match line.paints.iter().find(|(range, _)| range.contains(&at)) {
            Some((_, kind)) => code::style_of(*kind, theme),
            None => Style::default().fg(theme.text),
        };
        if inside.as_ref().is_some_and(|r| r.contains(&at)) {
            style = match theme.mono {
                true => style.add_modifier(Modifier::REVERSED),
                false => style.bg(theme.selection).add_modifier(Modifier::UNDERLINED | Modifier::BOLD),
            };
        }
        style
    };
    let mut spans: Vec<Span<'static>> = Vec::new();
    let (mut skipped, mut used) = (0, 0);
    for (at, symbol) in code.grapheme_indices(true) {
        let columns = width_of(symbol);
        if skipped < skip {
            skipped += columns;
            continue;
        }
        if used + columns > width {
            break;
        }
        used += columns;
        let style = style_at(at);
        match spans.last_mut() {
            Some(last) if last.style == style => last.content.to_mut().push_str(symbol),
            _ => spans.push(Span::styled(symbol.to_string(), style)),
        }
    }
    spans
}

/// The command that applies the shown patch, over as many rows as it takes: it is read as a whole
/// before it is pasted.
fn command_lines(theme: &Theme, page: &Page, width: usize) -> Vec<Line<'static>> {
    let Some(proposal) = page.proposal() else { return Vec::new() };
    let lead = "chennai changes no code. To apply the patch yourself (y copies this):";
    let (text, style) = match &proposal.command {
        Ok(command) => (command.clone(), Style::default().fg(theme.text).add_modifier(Modifier::BOLD)),
        Err(why) => (why.clone(), Style::default().fg(theme.medium)),
    };
    let mut lines = vec![Line::styled(lead.trim_end().to_string(), Style::default().fg(theme.dim))];
    let mut row = String::new();
    for symbol in text.graphemes(true) {
        if width_of(&row) + width_of(symbol) > width {
            lines.push(Line::styled(std::mem::take(&mut row), style));
        }
        row.push_str(symbol);
    }
    lines.push(Line::styled(row, style));
    if lines.len() > COMMAND {
        // What does not fit is not shown in part. The key copies all of it.
        lines.truncate(1);
        lines.push(Line::styled("The command is long; y copies it.", style));
    }
    lines.iter_mut().for_each(|l| l.spans.insert(0, Span::raw(" ")));
    lines
}

/// The keys, and what the last one did at the right.
fn footer(theme: &Theme, page: &Page, status: &str, width: usize) -> Line<'static> {
    let mut shown: Vec<(&str, &str)> = vec![("Esc", "back")];
    if page.proposal().is_some() {
        shown.extend([("y", "copy command"), ("[ ]", "patch"), ("\u{2191}\u{2193}", "scroll")]);
        shown.extend([("\u{2190}\u{2192}", "sideways"), ("o", "open file")]);
    }
    if page.can_start && page.loaded.is_some() {
        shown.push(("r", "new patch run"));
    }
    shown.push(("?", "keys"));
    let said = draw::cut(&one_line(status), width.saturating_sub(24));
    let taken = if said.is_empty() { 1 } else { width_of(&said) + 3 };
    loop {
        let mut spans = vec![Span::raw(" ")];
        spans.extend(keys(theme, &shown));
        if draw::spans_width(&spans) + taken <= width || shown.len() <= 1 {
            let right = vec![Span::styled(said, Style::default().fg(theme.accent)), Span::raw(" ")];
            return Line::from(draw::apart(spans, right, width));
        }
        // The first two stay.
        shown.remove(shown.len().saturating_sub(2).max(1));
    }
}

/// What is shown while there is no patch to show.
fn nothing(frame: &mut Frame, theme: &Theme, page: &Page, area: Rect) {
    frame.render_widget(draw::border(theme, true), area);
    let inner = draw::Framed::new(area, "", true).inner();
    let Some(loaded) = &page.loaded else {
        draw::empty_state(frame, theme, inner, "Reading the patches", &[], &[("Esc", "back")], 0);
        return;
    };
    let width = draw::column(inner) as usize;
    let mut detail = loaded.notes.clone();
    let (headline, shortcuts): (&str, &[(&str, &str)]) = match page.can_start {
        true => {
            detail.push(
                "A patch run asks the model for fixes, tries each on a copy of the project and has a second \
                 agent look for reasons against it. Your files are not changed."
                    .into(),
            );
            ("There is no patch for this finding yet", &[("r", "start a patch run"), ("Esc", "back")])
        }
        false => ("This run wrote no patch", &[("Esc", "back")]),
    };
    let detail: Vec<String> = detail.iter().flat_map(|l| wrap(l, width)).collect();
    draw::empty_state(frame, theme, inner, headline, &detail, shortcuts, 0);
}

#[cfg(test)]
mod tests;
