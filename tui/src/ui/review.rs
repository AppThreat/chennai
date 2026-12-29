//! The review of a change: the diff, file by file, with each remark in words below its line, and
//! at the foot what is typed or asked.

use super::agent::{breaks, wrap_line};
use super::draw::{self, cut, cut_start, keys, width_of};
use super::theme::Theme;
use super::{code, render_scrollbar};
use crate::agent::markdown::visible;
use crate::app::{App, About, Asking, ReviewPage, counted};
use crate::highlight::{Mark, Marks, highlight};
use crate::repl::Repl;
use crate::reviews::patch::{Hunk, Kind, Side};
use crate::reviews::{By, Remark, Row};
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};
use unicode_segmentation::UnicodeSegmentation;

/// The most rows of the notes, of what the last key did and of the words that are typed.
const NOTES: usize = 3;
const SAID: usize = 4;
const TYPED: usize = 6;
/// The most columns of prose, which is hard to read in longer lines.
const PROSE: usize = 100;
/// The most characters of a line of code that are drawn. A file that a program wrote can have all
/// of its code in one line.
const LONGEST: usize = 2000;
/// The rows that stay in sight above the chosen one, so that a remark has its code above it.
const AROUND: usize = 3;

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let posting = app.review_is_posting();
    let App { review, status, .. } = app;
    let Some(open) = review.as_deref_mut() else { return };
    frame.render_widget(Clear, area);
    open.rows.clear();
    let width = area.width as usize;
    let text = width.saturating_sub(2).max(1);
    let notes = notes(theme, open, text);
    let asked = open.asking.as_ref().map(|asking| asked(theme, open, asking, width.saturating_sub(4).max(1)));
    let said = said(theme, open, status, posting, text);
    let most = area.height as usize / 4;
    let [top, noted, body, asks, last, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(notes.len().min(most) as u16),
        Constraint::Min(0),
        Constraint::Length(asked.as_ref().map_or(0, |(_, lines)| lines.len() as u16 + 2)),
        Constraint::Length(said.len().min(most.max(1)) as u16),
        Constraint::Length(1),
    ])
    .areas(area);

    let subject = &open.page.review().subject;
    let title = if subject.title.is_empty() { String::new() } else { format!(": {}", one_line(&subject.title)) };
    let bold = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    let title = Line::from(vec![
        draw::accent_chip(theme, "Review"),
        Span::raw(" "),
        Span::styled(cut(&format!("{}{title}", one_line(&subject.words)), width.saturating_sub(10)), bold),
    ]);
    frame.render_widget(Paragraph::new(title), top);
    frame.render_widget(Paragraph::new(notes), noted);
    frame.render_widget(Paragraph::new(said), last);
    render_rows(frame, theme, open, body);
    match asked {
        Some((title, lines)) => {
            let block = draw::popup(theme).title(Line::styled(format!(" {title} "), draw::title_style(theme, true)));
            let inner = block.inner(asks);
            frame.render_widget(block, asks);
            let at = Rect { x: inner.x + 1.min(inner.width), width: inner.width.saturating_sub(2), ..inner };
            frame.render_widget(Paragraph::new(lines), at);
        }
        None => frame.render_widget(Paragraph::new(footer(theme, open, width)), foot),
    }
}

/// How many remarks there are and what becomes of them, and then what was not looked at.
fn notes(theme: &Theme, open: &ReviewPage, width: usize) -> Vec<Line<'static>> {
    let review = open.page.review();
    let count = match review.remarks.len() {
        0 => "Nothing to remark on".to_string(),
        n => counted(n, "remark"),
    };
    let mut parts = vec![match review.files {
        0 => count,
        n => format!("{count} in {}", counted(n, "changed file")),
    }];
    let posted = review.remarks.iter().filter(|r| r.posted).count();
    if review.cannot_post().is_none() && review.remarks.len() > posted {
        parts.push(format!("{} chosen to post", review.chosen().count()));
    }
    if posted > 0 {
        parts.push(format!("{posted} posted"));
    }
    if !review.left_out.is_empty() {
        parts.push(format!("{} left out", review.left_out.len()));
    }
    let mut lines = vec![Line::styled(cut(&format!(" {}", parts.join(", ")), width), Style::default().fg(theme.dim))];
    let mut said: Vec<String> = review.notes.iter().flat_map(|n| wrap_line(&flat(n), width)).collect();
    if said.len() > NOTES {
        said.truncate(NOTES);
        if let Some(last) = said.last_mut() {
            *last = cut(&format!("{last} \u{2026}"), width);
        }
    }
    lines.extend(said.into_iter().map(|l| Line::styled(format!(" {l}"), Style::default().fg(theme.medium))));
    lines
}

/// All of `text` in one line, with what cannot be seen written out.
fn flat(text: &str) -> String {
    visible(&text.replace(['\r', '\n', '\t'], " ")).replace('\n', " ")
}

/// What the last key did, or that the remarks are being posted.
fn said(theme: &Theme, open: &ReviewPage, status: &str, posting: bool, width: usize) -> Vec<Line<'static>> {
    let mut said = Vec::new();
    if posting {
        said.push(format!("Posting {}", counted(open.page.review().chosen().count(), "remark")));
    }
    if !status.is_empty() {
        said.extend(wrap_line(&flat(status), width));
    }
    said.truncate(SAID);
    said.into_iter().map(|l| Line::styled(format!(" {l}"), Style::default().fg(theme.accent))).collect()
}

fn footer(theme: &Theme, open: &ReviewPage, width: usize) -> Line<'static> {
    let mut shown = vec![("Esc", "close"), ("?", "keys")];
    let review = open.page.review();
    if review.cannot_post().is_none() {
        shown.extend([("P", "post"), ("Space", "choose")]);
    }
    shown.extend([("n p", "remarks"), ("e", "words"), ("c", "add"), ("Enter", "fold"), ("o", "editor")]);
    loop {
        let mut spans = vec![Span::raw(" ")];
        spans.extend(keys(theme, &shown));
        if draw::spans_width(&spans) <= width || shown.len() <= 1 {
            return Line::from(spans);
        }
        shown.pop();
    }
}

/// The title and the lines of what is typed or asked, with the keys that it takes.
fn asked(theme: &Theme, open: &ReviewPage, asking: &Asking, width: usize) -> (String, Vec<Line<'static>>) {
    let text = Style::default().fg(theme.text);
    let (title, mut lines, shortcuts) = match asking {
        Asking::Post => {
            let lines = wrap_line(&flat(&open.question()), width);
            let lines: Vec<Line> = lines.into_iter().map(|l| Line::styled(l, text.add_modifier(Modifier::BOLD))).collect();
            ("Post on GitHub".to_string(), lines, [("y", "post"), ("n", "do not post")])
        }
        Asking::Words { about, line } => {
            let title = match about {
                About::Line(place) => format!("Remark on {}", one_line(&place.words())),
                About::Remark(at, _) => {
                    let place = open.page.review().remarks.get(*at).map(|r| r.place.words());
                    format!("Words of the remark on {}", one_line(&place.unwrap_or_default()))
                }
            };
            (title, typed(theme, line, width), [("Enter", "keep"), ("Esc", "drop")])
        }
    };
    lines.push(Line::from(keys(theme, &shortcuts)));
    (cut(&title, width.saturating_sub(2)), lines)
}

/// The line that is typed over as many rows as it takes, with the cursor in it. Where there are
/// too many, those around the cursor are shown.
fn typed(theme: &Theme, line: &Repl, width: usize) -> Vec<Line<'static>> {
    let mut chars = line.chars().to_vec();
    let at = line.cursor();
    if at == chars.len() {
        // The cursor after the last character is a block of its own.
        chars.push('\u{2588}');
    }
    let rows = breaks(&chars, width);
    let on = rows.iter().rposition(|&(start, _)| start <= at).unwrap_or(0);
    let text = Style::default().fg(theme.text);
    let of = |range: &[char]| range.iter().collect::<String>();
    let first = (on + 1).saturating_sub(TYPED);
    let shown = rows.iter().enumerate().skip(first).take(TYPED);
    let shown = shown.map(|(i, &(start, end))| {
        if i != on {
            return Line::styled(of(&chars[start..end]), text);
        }
        // The blank at which a row is broken stands after its end.
        let under = if at < end { of(&chars[at..=at]) } else { " ".into() };
        let cursor = match line.cursor() == line.chars().len() {
            true => Style::default().fg(theme.accent),
            false => text.add_modifier(Modifier::REVERSED),
        };
        Line::from(vec![
            Span::styled(of(&chars[start..at.min(end)]), text),
            Span::styled(under, cursor),
            Span::styled(of(&chars[(at + 1).min(end)..end]), text),
        ])
    });
    shown.collect()
}

fn render_rows(frame: &mut Frame, theme: &Theme, open: &mut ReviewPage, area: Rect) {
    let panel = draw::Framed::new(area, "", true);
    let inner = panel.inner();
    frame.render_widget(draw::border(theme, true), area);
    let width = (inner.width as usize).saturating_sub(1);
    if open.page.rows().is_empty() {
        let at = Rect { x: inner.x + 1.min(inner.width), width: width as u16, ..inner };
        let none = cut("There is no code to show.", width);
        return frame.render_widget(Paragraph::new(Line::styled(none, Style::default().fg(theme.dim))), at);
    }
    let viewport = inner.height as usize;
    let chosen = open.page.at();
    let heights: Vec<usize> = open.page.rows().iter().map(|&row| height(theme, open, row, width)).collect();
    let total: usize = heights.iter().sum();
    let start: usize = heights[..chosen].iter().sum();
    let high = heights[chosen];
    if high <= viewport {
        let around = AROUND.min(viewport - high).min(start);
        open.top = open.top.min(start - around).max((start + high).saturating_sub(viewport));
        (open.above, open.below) = (0, 0);
    } else {
        open.above = open.above.min(high - viewport);
        open.below = high - viewport - open.above;
        open.top = start + open.above;
    }
    open.top = open.top.min(total.saturating_sub(viewport));

    let mut shown: Vec<Line> = Vec::new();
    let (mut before, mut places) = (0, Vec::new());
    for (at, high) in heights.into_iter().enumerate() {
        let from = before;
        before += high;
        if before <= open.top {
            continue;
        }
        if shown.len() >= viewport {
            break;
        }
        let row = open.page.rows()[at];
        paint(open, row);
        let bar = (at == chosen).then(|| Style::default().fg(theme.accent));
        let style = if at == chosen { theme.chosen_line() } else { Style::default() };
        for spans in lines(theme, open, row, width).into_iter().skip(open.top.saturating_sub(from)) {
            if shown.len() >= viewport {
                break;
            }
            places.push((inner.y + shown.len() as u16, at));
            shown.push(draw::filled(spans, inner.width as usize, style, bar));
        }
    }
    open.rows = places;
    frame.render_widget(Paragraph::new(shown), inner);
    render_scrollbar(frame, area, theme, total, open.top, viewport);
}

/// Have the marks of the piece of code that `row` is in, once.
fn paint(open: &mut ReviewPage, row: Row) {
    let Row::Code { file, hunk, .. } = row else { return };
    if open.marks.contains_key(&(file, hunk)) {
        return;
    }
    let found = &open.page.files()[file];
    let marks = marks_of(&found.name, &found.hunks[hunk], |line| drawn(open, file, hunk, line).0);
    open.marks.insert((file, hunk), marks);
}

/// The marks of each line of a piece. The old code and the new one are read apart, so that a string
/// that begins in a removed line does not go on in the new code.
fn marks_of(name: &str, hunk: &Hunk, text: impl Fn(usize) -> String) -> Marks {
    let mut marks: Marks = vec![Vec::new(); hunk.lines.len()];
    for gone in [Kind::Added, Kind::Removed] {
        let side: Vec<usize> = (0..hunk.lines.len()).filter(|&i| hunk.lines[i].kind != gone).collect();
        let code: Vec<String> = side.iter().map(|&i| text(i)).collect();
        for (at, found) in side.into_iter().zip(highlight(name, &code)) {
            marks[at] = found;
        }
    }
    marks
}

/// A line of code as it is drawn, and the columns that the remarks mark in it.
fn drawn(open: &ReviewPage, file: usize, hunk: usize, line: usize) -> (String, Vec<(usize, usize)>) {
    let (text, marks) = open.page.drawn(file, hunk, line);
    (shortened(text), marks)
}

fn shortened(text: String) -> String {
    let text = text.replace('\n', " ");
    match text.char_indices().nth(LONGEST) {
        Some((end, _)) => format!("{}\u{2026}", &text[..end]),
        None => text,
    }
}

/// The columns before the code: the numbers of both files and the sign.
fn gutter(open: &ReviewPage, file: usize) -> (usize, usize) {
    let lines = open.page.files()[file].hunks.iter().filter_map(|h| h.lines.last());
    let last = lines.filter_map(|l| l.old.max(l.new)).max().unwrap_or(0);
    let digits = last.to_string().len().max(2);
    (digits, 2 * digits + 4)
}

/// `text` in pieces of at most `width` columns, by their bytes.
fn pieces(text: &str, width: usize) -> Vec<(usize, usize)> {
    let width = width.max(1);
    if text.len() <= width {
        return vec![(0, text.len())];
    }
    let mut rows = Vec::new();
    let (mut start, mut used) = (0, 0);
    for (at, symbol) in text.grapheme_indices(true) {
        let columns = width_of(symbol);
        if used + columns > width && at > start {
            rows.push((start, at));
            (start, used) = (at, 0);
        }
        used += columns;
    }
    rows.push((start, text.len()));
    rows
}

fn height(theme: &Theme, open: &ReviewPage, row: Row, width: usize) -> usize {
    match row {
        Row::File(_) | Row::Hunk { .. } => 1,
        Row::Code { file, hunk, line } => {
            // Most lines fit, and need no more than their length.
            let text = &open.page.files()[file].hunks[hunk].lines[line].text;
            let room = width.saturating_sub(gutter(open, file).1).max(1);
            if text.is_ascii() && !text.contains('\t') && text.len() <= room {
                return 1;
            }
            pieces(&drawn(open, file, hunk, line).0, room).len()
        }
        Row::Remark(_) => lines(theme, open, row, width).len(),
    }
}

/// The lines of a row, without the first column, which has the bar of the chosen row.
fn lines(theme: &Theme, open: &ReviewPage, row: Row, width: usize) -> Vec<Vec<Span<'static>>> {
    match row {
        Row::File(file) => vec![file_line(theme, open, file, width)],
        Row::Hunk { file, hunk } => {
            let head = one_line(&open.page.files()[file].hunks[hunk].head);
            vec![vec![Span::styled(cut(&head, width), Style::default().fg(theme.faint))]]
        }
        Row::Code { file, hunk, line } => code_lines(theme, open, (file, hunk, line), width),
        Row::Remark(at) => remark_lines(theme, open, at, width),
    }
}

fn file_line(theme: &Theme, open: &ReviewPage, at: usize, width: usize) -> Vec<Span<'static>> {
    let file = &open.page.files()[at];
    let mut name = one_line(&file.name);
    if let Some(old) = &file.old_name {
        name = format!("{} \u{2192} {name}", one_line(old));
    }
    let sign = if open.page.is_open(at) { "\u{25be} " } else { "\u{25b8} " };
    let mut after = Vec::new();
    if file.binary {
        after.push(Span::styled("  binary", Style::default().fg(theme.dim)));
    }
    if !file.hunks.is_empty() {
        after.push(Span::styled(format!("  +{}", file.count(Kind::Added)), Style::default().fg(theme.ok)));
        after.push(Span::styled(format!(" -{}", file.count(Kind::Removed)), Style::default().fg(theme.critical)));
    }
    let remarks = open.page.remarks_of(at);
    if remarks > 0 {
        after.push(Span::styled(format!("  {}", counted(remarks, "remark")), Style::default().fg(theme.dim)));
    }
    let room = width.saturating_sub(draw::spans_width(&after) + 2).max(8);
    let mut spans = vec![
        Span::styled(sign, Style::default().fg(theme.accent)),
        Span::styled(cut_start(&name, room), Style::default().fg(theme.secondary).add_modifier(Modifier::BOLD)),
    ];
    spans.extend(after);
    spans
}

fn code_lines(theme: &Theme, open: &ReviewPage, (file, hunk, at): (usize, usize, usize), width: usize) -> Vec<Vec<Span<'static>>> {
    let line = &open.page.files()[file].hunks[hunk].lines[at];
    let (sign, hue) = match line.kind {
        Kind::Added => ("+", Style::default().fg(theme.ok).add_modifier(Modifier::BOLD)),
        Kind::Removed => ("-", Style::default().fg(theme.critical).add_modifier(Modifier::BOLD)),
        Kind::Kept => (" ", Style::default().fg(theme.faint)),
    };
    let (digits, before) = gutter(open, file);
    let number = |n: Option<u32>| n.map(|n| n.to_string()).unwrap_or_default();
    let numbers = format!("{:>digits$} {:>digits$} {sign} ", number(line.old), number(line.new));
    let (text, marked) = drawn(open, file, hunk, at);
    let none = Vec::new();
    let paints = open.marks.get(&(file, hunk)).and_then(|m| m.get(at)).unwrap_or(&none);
    let rows = pieces(&text, width.saturating_sub(before).max(1));
    let row = |(i, piece): (usize, (usize, usize))| {
        let lead = if i == 0 { numbers.clone() } else { " ".repeat(before) };
        let mut spans = vec![Span::styled(lead, hue)];
        spans.extend(code_spans(theme, &text, piece, paints, &marked));
        spans
    };
    rows.into_iter().enumerate().map(row).collect()
}

/// The bytes `from..to` of `text` with its colours. The columns of `marked` are underlined too, so
/// that they are seen without colours.
fn code_spans(
    theme: &Theme,
    text: &str,
    (from, to): (usize, usize),
    paints: &[Mark],
    marked: &[(usize, usize)],
) -> Vec<Span<'static>> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut column = text[..from].chars().count();
    for (at, symbol) in text[from..to].grapheme_indices(true) {
        let (at, next) = (from + at, column + symbol.chars().count());
        let mut style = match paints.iter().find(|m| (m.start..m.end).contains(&at)) {
            Some(mark) => code::style_of(mark.kind, theme),
            None => Style::default().fg(theme.text),
        };
        if marked.iter().any(|&(start, end)| start < next && column < end) {
            style = style.bg(theme.selection).add_modifier(Modifier::UNDERLINED | Modifier::BOLD);
        }
        column = next;
        match spans.last_mut() {
            Some(last) if last.style == style => last.content.to_mut().push_str(symbol),
            _ => spans.push(Span::styled(symbol.to_string(), style)),
        }
    }
    spans
}

/// Where a remark is in its file.
fn lines_of(remark: &Remark) -> String {
    let place = &remark.place;
    let removed = if place.side == Side::Old { "removed " } else { "" };
    match place.end_line > place.line {
        true => format!("{removed}lines {} to {}", place.line, place.end_line),
        false => format!("{removed}line {}", place.line),
    }
}

/// A remark: how bad it is, whether it is posted, its words, and what goes with them. A line at the
/// left keeps it apart from the code.
fn remark_lines(theme: &Theme, open: &ReviewPage, at: usize, width: usize) -> Vec<Vec<Span<'static>>> {
    let review = open.page.review();
    let Some(remark) = review.remarks.get(at) else { return Vec::new() };
    let (text, dim) = (Style::default().fg(theme.text), Style::default().fg(theme.dim));
    let severity = Style::default().fg(theme.severity(&remark.severity));
    let strong = |style: Style| style.add_modifier(Modifier::BOLD);
    // The line stands under the code where there is room for it.
    let indent = if width >= 60 { 4 } else { 1 };
    let room = width.saturating_sub(indent + 2).clamp(1, PROSE);

    let mut head = Vec::new();
    match (remark.posted, review.cannot_post()) {
        (true, _) => head.push(Span::styled("posted  ", strong(Style::default().fg(theme.ok)))),
        (false, None) if remark.chosen => head.push(Span::styled("[x] ", strong(Style::default().fg(theme.accent)))),
        (false, None) => head.push(Span::styled("[ ] ", dim)),
        (false, Some(_)) => {}
    }
    head.push(Span::styled(format!("{:?}", remark.severity), strong(severity)));
    let own = if remark.by == By::You { "  yours" } else { "" };
    head.push(Span::styled(format!("  {}{own}", lines_of(remark)), dim));
    let mut out = vec![head];

    let code_rows = |out: &mut Vec<Vec<Span<'static>>>, line: String, sign: &'static str, marked: &[(usize, usize)]| {
        let line = shortened(line);
        let paints = highlight(&remark.place.file, &[&line]).pop().unwrap_or_default();
        for (i, piece) in pieces(&line, room.saturating_sub(2).max(1)).into_iter().enumerate() {
            let mut spans = vec![Span::styled(if i == 0 { sign } else { "  " }, Style::default().fg(theme.ok))];
            spans.extend(code_spans(theme, &line, piece, &paints, marked));
            out.push(spans);
        }
    };
    for (line, marked) in open.page.code(at) {
        code_rows(&mut out, line, "  ", marked.as_slice());
    }
    let prose = |out: &mut Vec<Vec<Span<'static>>>, words: &str, style: Style| {
        let words = visible(&words.replace("\r\n", "\n").replace(['\r', '\t'], " "));
        out.extend(words.split('\n').flat_map(|l| wrap_line(l, room)).map(|l| vec![Span::styled(l, style)]));
    };
    prose(&mut out, &remark.words, text);
    if !remark.also.is_empty() {
        let places: Vec<String> = remark.also.iter().map(|p| one_line(&p.words())).collect();
        prose(&mut out, &format!("Also at {}.", places.join(", ")), dim);
    }
    if let Some(suggestion) = &remark.suggestion {
        prose(&mut out, "Suggested instead:", dim);
        for line in suggestion.lines() {
            code_rows(&mut out, visible(&line.replace('\t', "    ")), "+ ", &[]);
        }
    }
    for spans in &mut out {
        spans.insert(0, Span::styled(format!("{:indent$}\u{2502} ", ""), severity));
    }
    out
}

#[cfg(test)]
mod tests;
