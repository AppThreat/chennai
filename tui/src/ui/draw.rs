//! The pieces that the screens are drawn with: panels, chips, rows that are filled over their
//! whole width, text that is cut to its columns, and what is shown where there is nothing to list.
//!
//! Widths are counted in the columns of the terminal, so that wide characters keep the columns
//! straight.

use super::agent::SPINNER_FRAMES;
use super::theme::Theme;
use crate::agent::finding::Severity;
use crate::findings::severity_mark;
use crate::marks::Role;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::merge::MergeStrategy;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};
use unicode_segmentation::UnicodeSegmentation;

/// The columns that `text` takes.
pub fn width_of(text: &str) -> usize {
    Span::raw(text).width()
}

/// The graphemes of `text` that fit into `max` columns, one after the other. A character can change
/// the width of the one before it, so characters cannot be counted one by one.
fn fitting<'a>(graphemes: impl Iterator<Item = &'a str>, max: usize) -> Vec<&'a str> {
    let mut left = max;
    let fits = |symbol: &&str| {
        let width = width_of(symbol);
        let fits = width <= left;
        left = left.saturating_sub(width);
        fits
    };
    graphemes.take_while(fits).collect()
}

/// The start of `text` in at most `max` columns, with an ellipsis where it is cut.
pub fn cut(text: &str, max: usize) -> String {
    if width_of(text) <= max {
        return text.to_string();
    }
    fitting(text.graphemes(true), max.saturating_sub(1)).concat() + "\u{2026}"
}

/// The end of `text` in at most `max` columns, with an ellipsis where it is cut.
pub fn cut_start(text: &str, max: usize) -> String {
    if width_of(text) <= max {
        return text.to_string();
    }
    let mut end = fitting(text.graphemes(true).rev(), max.saturating_sub(1));
    end.push("\u{2026}");
    end.reverse();
    end.concat()
}

/// The file and line of the code that is shown, in at most `room` columns. `line` has its colon.
pub fn breadcrumb(theme: &Theme, file: &str, line: &str, room: usize) -> Line<'static> {
    let path = fit_path(&crate::views::one_line(file), room.saturating_sub(line.len() + 2).max(8));
    let (folder, name) = split_path(&path);
    Line::from(vec![
        Span::raw(" "),
        Span::styled(folder.to_string(), Style::default().fg(theme.dim)),
        Span::styled(name.to_string(), Style::default().fg(theme.text).add_modifier(Modifier::BOLD)),
        Span::styled(format!("{line} "), Style::default().fg(theme.dim)),
    ])
}

/// The folder of a path, with its separator, and the name of its file.
pub fn split_path(path: &str) -> (&str, &str) {
    let at = path.rfind(['/', '\\']).map_or(0, |at| at + 1);
    path.split_at(at)
}

/// A path in at most `max` columns. The first folder and the name of the file are kept as long as
/// there is room for them, as in `src/…/app.py`, and then the end of the path.
pub fn fit_path(path: &str, max: usize) -> String {
    if width_of(path) <= max {
        return path.to_string();
    }
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() > 2 {
        let first = parts[0];
        for kept in (1..parts.len() - 1).rev() {
            let short = format!("{first}/\u{2026}/{}", parts[parts.len() - kept..].join("/"));
            if width_of(&short) <= max {
                return short;
            }
        }
    }
    cut_start(path, max)
}

/// The columns that `spans` take.
pub fn spans_width(spans: &[Span]) -> usize {
    spans.iter().map(Span::width).sum()
}

/// `left` and `right` at both ends of a line of `width` columns.
pub fn apart(mut left: Vec<Span<'static>>, right: Vec<Span<'static>>, width: usize) -> Vec<Span<'static>> {
    let gap = width.saturating_sub(spans_width(&left) + spans_width(&right));
    left.push(Span::raw(" ".repeat(gap)));
    left.extend(right);
    left
}

/// A row of `width` columns that is filled to its end with `style`, with a bar of `bar` in the
/// first column where there is one.
pub fn filled(spans: Vec<Span<'static>>, width: usize, style: Style, bar: Option<Style>) -> Line<'static> {
    let mut row = Vec::with_capacity(spans.len() + 2);
    row.push(match bar {
        Some(bar) => Span::styled("\u{258c}", bar),
        None => Span::raw(" "),
    });
    row.extend(spans);
    let rest = width.saturating_sub(spans_width(&row));
    row.push(Span::raw(" ".repeat(rest)));
    Line::from(row).style(style)
}

/// A row of a list. Its first column is that of the bar of the chosen row, so `spans` have one
/// column less than `width`.
pub fn row(theme: &Theme, spans: Vec<Span<'static>>, width: usize, selected: bool, focused: bool) -> Line<'static> {
    if !selected {
        return filled(spans, width, theme.row(false, focused), None);
    }
    let spans = match theme.sixteen {
        // Faint text cannot be read on the colors of 16.
        true => spans
            .into_iter()
            .map(|s| match s.style.bg {
                Some(_) => s,
                None => Span::styled(s.content, s.style.fg(theme.text)),
            })
            .collect(),
        false => spans,
    };
    let bar = Style::default().fg(if focused { theme.accent } else { theme.dim });
    filled(spans, width, theme.row(true, focused), Some(bar))
}

/// The severity of a finding as a filled chip of four columns.
pub fn badge(theme: &Theme, severity: &Severity) -> Span<'static> {
    let style = match (theme.mono, severity) {
        (false, _) => Style::default().bg(theme.severity(severity)).fg(theme.ink).add_modifier(Modifier::BOLD),
        (true, Severity::Critical | Severity::High) => {
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        }
        (true, Severity::Medium) => Style::default().add_modifier(Modifier::BOLD),
        (true, Severity::Low | Severity::Info) => Style::default(),
    };
    Span::styled(severity_mark(severity), style)
}

/// A word on a chip, for a state such as "audit".
pub fn chip(theme: &Theme, word: &str) -> Span<'static> {
    Span::styled(format!(" {word} "), Style::default().bg(theme.raised).fg(theme.dim))
}

/// A word on a chip filled with the accent.
pub fn accent_chip(theme: &Theme, word: &str) -> Span<'static> {
    let style = match theme.mono {
        true => Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD),
        false => Style::default().bg(theme.accent).fg(theme.ink).add_modifier(Modifier::BOLD),
    };
    Span::styled(format!(" {word} "), style)
}

/// One key on its chip.
pub fn key_chip(theme: &Theme, name: &str) -> Span<'static> {
    let style = Style::default().bg(theme.raised).fg(theme.text).add_modifier(Modifier::BOLD);
    Span::styled(format!(" {name} "), style)
}

/// Keys as chips, each with what it does.
pub fn keys(theme: &Theme, keys: &[(&str, &str)]) -> Vec<Span<'static>> {
    let what = Style::default().fg(theme.dim);
    let mut spans = Vec::new();
    for (i, (name, does)) in keys.iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw("  "));
        }
        spans.push(key_chip(theme, name));
        spans.push(Span::styled(format!(" {does}"), what));
    }
    spans
}

/// The frame of the spinner for work that runs.
pub fn spinner(tick: usize) -> &'static str {
    SPINNER_FRAMES[tick % SPINNER_FRAMES.len()]
}

/// The mark of a place on a path with its color, in bold where the role has a word. `sink` is the color of a
/// sink, which is that of the severity in a finding. The line between two places is [`STEM`].
pub fn role_mark(theme: &Theme, role: Role, sink: Color) -> Span<'static> {
    let bold = Style::default().add_modifier(Modifier::BOLD);
    let style = match role {
        Role::Source => bold.fg(theme.accent),
        Role::Sink => bold.fg(sink),
        Role::Check => bold.fg(theme.ok),
        Role::Other => Style::default().fg(theme.dim),
    };
    Span::styled(role.glyph(), style)
}

/// The line of a path from one place to the next.
pub const STEM: &str = "\u{2502}";

/// One place of a path, in the parts that [`stop_lines`] puts in order.
pub struct Stop {
    /// The mark of the place with the space after it.
    pub mark: Span<'static>,
    /// The column of the role, which only the tall form shows.
    pub role: Option<Span<'static>>,
    /// Where the place is, padded to its column.
    pub at: Vec<Span<'static>>,
    /// What else is said about the place.
    pub beside: Vec<Span<'static>>,
    pub code: Vec<Span<'static>>,
    /// Whether the line of the path goes on to the next place.
    pub stem: bool,
}

/// The rows of a place on a path. The tall form has where it is on one row and its code on the
/// next, the other form has one row.
pub fn stop_lines(
    theme: &Theme,
    stop: Stop,
    tall: bool,
    width: usize,
    selected: bool,
    focused: bool,
) -> Vec<Line<'static>> {
    let mut first = vec![stop.mark];
    if tall {
        first.extend(stop.role);
        first.extend(stop.at);
        first.push(Span::raw("  "));
        first.extend(stop.beside);
        let stem = if stop.stem { STEM } else { " " };
        let mut second = vec![Span::styled(format!("{stem} "), Style::default().fg(theme.faint))];
        second.extend(stop.code);
        return vec![row(theme, first, width, selected, focused), row(theme, second, width, selected, focused)];
    }
    first.extend(stop.at);
    first.push(Span::raw("  "));
    if spans_width(&stop.code) > 0 && !stop.beside.is_empty() {
        first.extend(stop.code);
        first.push(Span::raw("  "));
    } else {
        first.extend(stop.code);
    }
    first.extend(stop.beside);
    vec![row(theme, first, width, selected, focused)]
}

/// A panel to frame: where it is, its title, what else there is to say at the right of the title,
/// and whether it has the focus.
pub struct Framed {
    pub area: Rect,
    pub title: Line<'static>,
    pub note: Line<'static>,
    pub focused: bool,
}

impl Framed {
    pub fn new(area: Rect, title: impl Into<Line<'static>>, focused: bool) -> Self {
        Framed { area, title: title.into(), note: Line::default(), focused }
    }

    pub fn note(mut self, note: impl Into<Line<'static>>) -> Self {
        self.note = note.into();
        self
    }

    /// The part inside the border.
    pub fn inner(&self) -> Rect {
        Block::default().borders(Borders::ALL).inner(self.area)
    }
}

/// The border of a panel: rounded, in the accent for the one with the focus, and thick as well
/// where there are no colors.
pub fn border(theme: &Theme, focused: bool) -> Block<'static> {
    let color = if focused { theme.accent } else { theme.line };
    let kind = if focused && theme.mono { BorderType::Thick } else { BorderType::Rounded };
    Block::default()
        .borders(Borders::ALL)
        .border_type(kind)
        .border_style(Style::default().fg(color))
        .merge_borders(MergeStrategy::Fuzzy)
}

/// The border and the fill of a box that lies over the rest, such as the palette.
pub fn popup(theme: &Theme) -> Block<'static> {
    border(theme, true).style(Style::default().bg(theme.surface).fg(theme.text))
}

/// Let what is drawn in `area` step back behind a box that is drawn over it: text turns faint and
/// loses its fills and weights. Without colors it is only dimmed.
pub fn recede(frame: &mut Frame, theme: &Theme, area: Rect) {
    let buffer = frame.buffer_mut();
    for at in area.intersection(buffer.area).positions() {
        let cell = &mut buffer[at];
        cell.modifier.remove(Modifier::BOLD | Modifier::REVERSED | Modifier::UNDERLINED);
        cell.modifier.insert(Modifier::DIM);
        if !theme.mono {
            cell.fg = if cell.fg == theme.line { theme.line } else { theme.faint };
            cell.bg = Color::Reset;
        }
    }
}

/// Give every cell that has the terminal's colors those of a theme that has a background of its
/// own. It is done last, over everything that was drawn.
pub fn paint(frame: &mut Frame, theme: &Theme) {
    if theme.background == Color::Reset {
        return;
    }
    let buffer = frame.buffer_mut();
    for cell in &mut buffer.content {
        if cell.bg == Color::Reset {
            cell.bg = theme.background;
        }
        if cell.fg == Color::Reset {
            cell.fg = theme.text;
        }
    }
}

/// The style of the title of a panel.
pub fn title_style(theme: &Theme, focused: bool) -> Style {
    match focused {
        true => Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
        false => Style::default().fg(theme.dim),
    }
}

/// Draw the borders and titles of panels that lie next to each other. Where their areas overlap
/// by one row or column they share that line. The panel with the focus is drawn last, so its
/// whole border is in the accent, and the titles are drawn after all borders.
pub fn frame_panels(frame: &mut Frame, theme: &Theme, panels: &[Framed]) {
    for focused in [false, true] {
        for panel in panels.iter().filter(|p| p.focused == focused) {
            frame.render_widget(border(theme, focused), panel.area);
        }
    }
    for panel in panels {
        let room = panel.area.width.saturating_sub(2) as usize;
        let title = panel.title.width().min(room);
        let top = Rect { x: panel.area.x + 1, y: panel.area.y, width: title as u16, height: 1 };
        frame.render_widget(panel.title.clone().style(title_style(theme, panel.focused)), top);
        let note = panel.note.width();
        if note > 0 && title + note < room {
            let at = Rect { x: panel.area.right() - 1 - note as u16, width: note as u16, ..top };
            frame.render_widget(panel.note.clone().style(Style::default().fg(theme.dim)), at);
        }
    }
}

/// What a panel shows where it has nothing to list: a short sentence, what to do, and the keys
/// for it, in the middle. A text that is too long for the panel starts at the top and scrolls by
/// `scroll` lines. Returns the first line that is shown, and how many there are.
pub fn empty_state(
    frame: &mut Frame,
    theme: &Theme,
    area: Rect,
    headline: &str,
    detail: &[String],
    shortcuts: &[(&str, &str)],
    scroll: usize,
) -> (usize, usize) {
    let dim = Style::default().fg(theme.dim);
    let detail = detail.iter().map(|l| Line::styled(l.clone(), dim)).collect();
    empty_state_of(frame, theme, area, headline, detail, shortcuts, scroll)
}

/// [`empty_state`] with lines that have styles of their own.
pub fn empty_state_of(
    frame: &mut Frame,
    theme: &Theme,
    area: Rect,
    headline: &str,
    detail: Vec<Line<'static>>,
    shortcuts: &[(&str, &str)],
    scroll: usize,
) -> (usize, usize) {
    empty_state_in(frame, theme, column(area), area, headline, detail, shortcuts, scroll)
}

/// [`empty_state_of`] in a column of `wide` columns, see [`column_of`].
#[allow(clippy::too_many_arguments)]
pub fn empty_state_in(
    frame: &mut Frame,
    theme: &Theme,
    wide: u16,
    area: Rect,
    headline: &str,
    detail: Vec<Line<'static>>,
    shortcuts: &[(&str, &str)],
    scroll: usize,
) -> (usize, usize) {
    let width = wide as usize;
    let bold = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    // Each line with whether it stands in the middle. The text stays in one column.
    let mut lines: Vec<(Line<'static>, bool)> =
        crate::views::wrap(headline, width).into_iter().map(|l| (Line::styled(l, bold), true)).collect();
    if !detail.is_empty() {
        lines.push((Line::default(), false));
        let short = detail.len() == 1;
        lines.extend(detail.into_iter().map(|l| (l, short)));
    }
    if !shortcuts.is_empty() {
        lines.push((Line::default(), false));
        lines.push((Line::from(keys(theme, shortcuts)), true));
    }
    let total = lines.len();
    let viewport = area.height as usize;
    let top = scroll.min(total.saturating_sub(viewport));
    let above = (viewport.saturating_sub(total) / 2) as u16;
    let left = area.x + (area.width - wide) / 2;
    for (i, (line, middle)) in lines.into_iter().skip(top).take(viewport).enumerate() {
        let at = Rect { x: left, y: area.y + above + i as u16, width: wide, height: 1 };
        let line = if middle { line.centered() } else { line };
        frame.render_widget(Paragraph::new(line), at);
    }
    (top, total)
}

/// The columns of the text of [`empty_state`] in `area`, for text that is wrapped before.
pub fn column(area: Rect) -> u16 {
    column_of(area, 76)
}

/// The columns of a text in `area` that is at most `most` columns wide.
pub fn column_of(area: Rect, most: u16) -> u16 {
    area.width.saturating_sub(4).clamp(1, most).min(area.width)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_cut_by_the_columns_it_takes() {
        assert_eq!(cut("abcdef", 4), "abc\u{2026}");
        assert_eq!(cut("\u{6f22}\u{5b57}\u{6f22}\u{5b57}", 6), "\u{6f22}\u{5b57}\u{2026}");
        assert_eq!(cut_start("\u{6f22}\u{5b57}\u{6f22}\u{5b57}.rs", 6), "\u{2026}\u{5b57}.rs");
        for max in 1..12 {
            assert!(width_of(&cut("a\u{6f22}b\u{5b57}c\u{6f22}", max)) <= max);
            assert!(width_of(&cut_start("a\u{6f22}b\u{5b57}c\u{6f22}", max)) <= max);
        }
    }

    #[test]
    fn a_long_path_keeps_its_first_folder_and_its_file_name() {
        let path = "dockerized_labs/sql_injection_lab/deeply/nested/app.py";
        assert_eq!(fit_path(path, 80), path);
        assert_eq!(fit_path(path, 40), "dockerized_labs/\u{2026}/deeply/nested/app.py");
        assert_eq!(fit_path(path, 26), "dockerized_labs/\u{2026}/app.py");
        assert_eq!(fit_path(path, 12), "\u{2026}sted/app.py");
    }

    #[test]
    fn a_chosen_row_fills_its_width() {
        let theme = Theme::dark();
        let line = row(&theme, vec![Span::raw("ab\u{6f22}")], 20, true, true);
        assert_eq!(line.width(), 20);
        assert_eq!(line.spans[0].content, "\u{258c}");
        assert_eq!(line.style.bg, Some(theme.selection));
    }
}
