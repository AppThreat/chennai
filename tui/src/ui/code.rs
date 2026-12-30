//! A line of source code with its strings, comments, numbers and keywords told apart.

use super::draw;
use super::theme::Theme;
use crate::highlight::{Kind, Mark};
use crate::marks::Role;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

pub fn style_of(kind: Kind, theme: &Theme) -> Style {
    match kind {
        Kind::Keyword => Style::default().fg(theme.keyword).add_modifier(Modifier::BOLD),
        Kind::String => Style::default().fg(theme.string),
        Kind::Number => Style::default().fg(theme.number),
        Kind::Comment => Style::default().fg(theme.faint).add_modifier(Modifier::ITALIC),
    }
}

/// The spans of `line` from the byte `skip` on. `marks` are those of the whole line.
pub fn spans(line: &str, marks: &[Mark], skip: usize, theme: &Theme) -> Vec<Span<'static>> {
    let plain = Style::default().fg(theme.text);
    let mut at = skip.min(line.len());
    // A cut through a character leaves the line as it is.
    if !line.is_char_boundary(at) {
        at = 0;
    }
    let mut spans = Vec::new();
    for mark in marks {
        let (start, end) = (mark.start.max(at), mark.end.min(line.len()));
        if start >= end || !line.is_char_boundary(start) || !line.is_char_boundary(end) {
            continue;
        }
        if start > at {
            spans.push(Span::styled(line[at..start].to_string(), plain));
        }
        spans.push(Span::styled(line[start..end].to_string(), style_of(mark.kind, theme)));
        at = end;
    }
    if at < line.len() {
        spans.push(Span::styled(line[at..].to_string(), plain));
    }
    spans
}

/// A row of source code with its number. The line that is looked at has a `bar` at its left and
/// is filled over `width` columns.
pub fn numbered(
    theme: &Theme,
    number: usize,
    digits: usize,
    code: Vec<Span<'static>>,
    width: usize,
    bar: Option<Style>,
) -> Line<'static> {
    row(theme, None, number, digits, code, width, bar)
}

/// [`numbered`] for the code around a path, with a column before the number for the mark of the
/// step that is on the line.
pub fn on_path(
    theme: &Theme,
    mark: Span<'static>,
    number: usize,
    digits: usize,
    code: Vec<Span<'static>>,
    width: usize,
    bar: Option<Style>,
) -> Line<'static> {
    row(theme, Some(mark), number, digits, code, width, bar)
}

/// The mark of the steps that are on one line: that of the one that matters most, or a space.
pub fn mark_of(theme: &Theme, roles: impl Iterator<Item = Role>, sink: Color) -> Span<'static> {
    match roles.max().unwrap_or_default() {
        Role::Other => Span::raw(" "),
        role => draw::role_mark(theme, role, sink),
    }
}

fn row(
    theme: &Theme,
    mark: Option<Span<'static>>,
    number: usize,
    digits: usize,
    code: Vec<Span<'static>>,
    width: usize,
    bar: Option<Style>,
) -> Line<'static> {
    let (style, number_style) = match bar {
        Some(_) => (theme.chosen_line(), Style::default().fg(theme.text).add_modifier(Modifier::BOLD)),
        None => (Style::default(), Style::default().fg(theme.faint)),
    };
    let mut spans: Vec<Span> = mark.into_iter().collect();
    spans.push(Span::styled(format!("{number:digits$} "), number_style));
    spans.extend(code);
    draw::filled(spans, width, style, bar)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::highlight::highlight;

    #[test]
    fn a_line_is_cut_at_the_start_and_keeps_all_its_text() {
        let line = "    return \"a\"; // b";
        let marks = &highlight("A.java", &[line])[0];
        for skip in [0, 4, 8, 14, 100] {
            let text: String = spans(line, marks, skip, &Theme::dark()).iter().map(|s| s.content.as_ref()).collect();
            assert_eq!(text, &line[skip.min(line.len())..]);
        }
        let shown = spans(line, marks, 4, &Theme::dark());
        assert_eq!(shown[0].content, "return");
        assert!(shown[0].style.add_modifier.contains(Modifier::BOLD));
    }
}
