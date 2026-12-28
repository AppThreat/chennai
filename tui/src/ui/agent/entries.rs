//! The lines of one entry of the transcript. Every line is made for the width of the panel, with
//! a gutter of two columns at the left and one free column at the right.

use super::super::draw::{cut, filled, width_of};
use super::super::markdown::{flush_table_buf, is_table_line, markdown_line};
use super::{SPINNER_FRAMES, wrap_line};
use crate::agent::markdown::visible;
use crate::app::{AgentEntry, tool_label};
use crate::highlight;
use crate::ui::code;
use crate::ui::theme::Theme;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

const GUTTER: &str = "  ";

/// Prose is hard to read in longer lines than this, so a wide panel leaves the rest free.
const MEASURE: usize = 110;

/// The columns for text in a panel of `width` columns.
fn text_width(width: usize) -> usize {
    width.saturating_sub(GUTTER.len() + 1).clamp(1, MEASURE)
}

/// The lines of one entry, with the empty line after it. A tool call that is followed by another
/// one has no empty line.
pub(super) fn entry_lines(
    entry: &AgentEntry,
    theme: &Theme,
    width: usize,
    thinking_expanded: bool,
    spinner: usize,
    before_tool: bool,
) -> Vec<Line<'static>> {
    let mut lines: Vec<Line> = Vec::new();
    let room = text_width(width);
    let dim = Style::default().fg(theme.dim);
    match entry {
        AgentEntry::UserQuery(text) => question(&mut lines, &visible(text), theme, width),
        AgentEntry::Text(text) => markdown_lines(&mut lines, &visible(text), theme, width),
        AgentEntry::Thinking(text) => {
            let faint = Style::default().fg(theme.faint);
            if thinking_expanded {
                for line in visible(text).split('\n') {
                    for wrapped in wrap_line(line, room.saturating_sub(2)) {
                        lines.push(gutter(vec![Span::styled("\u{2234} ", faint), Span::styled(wrapped, dim)]));
                    }
                }
            } else {
                // Only the start of the text is read, however long it is.
                let end = text.char_indices().nth(1000).map_or(text.len(), |(at, _)| at);
                let start = visible(&text[..end]).replace('\n', " ");
                let mut preview = cut(&start, room.saturating_sub(2));
                if end < text.len() && !preview.ends_with('\u{2026}') {
                    preview = cut(&format!("{preview}\u{2026}"), room.saturating_sub(2));
                }
                lines.push(gutter(vec![Span::styled("\u{2234} ", faint), Span::styled(preview, dim)]));
            }
        }
        AgentEntry::ToolCall { name, input, result, is_error, .. } => {
            let (mark, color) = match result {
                None => (SPINNER_FRAMES[spinner], theme.accent),
                Some(_) if *is_error => ("\u{2717}", theme.critical),
                Some(_) => ("\u{2713}", theme.ok),
            };
            let label = cut(&visible(tool_label(name)), room.saturating_sub(2));
            let mut left = room.saturating_sub(2 + width_of(&label));
            let mut spans = vec![Span::styled(format!("{mark} "), Style::default().fg(color)), Span::styled(label, dim)];
            let mut more = |text: String, style: Style, spans: &mut Vec<Span<'static>>| {
                if left > 4 && !text.is_empty() {
                    let text = cut(&text, left - 2);
                    left = left.saturating_sub(2 + width_of(&text));
                    spans.push(Span::raw("  "));
                    spans.push(Span::styled(text, style));
                }
            };
            more(arguments(input), Style::default().fg(theme.faint), &mut spans);
            if let Some(result) = result.as_deref().filter(|_| *is_error) {
                let why = result.lines().next().unwrap_or_default();
                let why: String = why.chars().take(300).collect();
                more(visible(&why).to_string(), Style::default().fg(theme.critical), &mut spans);
            }
            lines.push(gutter(spans));
        }
        AgentEntry::Error(msg) => {
            let style = Style::default().fg(theme.critical);
            for (i, wrapped) in visible(msg).split('\n').flat_map(|l| wrap_line(l, room.saturating_sub(2))).enumerate() {
                let mark = if i == 0 { "\u{2717} " } else { "  " };
                lines.push(gutter(vec![Span::styled(mark, style), Span::styled(wrapped, style)]));
            }
        }
        AgentEntry::StopReason(reason) if reason == "cancelled" => {
            lines.push(gutter(vec![Span::styled("cancelled", dim)]));
        }
        AgentEntry::Usage { .. } | AgentEntry::StopReason(_) => {}
        AgentEntry::Done => {
            lines.push(gutter(vec![
                Span::styled("\u{2713} ", Style::default().fg(theme.ok)),
                Span::styled("done", dim),
            ]));
        }
    }
    // An empty line after each entry that is shown, for spacing, and no more than one.
    while lines.last().is_some_and(|l| l.width() == 0) {
        lines.pop();
    }
    let together = before_tool && matches!(entry, AgentEntry::ToolCall { .. });
    if !lines.is_empty() && !together {
        lines.push(Line::default());
    }
    lines
}

fn gutter(mut spans: Vec<Span<'static>>) -> Line<'static> {
    spans.insert(0, Span::raw(GUTTER));
    Line::from(spans)
}

/// The question in a block of its own over the whole width, with a bar in the accent.
fn question(lines: &mut Vec<Line<'static>>, text: &str, theme: &Theme, width: usize) {
    let style = Style::default().fg(theme.text).bg(theme.surface).add_modifier(Modifier::BOLD);
    let bar = Some(Style::default().fg(theme.accent));
    for raw in text.split('\n') {
        for wrapped in wrap_line(raw, text_width(width)) {
            lines.push(filled(vec![Span::raw(" "), Span::raw(wrapped)], width, style, bar));
        }
    }
}

/// What a tool was called with, on one line: the value alone where there is one, else each name
/// with its value.
fn arguments(input: &serde_json::Value) -> String {
    let Some(object) = input.as_object() else { return String::new() };
    // No more is read than a line can show.
    let word = |value: &serde_json::Value| -> String {
        let word = match value.as_str() {
            Some(text) => text.chars().take(200).collect(),
            None => value.to_string().chars().take(200).collect::<String>(),
        };
        visible(&word).replace('\n', " ")
    };
    match object.len() {
        1 => object.values().map(word).collect(),
        _ => object.iter().take(6).map(|(name, value)| format!("{name}={}", word(value))).collect::<Vec<_>>().join(" "),
    }
}

/// The lines of a text of the model: Markdown, with its code highlighted.
pub(super) fn markdown_lines(lines: &mut Vec<Line<'static>>, text: &str, theme: &Theme, width: usize) {
    let room = text_width(width);
    // The language and the lines of the code block that is open.
    let mut block: Option<(String, Vec<&str>)> = None;
    let mut table_buf: Vec<&str> = Vec::new();
    let table = |lines: &mut Vec<Line<'static>>, buf: &mut Vec<&str>| {
        let from = lines.len();
        flush_table_buf(lines, buf, theme, room);
        for line in &mut lines[from..] {
            line.spans.insert(0, Span::raw(GUTTER));
        }
    };
    for line in text.split('\n') {
        if let Some(lang) = line.trim_start().strip_prefix("```") {
            table(lines, &mut table_buf);
            let lang = lang.trim();
            match block.take() {
                Some((language, code)) => {
                    code_lines(lines, &language, &code, theme, width);
                    lines.push(code_row(vec![], theme, room));
                }
                None => {
                    block = Some((lang.to_string(), Vec::new()));
                    let label = Span::styled(cut(lang, room.saturating_sub(2)), Style::default().fg(theme.faint));
                    lines.push(code_row(vec![label], theme, room));
                }
            }
        } else if let Some((_, code)) = &mut block {
            code.push(line);
        } else if is_table_line(line) {
            table_buf.push(line);
        } else {
            table(lines, &mut table_buf);
            let heading = line.trim_start().starts_with('#');
            if heading && lines.last().is_some_and(|l| l.width() > 0) {
                lines.push(Line::default());
            }
            for mut made in markdown_line(line, theme, room) {
                if made.width() > 0 {
                    made.spans.insert(0, Span::raw(GUTTER));
                }
                lines.push(made);
            }
        }
    }
    table(lines, &mut table_buf);
    // A block that is still being streamed.
    if let Some((language, code)) = block {
        code_lines(lines, &language, &code, theme, width);
    }
}

/// A row of a code block: on the surface over the whole width of the text, or behind a bar where
/// the surface has no color of its own.
fn code_row(spans: Vec<Span<'static>>, theme: &Theme, room: usize) -> Line<'static> {
    let mut row = vec![Span::raw(GUTTER)];
    if theme.surface == Color::Reset {
        row.push(Span::styled("\u{2502} ", Style::default().fg(theme.line)));
        row.extend(spans);
    } else {
        let back = Style::default().bg(theme.surface);
        row.push(Span::styled(" ", back));
        let used: usize = 1 + spans.iter().map(Span::width).sum::<usize>();
        row.extend(spans.into_iter().map(|s| {
            let style = s.style.bg(theme.surface);
            s.style(style)
        }));
        row.push(Span::styled(" ".repeat(room.saturating_sub(used)), back));
    }
    Line::from(row)
}

/// The lines of a code block, wrapped, with the marks of its language.
fn code_lines(lines: &mut Vec<Line<'static>>, language: &str, code: &[&str], theme: &Theme, width: usize) {
    let extension = match language.to_ascii_lowercase().as_str() {
        "python" => "py",
        "javascript" => "js",
        "typescript" => "ts",
        "rust" => "rs",
        "kotlin" => "kt",
        "csharp" | "c#" => "cs",
        "c++" => "cpp",
        "ruby" => "rb",
        "golang" => "go",
        _ => language,
    }
    .to_ascii_lowercase();
    let code: Vec<String> = code.iter().map(|line| line.replace('\t', "    ")).collect();
    let code: Vec<&str> = code.iter().map(String::as_str).collect();
    let marks = highlight::highlight(&format!("block.{extension}"), &code);
    let room = text_width(width);
    for (line, marks) in code.iter().zip(&marks) {
        let mut from = 0;
        for wrapped in wrap_line(line, room.saturating_sub(2)) {
            let start = line[from..].find(&wrapped).map_or(from, |at| from + at);
            from = (start + wrapped.len()).min(line.len());
            lines.push(code_row(code::spans(&line[..from], marks, start, theme), theme, room));
        }
    }
}
