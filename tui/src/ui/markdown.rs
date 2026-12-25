//! The Markdown of an answer, one line at a time.

use super::theme::Theme;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

/// Render one non-code markdown line: headings, bullet lists, numbered lists,
/// blockquotes, horizontal rules, and inline `**bold**` / `` `code` `` spans.
/// Produces exactly one [`Line`].
pub(super) fn render_markdown_line<'a>(line: &str, theme: &Theme) -> Line<'a> {
    let trimmed = line.trim_start();
    let indent_len = line.len() - trimmed.len();
    let indent = &line[..indent_len];

    // Headings
    let heading = |text: &str, level: u8| -> Line<'a> {
        let marker = match level { 1 => "▌ ", 2 => "▌ ", _ => "· " };
        Line::from(vec![
            Span::styled(marker.to_string(), Style::default().fg(theme.accent)),
            Span::styled(
                text.to_string(),
                Style::default().fg(theme.header).add_modifier(Modifier::BOLD),
            ),
        ])
    };
    if let Some(h) = trimmed.strip_prefix("### ") { return heading(h, 3); }
    if let Some(h) = trimmed.strip_prefix("## ") { return heading(h, 2); }
    if let Some(h) = trimmed.strip_prefix("# ") { return heading(h, 1); }

    // Horizontal rules: ---, ***, ___
    if trimmed.chars().all(|c| c == '-' || c == '*' || c == '_') && trimmed.len() >= 3 {
        return Line::from(Span::styled(
            "─".repeat(line.len()),
            Style::default().fg(theme.muted),
        ));
    }

    // Blockquotes: > text
    if let Some(rest) = trimmed.strip_prefix("> ") {
        let mut spans = vec![Span::styled(
            format!("{indent}▏"),
            Style::default().fg(theme.muted),
        )];
        spans.extend(inline_spans(rest, Style::default().fg(theme.muted), theme));
        return Line::from(spans);
    }

    // Bullet lists: - or *
    if let Some(rest) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
        let mut spans = vec![Span::styled(
            format!("{indent}• "),
            Style::default().fg(theme.accent),
        )];
        spans.extend(inline_spans(rest, Style::default().fg(theme.fg), theme));
        return Line::from(spans);
    }

    // Numbered lists: 1. 2. etc.
    let digit_len = trimmed.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(0);
    if digit_len > 0 && trimmed[digit_len..].starts_with(". ") {
        let num = &trimmed[..digit_len];
        let rest = &trimmed[digit_len + 2..];
        let mut spans = vec![Span::styled(
            format!("{indent}{num}. "),
            Style::default().fg(theme.accent),
        )];
        spans.extend(inline_spans(rest, Style::default().fg(theme.fg), theme));
        return Line::from(spans);
    }

    Line::from(inline_spans(line, Style::default().fg(theme.fg), theme))
}

// ---------------------------------------------------------------------------
// Markdown table helpers
// ---------------------------------------------------------------------------

/// Return true when `line` looks like a markdown table row.
pub(super) fn is_table_line(line: &str) -> bool {
    let t = line.trim();
    t.starts_with('|') && t.bytes().filter(|&b| b == b'|').count() >= 2
}

/// Flush any buffered table lines and render them as a formatted table.
pub(super) fn flush_table_buf<'a>(lines: &mut Vec<Line<'a>>, buf: &mut Vec<&str>, theme: &Theme) {
    if buf.is_empty() {
        return;
    }
    let raw: Vec<&str> = std::mem::take(buf);
    let rows: Vec<Vec<String>> = raw
        .iter()
        .map(|line| {
            let line = line.trim();
            let line = line.strip_prefix('|').unwrap_or(line);
            line.strip_suffix('|').unwrap_or(line)
                .split('|')
                .map(|s| s.trim().to_string())
                .collect()
        })
        .collect();
    lines.extend(render_table_rows(&rows, theme));
}

/// True when every cell in this parsed row is a separator (---, :---, etc.).
pub(super) fn is_separator_row(cells: &[String]) -> bool {
    !cells.is_empty() && cells.iter().all(|c| c.chars().all(|ch| ch == '-' || ch == ':' || ch == ' '))
}

/// Render a set of parsed markdown table rows as styled [`Line`]s.
pub(super) fn render_table_rows<'a>(rows: &[Vec<String>], theme: &Theme) -> Vec<Line<'a>> {
    if rows.is_empty() {
        return Vec::new();
    }

    // Separate header + body from separator rows.
    let data_rows: Vec<&[String]> = rows.iter()
        .filter(|r| !is_separator_row(r))
        .map(|r| r.as_slice())
        .collect();
    if data_rows.is_empty() {
        return Vec::new();
    }

    let col_count = data_rows.iter().map(|r| r.len()).max().unwrap_or(0);
    if col_count == 0 {
        return Vec::new();
    }

    let mut widths = vec![0usize; col_count];
    for row in &data_rows {
        for (i, cell) in row.iter().enumerate() {
            if i < col_count {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }

    let sep = Style::default().fg(theme.muted);
    let head = Style::default().fg(theme.header).add_modifier(Modifier::BOLD);
    let cell = Style::default().fg(theme.fg);
    let has_sep = rows.iter().any(|r| is_separator_row(r));

    let mut out = Vec::new();
    for (idx, row) in rows.iter().enumerate() {
        if is_separator_row(row) {
            // Every column is as wide as its cells and the space on both sides of them.
            let rule: Vec<String> = widths.iter().map(|w| "─".repeat(w + 2)).collect();
            out.push(Line::styled(format!("├{}┤", rule.join("┼")), sep));
        } else {
            let is_header = idx == 0 && has_sep && rows.len() > 1;
            let st = if is_header { head } else { cell };
            let mut spans = vec![Span::styled("│ ", sep)];
            for (i, w) in widths.iter().enumerate() {
                if i > 0 {
                    spans.push(Span::styled(" │ ", sep));
                }
                let c = row.get(i).map(String::as_str).unwrap_or("");
                let pad = w.saturating_sub(c.chars().count());
                spans.push(Span::styled(format!("{c}{:pad$}", "", pad = pad), st));
            }
            spans.push(Span::styled(" │", sep));
            out.push(Line::from(spans));
        }
    }
    out
}

/// Split a line into styled spans, honouring `**bold**`, `` `code` ``, and
/// `[links](url)`. (Markers are ASCII, so byte-offset slicing stays on char
/// boundaries.)
pub(super) fn inline_spans<'a>(text: &str, base: Style, theme: &Theme) -> Vec<Span<'a>> {
    let code_style = Style::default().fg(theme.code).bg(theme.muted_selection_bg);
    let link_style = Style::default().fg(theme.link);
    let bold = base.add_modifier(Modifier::BOLD);
    let mut spans: Vec<Span> = Vec::new();
    let mut buf = String::new();
    let mut i = 0;
    while i < text.len() {
        // `code`
        if text.as_bytes()[i] == b'`'
            && let Some(end) = text[i + 1..].find('`') {
                if !buf.is_empty() {
                    spans.push(Span::styled(std::mem::take(&mut buf), base));
                }
                spans.push(Span::styled(text[i + 1..i + 1 + end].to_string(), code_style));
                i = i + 1 + end + 1;
                continue;
            }
        // **bold**
        if text[i..].starts_with("**")
            && let Some(end) = text[i + 2..].find("**") {
                if !buf.is_empty() {
                    spans.push(Span::styled(std::mem::take(&mut buf), base));
                }
                spans.push(Span::styled(text[i + 2..i + 2 + end].to_string(), bold));
                i = i + 2 + end + 2;
                continue;
            }
        // [text](url)
        if text.as_bytes()[i] == b'['
            && let Some(bracket_end) = text[i + 1..].find(']')
            && text[i + 1 + bracket_end..].starts_with("](")
            && let Some(paren_end) = text[i + 1 + bracket_end + 2..].find(')') {
                if !buf.is_empty() {
                    spans.push(Span::styled(std::mem::take(&mut buf), base));
                }
                let link_text = &text[i + 1..i + 1 + bracket_end];
                spans.push(Span::styled(link_text.to_string(), link_style.add_modifier(Modifier::UNDERLINED)));
                i = i + 1 + bracket_end + 2 + paren_end + 1;
                continue;
            }
        let ch_len = text[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        buf.push_str(&text[i..i + ch_len]);
        i += ch_len;
    }
    if !buf.is_empty() {
        spans.push(Span::styled(buf, base));
    }
    if spans.is_empty() {
        spans.push(Span::styled(String::new(), base));
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_has_its_columns_and_no_more() {
        let mut lines = Vec::new();
        let mut table = vec!["| File | Line |", "|---|---|", "| é.java | 67 |"];
        flush_table_buf(&mut lines, &mut table, &Theme::dark());
        let text: Vec<String> = lines.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect()).collect();
        assert_eq!(text, ["│ File   │ Line │", "├────────┼──────┤", "│ é.java │ 67   │"]);
    }
}
