//! The Markdown of an answer, one line at a time.

use super::agent::breaks;
use super::draw::{cut, width_of};
use super::theme::Theme;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

/// The lines of one line of Markdown that is not code: a heading, an item of a list, a quote, a
/// rule or plain text with inline `**bold**`, `` `code` `` and links. A line that is longer than
/// `width` columns goes on under its own text, and markers are never split from what they mark.
pub(super) fn markdown_line(line: &str, theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let trimmed = line.trim_start();
    // The indent of a nested item is kept, as far as there is room for it.
    let indent = " ".repeat(width_of(&line[..line.len() - trimmed.len()].replace('\t', "    ")).min(width / 3));
    let text = Style::default().fg(theme.text);
    let dim = Style::default().fg(theme.dim);
    let none = Span::raw("");

    // Headings are told by their weight, the lower ones by being dim as well.
    let marks = trimmed.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&marks)
        && let Some(heading) = trimmed[marks..].strip_prefix(' ')
    {
        let style = if marks < 3 { text } else { dim }.add_modifier(Modifier::BOLD);
        return wrapped(none.clone(), none, inline_spans(heading, style, theme), width);
    }

    // Horizontal rules: ---, ***, ___
    if trimmed.len() >= 3 && trimmed.chars().all(|c| c == '-' || c == '*' || c == '_') {
        return vec![Line::styled("\u{2500}".repeat(width), Style::default().fg(theme.line))];
    }

    // Quotes: > text
    if let Some(rest) = trimmed.strip_prefix("> ") {
        let bar = Span::styled(format!("{indent}\u{258f} "), Style::default().fg(theme.faint));
        return wrapped(bar.clone(), bar, inline_spans(rest, dim, theme), width);
    }

    // Lists: -, * or a number with a period.
    let item = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")).map(|rest| ("\u{2022} ".to_string(), rest));
    let item = item.or_else(|| {
        let digits = trimmed.bytes().position(|b| !b.is_ascii_digit()).filter(|&n| n > 0)?;
        let rest = trimmed[digits..].strip_prefix(". ")?;
        Some((format!("{}. ", &trimmed[..digits]), rest))
    });
    if let Some((marker, rest)) = item {
        let under = Span::raw(" ".repeat(indent.len() + width_of(&marker)));
        let marker = Span::styled(format!("{indent}{marker}"), dim);
        return wrapped(marker, under, inline_spans(rest, text, theme), width);
    }

    wrapped(none.clone(), none, inline_spans(line, text, theme), width)
}

/// `body` in rows of at most `width` columns, the first after `first` and the others after
/// `under`, which are as wide as each other.
fn wrapped(first: Span<'static>, under: Span<'static>, body: Vec<Span<'static>>, width: usize) -> Vec<Line<'static>> {
    let styled: Vec<(char, Style)> = body.iter().flat_map(|s| s.content.chars().map(|c| (c, s.style))).collect();
    let chars: Vec<char> = styled.iter().map(|&(c, _)| c).collect();
    let room = width.saturating_sub(first.width()).max(8);
    breaks(&chars, room)
        .into_iter()
        .enumerate()
        .map(|(i, (from, to))| {
            let mut spans: Vec<Span> = Vec::new();
            let lead = if i == 0 { &first } else { &under };
            if !lead.content.is_empty() {
                spans.push(lead.clone());
            }
            let mut run = String::new();
            for (at, &(c, style)) in styled.iter().enumerate().take(to).skip(from) {
                run.push(c);
                if at + 1 == to || styled[at + 1].1 != style {
                    spans.push(Span::styled(std::mem::take(&mut run), style));
                }
            }
            Line::from(spans)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Markdown table helpers
// ---------------------------------------------------------------------------

/// Return true when `line` looks like a markdown table row.
pub(super) fn is_table_line(line: &str) -> bool {
    let t = line.trim();
    t.starts_with('|') && t.bytes().filter(|&b| b == b'|').count() >= 2
}

/// Flush any buffered table lines and render them as a formatted table of at most `width`
/// columns.
pub(super) fn flush_table_buf(lines: &mut Vec<Line<'static>>, buf: &mut Vec<&str>, theme: &Theme, width: usize) {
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
    lines.extend(render_table_rows(&rows, theme, width));
}

/// True when every cell in this parsed row is a separator (---, :---, etc.).
pub(super) fn is_separator_row(cells: &[String]) -> bool {
    !cells.is_empty() && cells.iter().all(|c| c.chars().all(|ch| ch == '-' || ch == ':' || ch == ' '))
}

/// The columns between two cells.
const BETWEEN: usize = 3;

/// Render a set of parsed markdown table rows as styled [`Line`]s: the header in bold, a rule
/// under it and lines between the columns. Columns that do not fit give way, the widest first,
/// and a column that ends in a colon in the rule is set to the right.
fn render_table_rows(rows: &[Vec<String>], theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let col_count = rows.iter().filter(|r| !is_separator_row(r)).map(Vec::len).max().unwrap_or(0);
    if col_count == 0 {
        return Vec::new();
    }
    let sep = Style::default().fg(theme.line);
    let head = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    let cell = Style::default().fg(theme.text);
    let rule = rows.iter().find(|r| is_separator_row(r));
    let right: Vec<bool> = (0..col_count)
        .map(|i| rule.and_then(|r| r.get(i)).is_some_and(|c| c.ends_with(':') && !c.starts_with(':')))
        .collect();

    // The cells as they read, without the markers.
    let cells: Vec<Option<Vec<Vec<Span<'static>>>>> = rows
        .iter()
        .enumerate()
        .map(|(idx, row)| {
            let is_header = idx == 0 && rule.is_some() && rows.len() > 1;
            let style = if is_header { head } else { cell };
            (!is_separator_row(row)).then(|| row.iter().map(|c| inline_spans(c, style, theme)).collect())
        })
        .collect();
    let mut widths = vec![1usize; col_count];
    for row in cells.iter().flatten() {
        for (i, spans) in row.iter().enumerate() {
            widths[i] = widths[i].max(spans.iter().map(Span::width).sum());
        }
    }
    let room = width.saturating_sub(BETWEEN * (col_count - 1));
    while widths.iter().sum::<usize>() > room {
        let Some(widest) = (0..col_count).max_by_key(|&i| widths[i]).filter(|&i| widths[i] > 3) else { break };
        widths[widest] -= 1;
    }

    cells
        .iter()
        .map(|row| {
            let Some(row) = row else {
                let rule: Vec<String> = widths.iter().map(|w| "\u{2500}".repeat(*w)).collect();
                return Line::styled(cut(&rule.join("\u{2500}\u{253c}\u{2500}"), width), sep);
            };
            let mut spans = Vec::new();
            let mut used = 0;
            for (i, &w) in widths.iter().enumerate() {
                if used >= width {
                    break;
                }
                if i > 0 {
                    spans.push(Span::styled(" \u{2502} ", sep));
                    used += BETWEEN;
                }
                let shown = cut_spans(row.get(i).map_or(&[][..], Vec::as_slice), w.min(width.saturating_sub(used)));
                let pad = w.saturating_sub(shown.iter().map(Span::width).sum());
                used += w;
                if right[i] {
                    spans.push(Span::raw(" ".repeat(pad)));
                    spans.extend(shown);
                } else {
                    spans.extend(shown);
                    if i + 1 < col_count {
                        spans.push(Span::raw(" ".repeat(pad)));
                    }
                }
            }
            Line::from(spans)
        })
        .collect()
}

/// The start of `spans` in at most `max` columns, with an ellipsis where they are cut.
fn cut_spans(spans: &[Span<'static>], max: usize) -> Vec<Span<'static>> {
    let mut left = max;
    let total: usize = spans.iter().map(Span::width).sum();
    if total <= max {
        return spans.to_vec();
    }
    let mut out = Vec::new();
    for span in spans {
        if span.width() < left {
            left -= span.width();
            out.push(span.clone());
        } else {
            // The ellipsis takes the last column, also where this span would just fit.
            let short = cut(&format!("{}\u{2026}", span.content), left);
            out.push(Span::styled(short, span.style));
            break;
        }
    }
    out
}

/// Split a line into styled spans, honouring `**bold**`, `` `code` ``, and
/// `[links](url)`. (Markers are ASCII, so byte-offset slicing stays on char
/// boundaries.) Where code has no background to stand out on, it keeps its backticks.
fn inline_spans(text: &str, base: Style, theme: &Theme) -> Vec<Span<'static>> {
    let plain = theme.surface == Color::Reset;
    let code_style = Style::default().fg(theme.secondary).bg(theme.surface);
    let link_style = Style::default().fg(theme.secondary);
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
                let code = &text[i + 1..i + 1 + end];
                let code = if plain { format!("`{code}`") } else { code.to_string() };
                spans.push(Span::styled(code, code_style));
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

    fn text(lines: &[Line]) -> Vec<String> {
        lines.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect()).collect()
    }

    #[test]
    fn a_table_has_its_columns_and_no_more() {
        let mut lines = Vec::new();
        let mut table = vec!["| File | Line |", "|---|---:|", "| é.java | 67 |"];
        flush_table_buf(&mut lines, &mut table, &Theme::dark(), 80);
        assert_eq!(text(&lines), ["File   │ Line", "───────┼─────", "é.java │   67"]);
    }

    #[test]
    fn a_table_that_is_too_wide_gives_way_and_keeps_its_columns_straight() {
        let mut lines = Vec::new();
        let mut table = vec!["| 漢字漢字漢字 | **where** it is |", "|---|---|", "| a | `src/main/java/Orders.java` |"];
        for width in [12, 20, 30, 80] {
            flush_table_buf(&mut lines, &mut table.clone(), &Theme::dark(), width);
            assert!(lines.iter().all(|l| l.width() <= width), "{width}: {:?}", text(&lines));
            let at: Vec<usize> = text(&lines).iter().map(|l| width_of(&l[..l.find(['│', '┼']).unwrap()])).collect();
            assert!(at.windows(2).all(|w| w[0] == w[1]), "{width}: {at:?} {:?}", text(&lines));
            lines.clear();
        }
        table.clear();
    }

    #[test]
    fn a_wrapped_item_goes_on_under_its_text_and_keeps_what_is_marked() {
        let lines = markdown_line("- the **value of `user`** goes into the text of a statement", &Theme::dark(), 24);
        let shown = text(&lines);
        assert!(shown.len() > 2 && shown[0].starts_with("• the value of"), "{shown:?}");
        assert!(shown[1..].iter().all(|l| l.starts_with("  ") && !l.contains('*') && !l.contains('`')), "{shown:?}");
        assert!(lines.iter().all(|l| l.width() <= 24), "{shown:?}");
        // Wide characters take two columns each.
        let wide = markdown_line(&"漢字".repeat(30), &Theme::dark(), 21);
        assert!(wide.len() > 2 && wide.iter().all(|l| l.width() <= 21));
        // Without colors the backticks say what is code.
        assert_eq!(text(&markdown_line("run `ls`", &Theme::no_color(), 30)), ["run `ls`"]);
    }
}
