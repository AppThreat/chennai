//! The input box with the last commands, the line that is typed, and the completions.

use super::draw::{border, cut, title_style, width_of};
use super::theme::Theme;
use crate::app::{App, Panel};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use ratatui::Frame;

pub(super) const REPL_PROMPT: &str = "\u{203a} ";

/// The most rows inside the box.
const ROWS: usize = 3;
/// From this height of the screen on, two earlier commands are shown, and else one.
const TALL: u16 = 30;

/// The typed text in rows: the first beside the prompt, the others under it, broken after a space
/// where there is one. Each row is a range of characters.
fn wrapped(text: &[char], width: usize) -> Vec<(usize, usize)> {
    let room = width.saturating_sub(width_of(REPL_PROMPT)).max(2);
    let mut rows = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let mut end = start;
        let mut taken = 0;
        while end < text.len() {
            taken += width_of(text[end].encode_utf8(&mut [0; 4]));
            if taken > room && end > start {
                break;
            }
            end += 1;
        }
        if end < text.len()
            && let Some(space) = (start..end).rev().find(|&k| text[k].is_whitespace())
        {
            end = space + 1;
        }
        rows.push((start, end));
        start = end;
    }
    if rows.is_empty() {
        rows.push((0, 0));
    }
    rows
}

/// The columns for text inside a box of `width` columns: the borders and a space at each side are
/// not for text.
fn text_width(width: u16) -> usize {
    (width as usize).saturating_sub(4).max(1)
}

/// The height of the input box on a screen of `screen` size: as many rows as the typed text and
/// the last commands need.
pub(super) fn input_height(app: &App, screen: Rect) -> u16 {
    let text: Vec<char> = app.repl.text().chars().collect();
    let shown = if screen.height >= TALL { 2 } else { 1 };
    let rows = wrapped(&text, text_width(screen.width)).len() + app.repl.entries.len().min(shown);
    rows.min(ROWS) as u16 + 2
}

/// What the input takes, in words, while nothing is typed.
fn placeholder(app: &App) -> &'static str {
    match (app.agent_enabled, app.non_atom) {
        (true, _) => "Ask about this project, or run a query",
        (false, false) => "Run a query, such as atom.method.name(\".*\") or dataflows",
        (false, true) => "Type a view word, such as endpoints or packages",
    }
}

pub(super) fn render_repl(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Repl;
    let (title, run) = if app.agent_enabled { (" Ask chennai ", "ask") } else { (" REPL ", "run") };
    let hints = Line::styled(format!(" Enter {run} \u{b7} \u{2191}\u{2193} history "), Style::default().fg(theme.faint));
    let mut block = border(theme, focused).title(Line::styled(title, title_style(theme, focused)));
    if area.width as usize > hints.width() + title.len() + 6 {
        block = block.title_top(hints.right_aligned());
    }
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let inner = Rect { x: inner.x + 1, width: inner.width.saturating_sub(2), ..inner };
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let prompt_len = width_of(REPL_PROMPT);
    let text_chars: Vec<char> = app.repl.text().chars().collect();
    let cursor = app.repl.cursor();
    let rows = wrapped(&text_chars, inner.width as usize);
    let input_rows: Vec<String> = rows.iter().map(|&(s, e)| text_chars[s..e].iter().collect()).collect();

    // The row and column of the cursor. One at the end of a row that is not the last belongs to
    // the start of the next.
    let last = rows.len() - 1;
    let (mut caret_row, mut caret_at) = (last, cursor.saturating_sub(rows[last].0));
    for (i, &(s, e)) in rows.iter().enumerate() {
        if cursor < e {
            (caret_row, caret_at) = (i, cursor - s);
            break;
        }
        if cursor == e && i + 1 < rows.len() {
            (caret_row, caret_at) = (i + 1, 0);
            break;
        }
    }
    let before: String = input_rows[caret_row].chars().take(caret_at).collect();
    let caret_col = prompt_len + width_of(&before);
    let input_h = input_rows.len().min(inner.height as usize);
    let input_y = inner.y + inner.height - input_h as u16;
    let hist_h = inner.height as usize - input_h;

    // The most recent commands that have room above the line that is typed.
    let entries = &app.repl.entries;
    let lines: Vec<Line> = entries[entries.len().saturating_sub(hist_h)..]
        .iter()
        .map(|e| {
            let (mark, color) = if e.ok { ("\u{2713} ", theme.ok) } else { ("\u{2717} ", theme.critical) };
            let input = cut(&e.input, (inner.width as usize / 2).max(8));
            Line::from(vec![
                Span::styled(mark, Style::default().fg(color)),
                Span::styled(input, Style::default().fg(theme.dim)),
                Span::raw("  "),
                Span::styled(e.status.clone(), Style::default().fg(theme.faint)),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), Rect { height: hist_h as u16, ..inner });

    // When the text has more rows than the box, those around the cursor are shown.
    let first = input_rows.len().saturating_sub(input_h).min(caret_row);
    let prompt = Style::default().fg(theme.accent).add_modifier(Modifier::BOLD);
    for (i, row) in input_rows.iter().enumerate().skip(first).take(input_h) {
        let lead = if i == 0 { Span::styled(REPL_PROMPT, prompt) } else { Span::raw(" ".repeat(prompt_len)) };
        let shown = if text_chars.is_empty() {
            Span::styled(cut(placeholder(app), inner.width as usize - prompt_len.min(inner.width as usize)), Style::default().fg(theme.faint))
        } else {
            Span::styled(row.clone(), Style::default().fg(theme.text))
        };
        let at = Rect { y: input_y + (i - first) as u16, height: 1, ..inner };
        frame.render_widget(Paragraph::new(Line::from(vec![lead, shown])), at);
    }

    let caret_y = input_y + caret_row.saturating_sub(first) as u16;
    let caret_x = inner.x + caret_col as u16;
    app.repl_caret = Some((caret_x.min(inner.x + inner.width.saturating_sub(1)), caret_y));
    if focused && app.repl.completion.is_none() && caret_x <= inner.x + inner.width {
        frame.set_cursor_position((caret_x, caret_y));
    }
}

/// Render the autocomplete popup anchored under the REPL caret, when open.
pub(super) fn render_completion_popup(frame: &mut Frame, app: &App, theme: &Theme) {
    let Some(comp) = app.repl.completion.as_ref() else {
        return;
    };
    let Some((cx, cy)) = app.repl_caret else {
        return;
    };
    let area = frame.area();

    // Popup dimensions, clamped to the screen.
    let max_items = 8usize;
    let visible = comp.items.len().min(max_items);
    let width = comp
        .items
        .iter()
        .map(|s| s.chars().count())
        .max()
        .unwrap_or(8)
        .clamp(8, 40) as u16
        + 2;
    let height = visible as u16 + 2;

    // Prefer below the caret; flip above if there is not enough room.
    let x = cx.min(area.width.saturating_sub(width));
    let y = if cy + 1 + height <= area.height {
        cy + 1
    } else {
        cy.saturating_sub(height)
    };
    let popup = Rect { x, y, width, height };

    // Scroll the candidate window to keep the selection visible.
    let scroll = comp.selected.saturating_sub(visible.saturating_sub(1));
    let lines: Vec<Line> = comp.items[scroll..scroll + visible]
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let sel = scroll + i == comp.selected;
            let style = if sel {
                theme.row(true, true)
            } else {
                Style::default().fg(theme.text)
            };
            Line::from(Span::styled(item.clone(), style))
        })
        .collect();

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent))
        .title(format!(" {} ", comp.items.len()))
        .title_style(Style::default().fg(theme.dim));
    frame.render_widget(Clear, popup);
    frame.render_widget(Paragraph::new(lines).block(block), popup);
}

#[cfg(test)]
mod tests {
    use crate::app::{App, Panel};
    use crate::ui::testing::{SIZES, drawn, lines_of, rendered_text};
    use crate::ui::theme::Theme;
    use crate::model::Summary;

    #[test]
    fn renders_repl_scrollback() {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.repl.record("atom.file", "Files: 8 of 8 row(s)".into(), true);
        let text = rendered_text(&mut app);
        assert!(text.contains("atom.file"));
    }

    /// The box is three rows while nothing is typed, and grows with the text up to five.
    #[test]
    fn the_input_grows_with_its_text_and_says_what_it_takes() {
        for (width, height) in SIZES {
            let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
            app.focus = Panel::Repl;
            let screen = lines_of(&drawn(&mut app, &Theme::dark(), width, height));
            let rect = app.panel_rects.iter().find(|(p, _)| *p == Panel::Repl).unwrap().1;
            assert_eq!(rect.height, 3, "{width}x{height}");
            assert!(screen[rect.y as usize].starts_with('\u{256d}') && screen[rect.y as usize].contains("REPL"));
            assert!(screen[rect.y as usize + 1].contains("\u{203a} Run a query"), "{}", screen[rect.y as usize + 1]);
            "\u{6f22}".repeat(1000).chars().for_each(|c| app.repl.insert(c));
            drawn(&mut app, &Theme::dark(), width, height);
            let rect = app.panel_rects.iter().find(|(p, _)| *p == Panel::Repl).unwrap().1;
            assert_eq!(rect.height, 5, "{width}x{height}");
            let (x, y) = app.repl_caret.unwrap();
            assert!(x < width - 1 && y == rect.bottom() - 2, "{width}x{height}: {x} {y}");
        }
    }
}
