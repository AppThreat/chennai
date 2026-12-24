//! The REPL panel with its scrollback, the input line and the completions.

use super::theme::Theme;
use crate::app::{App, Panel};
use ratatui::layout::{Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use ratatui::Frame;

pub(super) const REPL_PROMPT: &str = "✦ ";

pub(super) fn render_repl(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Repl;
    let title = if app.agent_enabled {
        " Ask chennai (Enter to ask, ↑/↓ history) "
    } else {
        " REPL (Enter to run, ↑/↓ history) "
    };

    let border_color = Color::Rgb(0x5a, 0x7c, 0x90);
    let bg_color = Color::Rgb(0x2b, 0x3a, 0x42);

    // Fill the area with the subtle background, then overlay a left-border block.
    let bg = Paragraph::new(Line::from(vec![]))
        .style(Style::default().bg(bg_color));
    frame.render_widget(bg, area);

    let border_block = Block::default()
        .borders(Borders::LEFT)
        .border_style(Style::default().fg(border_color))
        .title(title)
        .title_style(
            Style::default()
                .fg(Color::Rgb(0xf8, 0xfa, 0xfb))
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(border_block, area);

    let inner = Rect {
        x: area.x + 1,
        y: area.y,
        width: area.width.saturating_sub(1),
        height: area.height,
    };
    if inner.height == 0 {
        return;
    }

    let prompt_len = REPL_PROMPT.chars().count();
    let text = app.repl.text();
    let text_chars: Vec<char> = text.chars().collect();

    // Wrap the input across multiple rows so long lines never get cut off.
    // The first row reserves space for the prompt; continuation rows use the
    // full inner width. Breaks prefer whitespace boundaries (word wrap), with a
    // hard char break as fallback for words wider than the available width.
    let first_width = (inner.width as usize).saturating_sub(prompt_len).max(1);
    let cont_width = (inner.width as usize).max(1);
    let cursor = app.repl.cursor();
    let n = text_chars.len();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    {
        let mut start = 0usize;
        let mut width = first_width;
        while start < n {
            let mut end = (start + width).min(n);
            if end < n {
                // Break after the last whitespace in the row, keeping the space
                // on the current line and the next word on the following row.
                if let Some(sp) = (start..end).rev().find(|&k| text_chars[k].is_whitespace()) {
                    end = sp + 1;
                }
            }
            spans.push((start, end));
            start = end;
            width = cont_width;
        }
        if spans.is_empty() {
            spans.push((0, 0));
        }
    }
    let input_rows: Vec<String> =
        spans.iter().map(|&(s, e)| text_chars[s..e].iter().collect()).collect();

    // Map the cursor index onto a wrapped (row, col). A cursor sitting exactly
    // at a non-final row boundary belongs to the start of the next row.
    let (mut caret_row, mut caret_in_col) = {
        let last = spans.len() - 1;
        (last, cursor - spans[last].0)
    };
    for (idx, &(s, e)) in spans.iter().enumerate() {
        if cursor < e {
            caret_row = idx;
            caret_in_col = cursor - s;
            break;
        }
        if cursor == e && idx + 1 < spans.len() {
            caret_row = idx + 1;
            caret_in_col = 0;
            break;
        }
    }
    let caret_col = if caret_row == 0 { prompt_len + caret_in_col } else { caret_in_col };
    let input_h = input_rows.len().max(1).min(inner.height as usize);
    let input_y = inner.y + inner.height - input_h as u16;
    let hist_h = (inner.height as usize).saturating_sub(input_h);

    // Scrollback: show the most recent `hist_h` executed commands.
    let entries = &app.repl.entries;
    let start = entries.len().saturating_sub(hist_h);
    let accent_color = Color::Rgb(0xff, 0x75, 0x3d);
    let lines: Vec<Line> = entries[start..]
        .iter()
        .map(|e| {
            let status_color = if e.ok { theme.num } else { theme.error };
            Line::from(vec![
                Span::styled(REPL_PROMPT, Style::default().fg(theme.muted)),
                Span::styled(e.input.clone(), Style::default().fg(accent_color)),
                Span::raw("  "),
                Span::styled(e.status.clone(), Style::default().fg(status_color)),
            ])
        })
        .collect();
    let hist = Paragraph::new(lines);
    frame.render_widget(
        hist,
        Rect { x: inner.x, y: inner.y, width: inner.width, height: hist_h as u16 },
    );

    // Input lines (wrapped). When wrapping overflows the panel, show the
    // tail rows containing the caret so typing stays visible.
    let visible_start = input_rows.len().saturating_sub(input_h);
    let text_color = Color::Rgb(0xf8, 0xfa, 0xfb);
    for (i, row) in input_rows[visible_start..].iter().enumerate() {
        let row_index = visible_start + i;
        let line = if row_index == 0 {
            Line::from(vec![
                Span::styled(REPL_PROMPT, Style::default().fg(accent_color).add_modifier(Modifier::BOLD)),
                Span::styled(row.clone(), Style::default().fg(text_color)),
            ])
        } else {
            Line::from(Span::styled(row.clone(), Style::default().fg(text_color)))
        };
        frame.render_widget(
            Paragraph::new(line),
            Rect { x: inner.x, y: input_y + i as u16, width: inner.width, height: 1 },
        );
    }

    let caret_y = input_y + caret_row.saturating_sub(visible_start) as u16;
    let caret_x = inner.x + caret_col as u16;
    app.repl_caret = Some((caret_x.min(inner.x + inner.width.saturating_sub(1)), caret_y));
    if focused && app.repl.completion.is_none()
        && caret_row >= visible_start
        && caret_x < inner.x + inner.width {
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
                Style::default().bg(theme.selection_bg).fg(theme.fg).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.code)
            };
            Line::from(Span::styled(item.clone(), style))
        })
        .collect();

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent))
        .title(format!(" {} ", comp.items.len()))
        .title_style(Style::default().fg(theme.muted));
    frame.render_widget(Clear, popup);
    frame.render_widget(Paragraph::new(lines).block(block), popup);
}

#[cfg(test)]
mod tests {
    use crate::app::App;
    use crate::ui::testing::rendered_text;
    use crate::model::Summary;

    #[test]
    fn renders_repl_scrollback() {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.repl.record("atom.file", "Files: 8 of 8 row(s)".into(), true);
        let text = rendered_text(&mut app);
        assert!(text.contains("atom.file"));
    }
}
