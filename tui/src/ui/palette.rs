//! Draws the [palette](crate::palette).

use super::draw::{apart, cut, key_chip, keys, popup, recede, row, spans_width, width_of};
use super::theme::Theme;
use crate::app::App;
use crate::palette::Entry;
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};

const PLACEHOLDER: &str = "Search views, commands, tools and findings";

pub fn render(frame: &mut Frame, app: &App, theme: &Theme) {
    let Some(palette) = &app.palette else { return };
    let screen = frame.area();
    // The status line stays as it is, it says what the keys do.
    recede(frame, theme, Rect { height: screen.height.saturating_sub(1), ..screen });
    let (width, height) = (screen.width.min(100), screen.height.saturating_sub(2).min(24));
    let area = Rect { x: (screen.width - width) / 2, y: (screen.height - height) / 2, width, height };
    let found = palette.shown();
    let title = Span::styled(" Go to or run ", Style::default().fg(theme.text).add_modifier(Modifier::BOLD));
    let count = Span::styled(format!(" {} of {} ", found.len(), palette.total()), Style::default().fg(theme.dim));
    let mut block = popup(theme).title(Line::from(title));
    if area.width > 40 {
        block = block.title_top(Line::from(count).right_aligned());
    }
    let inner = block.inner(area);
    frame.render_widget(Clear, area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width < 8 {
        return;
    }
    let line_at = |y: u16| Rect { y: inner.y + y, height: 1, ..inner };

    let typed = one_line(palette.search());
    let prompt = Span::styled(" \u{203a} ", Style::default().fg(theme.accent).add_modifier(Modifier::BOLD));
    let room = (inner.width as usize).saturating_sub(5);
    let (text, at) = match typed.is_empty() {
        true => (Span::styled(cut(PLACEHOLDER, room), Style::default().fg(theme.faint)), 0),
        false => {
            // The end of a long search is what is being typed.
            let shown = super::draw::cut_start(&typed, room);
            let at = width_of(&shown);
            (Span::styled(shown, Style::default().fg(theme.text)), at)
        }
    };
    frame.render_widget(Paragraph::new(Line::from(vec![prompt, text])), line_at(0));
    frame.set_cursor_position((inner.x + 3 + at as u16, inner.y));
    if inner.height < 3 {
        return;
    }
    let rule = "\u{2500}".repeat(inner.width as usize);
    frame.render_widget(Paragraph::new(Line::styled(rule, Style::default().fg(theme.line))), line_at(1));

    // The last line has the keys where there is room for it.
    let hinted = inner.height >= 8;
    let list = Rect { y: inner.y + 2, height: inner.height - 2 - u16::from(hinted), ..inner };
    if hinted {
        let shortcuts = [("\u{2191}\u{2193}", "choose"), ("Enter", "run"), ("Esc", "close")];
        let mut spans = vec![Span::raw(" ")];
        spans.extend(keys(theme, &shortcuts));
        frame.render_widget(Paragraph::new(Line::from(spans)), line_at(inner.height - 1));
    }
    if found.is_empty() {
        let none = Span::styled(" Nothing fits. Backspace removes letters.", Style::default().fg(theme.dim));
        frame.render_widget(Paragraph::new(Line::from(none)), list);
        return;
    }
    let rows = list.height as usize;
    let top = palette.selected().saturating_sub(rows.saturating_sub(1));
    let words: Vec<String> = typed.to_lowercase().split_whitespace().map(String::from).collect();
    // The names get what the longest one takes, up to two fifths of the box.
    let longest = found.iter().map(|entry| width_of(entry.title())).max().unwrap_or(0);
    let name_width = longest.min((list.width as usize * 2 / 5).min(34));
    let lines: Vec<Line> = found
        .iter()
        .enumerate()
        .skip(top)
        .take(rows)
        .map(|(i, entry)| {
            let selected = i == palette.selected();
            row(theme, entry_spans(theme, entry, &words, name_width, list.width as usize), list.width as usize, selected, true)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), list);
}

/// The name of an entry, what it does, and its key at the right. The row has a column for the bar
/// before them and one free at its end.
fn entry_spans(theme: &Theme, entry: &Entry, words: &[String], name_width: usize, width: usize) -> Vec<Span<'static>> {
    // The name of an action has its key in brackets, which is shown as a chip instead.
    let (name, key) = match entry.action() {
        Some(_) => {
            let key = entry.name[entry.title().len()..].trim();
            (entry.title(), key.strip_prefix('(').and_then(|k| k.strip_suffix(')')))
        }
        None => (entry.name.as_str(), None),
    };
    let chip = key.map(|key| key_chip(theme, key));
    let chip_width = chip.as_ref().map_or(0, |c| c.width() + 1);
    let room = width.saturating_sub(2);
    let (in_name, in_what) = matched(name, &entry.what, words);

    let text = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    let mut left = vec![Span::raw(" ")];
    left.extend(marked(&cut(name, name_width), &in_name, text, theme));
    let used = spans_width(&left);
    left.push(Span::raw(" ".repeat((name_width + 3).saturating_sub(used))));
    let what_room = room.saturating_sub(spans_width(&left) + chip_width);
    left.extend(marked(&cut(&entry.what, what_room), &in_what, Style::default().fg(theme.dim), theme));
    apart(left, chip.into_iter().collect(), room)
}

/// Which characters of the name and of the description the search found: for each word the place
/// where it stands, in the name first, or else its letters in the name in their order.
fn matched(name: &str, what: &str, words: &[String]) -> (Vec<bool>, Vec<bool>) {
    let lower = |text: &str| -> Vec<char> { text.chars().map(|c| c.to_lowercase().next().unwrap_or(c)).collect() };
    let (name, what) = (lower(name), lower(what));
    let (mut in_name, mut in_what) = (vec![false; name.len()], vec![false; what.len()]);
    for word in words {
        let word: Vec<char> = word.chars().collect();
        let find = |text: &[char]| text.windows(word.len()).position(|w| w == word);
        if let Some(at) = find(&name) {
            in_name[at..at + word.len()].fill(true);
        } else if let Some(at) = find(&what) {
            in_what[at..at + word.len()].fill(true);
        } else {
            let mut from = 0;
            for &letter in &word {
                let Some(at) = name[from..].iter().position(|&c| c == letter) else { break };
                in_name[from + at] = true;
                from += at + 1;
            }
        }
    }
    (in_name, in_what)
}

/// `text` with its marked characters in the accent. Without colors they are underlined. The
/// ellipsis of a text that is cut is not marked.
pub(super) fn marked(text: &str, marks: &[bool], base: Style, theme: &Theme) -> Vec<Span<'static>> {
    let hit = match theme.mono {
        true => base.add_modifier(Modifier::UNDERLINED | Modifier::BOLD),
        false => base.fg(theme.accent).add_modifier(Modifier::BOLD),
    };
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut run = String::new();
    let mut was = false;
    for (i, c) in text.chars().enumerate() {
        let is = c != '\u{2026}' && marks.get(i).copied().unwrap_or(false);
        if is != was && !run.is_empty() {
            spans.push(Span::styled(std::mem::take(&mut run), if was { hit } else { base }));
        }
        was = is;
        run.push(c);
    }
    if !run.is_empty() {
        spans.push(Span::styled(run, if was { hit } else { base }));
    }
    spans
}

#[cfg(test)]
mod tests;
