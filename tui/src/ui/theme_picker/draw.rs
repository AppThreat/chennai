//! Draws the picker of themes at the right side of the screen.

use super::{Appearance, Row};
use crate::themes::color;
use crate::ui::draw::{apart, cut, cut_start, keys, popup, row, width_of};
use crate::ui::theme::Theme;
use crate::views::{one_line, wrap};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};

/// The columns of the list beside the screen, and the width below which it takes all of it.
const WIDTH: u16 = 40;
const NARROW: u16 = 56;

/// The severities of a theme as marks on its own background, and whether it is light or dark.
fn swatch(of: &Theme, own: Option<u32>) -> Vec<Span<'static>> {
    let shade = if of.light { "light" } else { "dark " };
    if of.mono || of.sixteen {
        return vec![Span::raw(format!("{:12}", ""))];
    }
    let under = match of.background {
        Color::Reset => {
            let usual = if of.light { 0xffffff } else { 0x1e2227 };
            let kept = own.filter(|c| color::is_dark(*c) != of.light).unwrap_or(usual);
            let [_, r, g, b] = kept.to_be_bytes();
            Color::Rgb(r, g, b)
        }
        painted => painted,
    };
    let mark = |fg: Color| Span::styled("\u{25cf}", Style::default().fg(fg).bg(under));
    let mut spans = vec![Span::styled(" ", Style::default().bg(under))];
    spans.extend([of.critical, of.high, of.medium, of.low].map(mark));
    spans.push(Span::styled(" ", Style::default().bg(under)));
    spans.push(Span::raw(format!(" {shade}")));
    spans
}

fn entry(theme: &Theme, listed: &Row, own: Option<u32>, width: usize, selected: bool) -> Line<'static> {
    let (tail, color) = match &listed.theme {
        Ok(of) if !theme.mono => (swatch(of, own), theme.text),
        Ok(_) => (Vec::new(), theme.text),
        Err(_) => (vec![Span::styled("cannot be used", Style::default().fg(theme.faint))], theme.dim),
    };
    // A column for the bar before and one free after.
    let room = width.saturating_sub(2);
    let tail = if room >= 24 { tail } else { Vec::new() };
    let used: usize = tail.iter().map(Span::width).sum();
    let name = cut(&listed.name, room.saturating_sub(used + 2));
    let left = vec![Span::raw(" "), Span::styled(name, Style::default().fg(color))];
    row(theme, apart(left, tail, room), width, selected, true)
}

impl Appearance {
    /// Draw the open picker over the right side of the screen. The rest shows the chosen theme.
    pub fn render(&mut self, frame: &mut Frame) {
        let theme = self.shown().clone();
        let own = self.terminal.background;
        let Some(picker) = &mut self.picker else { return };
        let screen = frame.area();
        let width = if screen.width < NARROW { screen.width } else { WIDTH.min(screen.width / 2) };
        // The status line stays.
        let area = Rect { x: screen.width - width, y: 0, width, height: screen.height.saturating_sub(1) };
        picker.list = Rect::default();
        let title = Span::styled(" Theme ", Style::default().fg(theme.text).add_modifier(Modifier::BOLD));
        let count = match picker.reading {
            true => " reading\u{2026} ".to_string(),
            false => format!(" {} ", picker.shown.len()),
        };
        let mut block = popup(&theme).title(Line::from(title));
        if area.width > 24 {
            block = block.title_top(Line::styled(count, Style::default().fg(theme.dim)).right_aligned());
        }
        let inner = block.inner(area);
        frame.render_widget(Clear, area);
        frame.render_widget(block, area);
        if inner.height == 0 || inner.width < 8 {
            return;
        }
        let line_at = |y: u16| Rect { y: inner.y + y, height: 1, ..inner };
        let room = (inner.width as usize).saturating_sub(5);
        let typed = one_line(&picker.search);
        let prompt = Span::styled(" \u{203a} ", Style::default().fg(theme.accent).add_modifier(Modifier::BOLD));
        let (text, at) = match typed.is_empty() {
            true => (Span::styled(cut("Search themes", room), Style::default().fg(theme.faint)), 0),
            false => {
                let shown = cut_start(&typed, room);
                let at = width_of(&shown);
                (Span::styled(shown, Style::default().fg(theme.text)), at)
            }
        };
        frame.render_widget(Paragraph::new(Line::from(vec![prompt, text])), line_at(0));
        frame.set_cursor_position((inner.x + 3 + at as u16, inner.y));
        if inner.height < 3 {
            return;
        }
        let rule = || Paragraph::new(Line::styled("\u{2500}".repeat(inner.width as usize), Style::default().fg(theme.line)));
        frame.render_widget(rule(), line_at(1));

        // Under the list is what there is to say about the chosen theme, and the keys.
        let note = match picker.chosen().map(|row| &row.theme) {
            Some(Err(why)) => Some(one_line(why).to_string()),
            Some(Ok(of)) => of.look_alike().map(|why| format!("{why} Their words still tell them apart.")),
            None => None,
        };
        let mut below: Vec<Line> = Vec::new();
        if let Some(note) = note.filter(|_| inner.height >= 12) {
            let quiet = Style::default().fg(theme.dim);
            let lines = wrap(&note, (inner.width as usize).saturating_sub(2).max(1));
            below.extend(lines.into_iter().take(3).map(|l| Line::styled(format!(" {l}"), quiet)));
        }
        if inner.height >= 8 {
            let mut spans = vec![Span::raw(" ")];
            spans.extend(keys(&theme, &[("\u{2191}\u{2193}", "see"), ("Enter", "keep"), ("Esc", "back")]));
            below.push(Line::from(spans));
        }
        let under = below.len() as u16;
        let list = Rect { y: inner.y + 2, height: inner.height.saturating_sub(2 + under), ..inner };
        if under > 0 {
            let at = Rect { y: list.bottom(), height: under, ..inner };
            frame.render_widget(Paragraph::new(below), at);
        }
        if picker.shown.is_empty() {
            let none = Line::styled(" No theme has these words.", Style::default().fg(theme.dim));
            frame.render_widget(Paragraph::new(none), list);
            return;
        }
        let rows = list.height as usize;
        picker.top = picker.at.saturating_sub(rows / 2).min(picker.shown.len().saturating_sub(rows));
        picker.list = list;
        let lines: Vec<Line> = picker
            .shown
            .iter()
            .enumerate()
            .skip(picker.top)
            .take(rows)
            .map(|(i, at)| entry(&theme, &picker.rows[*at], own, list.width as usize, i == picker.at))
            .collect();
        frame.render_widget(Paragraph::new(lines), list);
    }
}
