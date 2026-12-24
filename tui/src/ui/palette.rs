//! Draws the [palette](crate::palette).

use super::{panel_block, theme::Theme, truncate};
use crate::app::App;
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};

pub fn render(frame: &mut Frame, app: &App, theme: &Theme) {
    let Some(palette) = &app.palette else { return };
    let screen = frame.area();
    let (width, height) = (screen.width.min(100), screen.height.saturating_sub(2).min(24));
    let area = Rect { x: (screen.width - width) / 2, y: (screen.height - height) / 2, width, height };
    let found = palette.shown();
    let block = panel_block(
        format!(" Go to or run ({} of {}) ", found.len(), palette.total()),
        true,
        theme,
    );
    let inner = block.inner(area);
    frame.render_widget(Clear, area);
    frame.render_widget(block, area);
    let [search, list] = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(inner);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("Search: ", Style::default().fg(theme.muted)),
            Span::styled(format!("{}_", one_line(palette.search())), Style::default().fg(theme.fg)),
        ])),
        search,
    );
    if found.is_empty() {
        let none = Span::styled("Nothing fits. Backspace removes letters.", Style::default().fg(theme.muted));
        frame.render_widget(Paragraph::new(Line::from(none)), list);
        return;
    }
    let rows = list.height as usize;
    let top = palette.selected().saturating_sub(rows.saturating_sub(1));
    let name_width = (list.width as usize * 2 / 5).min(34);
    let what_width = (list.width as usize).saturating_sub(name_width + 1);
    let lines: Vec<Line> = found
        .iter()
        .enumerate()
        .skip(top)
        .take(rows)
        .map(|(i, entry)| {
            let style = super::row_style(i == palette.selected(), true, theme);
            let name = format!("{:name_width$} ", truncate(&entry.name, name_width));
            Line::from(vec![
                Span::styled(name, Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
                Span::raw(format!("{:what_width$}", truncate(&entry.what, what_width))),
            ])
            .style(style)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), list);
}
