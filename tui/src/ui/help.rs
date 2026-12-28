//! The overview of all keys, made from the table that the key handler uses, and of what can be
//! typed in the REPL.

use super::{panel_block, render_scrollbar, theme::Theme};
use crate::app::{App, help_text};
use crate::keys::{Action, BINDINGS, Context};
use crate::views::{View, wrap};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};

/// The width of the column with the keys.
const KEYS: usize = 14;
const PAGE: usize = 10;

impl App {
    pub fn scroll_help(&mut self, action: Action) {
        // Drawing keeps the first line within the text.
        self.help = self.help.and_then(|top| match action {
            Action::Up => Some(top.saturating_sub(1)),
            Action::Down => Some(top + 1),
            Action::PageUp => Some(top.saturating_sub(PAGE)),
            Action::PageDown => Some(top + PAGE),
            Action::Top => Some(0),
            Action::Bottom => Some(usize::MAX / 2),
            _ => None,
        });
    }
}

/// A line of the overview.
pub enum Row {
    Heading(String),
    /// A key or a command and what it does. Without a key it goes on from the line before.
    Entry(String, String),
    Text(String),
    Gap,
}

pub fn rows(app: &App, width: usize) -> Vec<Row> {
    let mut rows = Vec::new();
    let entry = |rows: &mut Vec<Row>, keys: String, what: &str| {
        for (i, line) in wrap(what, width.saturating_sub(KEYS + 1)).into_iter().enumerate() {
            rows.push(Row::Entry(if i == 0 { keys.clone() } else { String::new() }, line));
        }
    };
    for context in Context::ALL {
        rows.push(Row::Heading(context.title().into()));
        for binding in BINDINGS.iter().filter(|b| b.context == context) {
            entry(&mut rows, binding.shown(), binding.what);
        }
        rows.push(Row::Gap);
    }
    rows.push(Row::Heading("Words for the REPL that open a view".into()));
    entry(&mut rows, "findings".into(), "What the rules found");
    for view in View::ALL {
        entry(&mut rows, view.command().into(), view.what());
    }
    rows.push(Row::Gap);
    let backend = app.backend.as_ref().map(|b| b.backend_name());
    rows.extend(help_text(app.agent_enabled, backend).lines().map(|l| Row::Text(l.into())));
    rows
}

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme) {
    let Some(top) = app.help else { return };
    let screen = frame.area();
    let width = screen.width.min(100);
    let area = Rect { x: (screen.width - width) / 2, y: 0, width, height: screen.height.saturating_sub(1) };
    let block = panel_block(" Keys and commands (↑ ↓ scroll, Esc closes) ".into(), true, theme);
    let inner = block.inner(area);
    let rows = rows(app, inner.width as usize);
    let viewport = inner.height as usize;
    let top = top.min(rows.len().saturating_sub(viewport));
    app.help = Some(top);
    let lines: Vec<Line> = rows
        .iter()
        .skip(top)
        .take(viewport)
        .map(|row| match row {
            Row::Heading(text) => {
                Line::styled(text.clone(), Style::default().fg(theme.text).add_modifier(Modifier::BOLD))
            }
            Row::Entry(keys, what) => Line::from(vec![
                Span::styled(format!("{keys:KEYS$} "), Style::default().fg(theme.accent)),
                Span::styled(what.clone(), Style::default().fg(theme.text)),
            ]),
            Row::Text(text) => Line::styled(text.clone(), Style::default().fg(theme.text)),
            Row::Gap => Line::default(),
        })
        .collect();
    frame.render_widget(Clear, area);
    frame.render_widget(block, area);
    frame.render_widget(Paragraph::new(lines), inner);
    render_scrollbar(frame, area, theme, rows.len(), top, viewport);
}
