//! The line at the bottom.

use super::theme::Theme;
use crate::app::{App, BgStatus, InitPhase};
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph};
use ratatui::Frame;

pub(super) fn render_status(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let mut spans: Vec<Span> = Vec::new();

    // Background task indicators (mini icon-based progress).
    {
        let tasks = app.bg_progress.lock().unwrap();
        for task in tasks.iter() {
            let (color, icon) = match &task.status {
                BgStatus::Running => (theme.accent, "\u{23F3}"),  // ⏳
                BgStatus::Done => (theme.num, "\u{2713}"),        // ✓
                BgStatus::Failed(_) => (theme.error, "\u{2717}"), // ✗
            };
            spans.push(Span::styled(
                format!("{}{} ", icon, task.name),
                Style::default().fg(color),
            ));
        }
    }

    if app.scan_is_running() {
        spans.push(Span::styled("applying rules ", Style::default().fg(theme.accent)));
    }

    // Main status message.
    let text = if app.status.is_empty() {
        if matches!(app.init_phase, InitPhase::Starting) {
            "Initialising...".to_string()
        } else {
            "Tab panel \u{B7} \u{2191}/\u{2193} move \u{B7} Enter open \u{B7} f findings \u{B7} v next view \u{B7} q quit".to_string()
        }
    } else {
        app.status.clone()
    };
    spans.push(Span::styled(text, Style::default().fg(theme.muted)));

    let hint = "? keys \u{B7} Ctrl+P search";
    let width = hint.chars().count() as u16 + 1;
    let [status, keys] = Layout::horizontal([Constraint::Min(0), Constraint::Length(width)]).areas(area);
    frame.render_widget(Paragraph::new(Line::from(spans)), status);
    let hint = Paragraph::new(hint).alignment(Alignment::Right).style(Style::default().fg(theme.accent));
    frame.render_widget(hint, keys);
}
