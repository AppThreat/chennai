//! The line at the bottom.

use super::theme::Theme;
use crate::app::{App, BgStatus, InitPhase};
use crate::keys;
use crate::views::one_line;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph};
use ratatui::Frame;

/// The columns that a message gets before the hints for keys take them.
const MESSAGE: usize = 40;

/// Where the keys go and the three most useful keys there, then what is going on.
pub(super) fn render_status(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let (place, mut keys) = keys::hints(app);
    let text = match app.status.is_empty() && matches!(app.init_phase, InitPhase::Starting) {
        true => "Initialising...".to_string(),
        false => one_line(&app.status),
    };
    // The message keeps some room: first the longer hint on the right gives way, then keys.
    let room = area.width as usize;
    let message = text.chars().count().min(MESSAGE);
    let used = |keys: &[(String, &str)]| {
        let keys: usize = keys.iter().map(|(key, what)| key.chars().count() + what.len() + 3).sum();
        place.len() + 3 + keys + 2
    };
    let mut hint = "? keys \u{B7} Ctrl+P search";
    if used(&keys) + message + hint.chars().count() + 1 > room {
        hint = "? keys";
    }
    while keys.len() > 1 && used(&keys) + message + hint.len() + 1 > room {
        keys.pop();
    }

    let strong = Style::default().fg(theme.accent).add_modifier(Modifier::BOLD);
    let muted = Style::default().fg(theme.muted);
    let mut spans: Vec<Span> = vec![Span::styled(format!("[{place}] "), strong)];
    for (key, what) in keys {
        spans.push(Span::styled(key, Style::default().fg(theme.header).add_modifier(Modifier::BOLD)));
        spans.push(Span::styled(format!(" {what}  "), Style::default().fg(theme.fg)));
    }
    spans.push(Span::styled("\u{2502} ", muted));

    // Background task indicators (mini icon-based progress).
    if let Ok(tasks) = app.bg_progress.lock() {
        // What went well is no news once everything is done.
        let starting = tasks.iter().any(|t| t.status == BgStatus::Running);
        for task in tasks.iter().filter(|t| starting || t.status != BgStatus::Done) {
            let (color, icon) = match &task.status {
                BgStatus::Running => (theme.accent, "\u{2026}"), // …
                BgStatus::Done => (theme.num, "\u{2713}"),       // ✓
                BgStatus::Failed(_) => (theme.error, "\u{2717}"), // ✗
            };
            spans.push(Span::styled(format!("{icon}{} ", task.name), Style::default().fg(color)));
        }
    }

    if app.scan_is_running() {
        spans.push(Span::styled("applying rules ", Style::default().fg(theme.accent)));
    }

    let calls = crate::shared::slots::waiting(crate::shared::slots::Kind::Model);
    if calls > 0 {
        let wait = if calls == 1 { "call waits" } else { "calls wait" };
        spans.push(Span::styled(format!("{calls} model {wait} for a free one "), Style::default().fg(theme.accent)));
    }
    spans.push(Span::styled(text, muted));

    let width = hint.chars().count() as u16 + 1;
    let [status, keys] = Layout::horizontal([Constraint::Min(0), Constraint::Length(width)]).areas(area);
    frame.render_widget(Paragraph::new(Line::from(spans)), status);
    let hint = Paragraph::new(hint).alignment(Alignment::Right).style(Style::default().fg(theme.accent));
    frame.render_widget(hint, keys);
}

#[cfg(test)]
mod tests {
    use crate::app::{App, Panel};
    use crate::model::{FlowSet, ResultTable, Summary};
    use crate::ui::testing::{SIZES, drawn, lines_of};
    use crate::ui::theme::Theme;

    #[test]
    fn a_message_is_seen_on_a_narrow_terminal() {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.focus = Panel::Repl;
        app.status = "agent not enabled".into();
        for (width, height) in SIZES {
            let last = lines_of(&drawn(&mut app, &Theme::dark(), width, height)).pop().unwrap();
            assert!(last.contains("agent not enabled") && last.contains("[REPL] Enter run"), "{width}: {last}");
        }
    }

    #[test]
    fn the_last_line_says_where_the_keys_go_and_which_to_use() {
        for (width, height) in SIZES {
            let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
            let last = |app: &mut App| lines_of(&drawn(app, &Theme::dark(), width, height)).pop().unwrap();
            assert!(last(&mut app).starts_with("[Summary] Enter open  Tab next panel  v next view"));
            app.focus = Panel::Repl;
            assert!(last(&mut app).starts_with("[REPL] Enter run"), "{width}");
            app.focus = Panel::Output;
            app.settle(crate::app::Outcome::Table(ResultTable::default(), None));
            assert!(last(&mut app).starts_with("[Table] Enter details  / filter  1 to 9 sort"), "{}", last(&mut app));
            app.settle(crate::app::Outcome::Flows(FlowSet::default()));
            assert!(last(&mut app).starts_with("[Flows] Enter steps"), "{}", last(&mut app));
            app.help = Some(0);
            assert!(last(&mut app).starts_with("[Keys]"));
        }
    }
}
