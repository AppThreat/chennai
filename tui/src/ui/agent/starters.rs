//! What is shown before anything was asked: a greeting and the questions that can be taken as
//! they are.

use super::super::draw::{column, cut, keys, row, width_of};
use crate::app::App;
use crate::ui::theme::Theme;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// The least columns of the list of questions, where the panel has them.
const LIST: usize = 48;

/// Draw the start screen into `inner`, the inside of the output panel, and note where the
/// questions are, one in each row, for the mouse.
pub(crate) fn render_starters(frame: &mut Frame, app: &mut App, theme: &Theme, inner: Rect, focused: bool) {
    app.starter_questions_area = None;
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    let bold = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    let dim = Style::default().fg(theme.dim);
    let project = match crate::views::one_line(&app.language_in_words()) {
        spoken if spoken.is_empty() => "this project".to_string(),
        spoken => format!("this {spoken} project"),
    };
    let room = column(inner) as usize;
    let headline: Vec<Line> = crate::views::wrap(&format!("How can I help you with {project}?"), room)
        .into_iter()
        .map(|l| Line::styled(l, bold).centered())
        .collect();
    let questions = &app.starter_questions;
    let asks = !questions.is_empty();
    let hint = if asks { "Try asking one of these, or type your own below." } else { "Type a question below." };
    let shortcuts: &[(&str, &str)] = match (asks, focused) {
        (false, _) => &[("Enter", "ask")],
        (true, true) => &[("\u{2191}\u{2193}", "choose"), ("Enter", "ask")],
        (true, false) => &[("Tab", "choose one")],
    };

    // What there is no room for is left out: first the space, then the keys and the hint.
    let height = inner.height as usize;
    let least = headline.len() + questions.len();
    let hinted = height > least;
    let spaced = height >= least + 3;
    let with_keys = height >= least + 5;
    let used = least + usize::from(hinted) + 2 * usize::from(spaced) + 2 * usize::from(with_keys);
    let mut y = inner.y + (height.saturating_sub(used) / 2) as u16;
    let mut put = |frame: &mut Frame, line: Line<'static>, x: u16, width: u16| {
        if y < inner.bottom() {
            frame.render_widget(Paragraph::new(line), Rect { x, y, width, height: 1 });
        }
        y += 1;
        y - 1
    };
    let left = inner.x + (inner.width - column(inner)) / 2;
    for line in headline {
        put(frame, line, left, column(inner));
    }
    if hinted {
        put(frame, Line::styled(cut(hint, room), dim).centered(), left, column(inner));
    }
    if spaced {
        put(frame, Line::default(), left, 0);
    }
    let longest = questions.iter().map(|q| width_of(&q.label)).max().unwrap_or(0);
    let list = (longest + 4).max(LIST).min(room);
    let list_x = inner.x + (inner.width - list as u16) / 2;
    let selected = if focused && app.output.is_none() { app.output_state.selected } else { usize::MAX };
    let mut top = None;
    let mut shown = 0;
    for (i, question) in questions.iter().enumerate() {
        let chosen = i == selected;
        let label = cut(&question.label, list.saturating_sub(4));
        let marker = Span::styled("\u{203a} ", Style::default().fg(theme.accent));
        let spans = vec![Span::raw(" "), marker, Span::raw(label)];
        let at = put(frame, row(theme, spans, list, chosen, focused), list_x, list as u16);
        if at < inner.bottom() {
            top.get_or_insert(at);
            shown += 1;
        }
    }
    if with_keys {
        put(frame, Line::default(), left, 0);
        put(frame, Line::from(keys(theme, shortcuts)).centered(), left, column(inner));
    }
    app.starter_questions_area = top.map(|y| Rect { x: list_x, y, width: list as u16, height: shown });
}
