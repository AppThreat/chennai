//! A command that failed, or a start that did, with all of its message.

use super::{agent::wrap_line, panel_block, render_scrollbar, theme::Theme};
use crate::agent::markdown::visible;
use crate::app::{App, Panel};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::Paragraph;

/// The message as lines of at most `width` characters, with its line breaks and indentation.
fn message_lines(message: &str, width: usize) -> Vec<String> {
    visible(&message.replace('\t', "    ").replace('\r', "")).split('\n').flat_map(|l| wrap_line(l, width)).collect()
}

fn text_box(
    frame: &mut Frame,
    theme: &Theme,
    area: Rect,
    title: String,
    focused: bool,
    lines: Vec<Line>,
    scroll: usize,
) -> usize {
    let block = panel_block(title, focused, theme);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let viewport = inner.height as usize;
    let total = lines.len();
    let top = scroll.min(total.saturating_sub(viewport));
    let shown: Vec<Line> = lines.into_iter().skip(top).take(viewport).collect();
    frame.render_widget(Paragraph::new(shown), inner);
    render_scrollbar(frame, area, theme, total, top, viewport);
    top
}

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output;
    let Some(failure) = &mut app.failure else { return };
    let width = (area.width as usize).saturating_sub(2);
    let error = Style::default().fg(theme.critical);
    let mut lines: Vec<Line> =
        message_lines(&failure.message, width).into_iter().map(|l| Line::styled(l, error)).collect();
    lines.push(Line::from(""));
    lines.push(Line::styled("Esc closes this message.", Style::default().fg(theme.dim)));
    let title = match failure.what.is_empty() {
        true => " Failed ".to_string(),
        false => format!(" Failed: {} ", failure.what.chars().take(width.saturating_sub(12)).collect::<String>()),
    };
    failure.scroll = text_box(frame, theme, area, title, focused, lines, failure.scroll);
}

/// What to do after a start that left no analysis.
pub fn render_start_problem(frame: &mut Frame, app: &App, theme: &Theme, area: Rect, why: &str) {
    let width = (area.width as usize).saturating_sub(2);
    let bold = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    let text = Style::default().fg(theme.text);
    let mut lines: Vec<Line> =
        message_lines(why, width).into_iter().map(|l| Line::styled(l, Style::default().fg(theme.critical))).collect();
    lines.push(Line::from(""));
    lines.push(Line::styled("What to do next", bold));
    let folder = app.source_root.as_deref().unwrap_or("<folder>");
    for step in [
        format!("chennai doctor {folder}  says which analyzer or program is missing."),
        format!("chennai analyze {folder}  makes the analysis and shows all messages."),
        "Start chennai again with --debug to see what it runs.".to_string(),
    ] {
        lines.extend(message_lines(&step, width).into_iter().map(|l| Line::styled(l, text)));
    }
    let title = " There is no analysis of the code ".to_string();
    text_box(frame, theme, area, title, app.focus == Panel::Output, lines, 0);
}

#[cfg(test)]
mod tests {
    use crate::app::{App, BgStatus, BgTaskInfo, Panel};
    use crate::model::Summary;
    use crate::ui::testing::{SIZES, drawn, text_of};
    use crate::ui::theme::Theme;

    #[test]
    fn the_whole_message_of_a_failed_query_is_shown() {
        for (width, height) in SIZES {
            let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
            app.focus = Panel::Output;
            app.asked = "atom.nothing".into();
            app.fail(format!("eval failed: {}\nsecond line \u{1b}[31m here", "value ".repeat(60)));
            let screen = text_of(&drawn(&mut app, &Theme::dark(), width, height));
            assert!(screen.contains("Failed: atom.nothing"), "{width}x{height}: {screen}");
            assert!(screen.contains("eval failed") && screen.contains("second line"));
            assert!(screen.contains("Esc closes"));
            assert!(!screen.contains('\u{1b}'));
        }
    }

    #[test]
    fn a_failed_start_says_what_to_do_next() {
        for (width, height) in SIZES {
            let mut app = App::new(None, "x.atom".into(), Summary::default(), Some("/p/shop".into()));
            app.bg_progress.lock().unwrap().push(BgTaskInfo {
                name: "atom".into(),
                status: BgStatus::Failed("java was not found".into()),
            });
            let screen = text_of(&drawn(&mut app, &Theme::dark(), width, height));
            assert!(screen.contains("java was not found"), "{width}x{height}");
            assert!(screen.contains("chennai doctor /p/shop"));
            assert!(screen.contains("chennai analyze /p/shop"));
        }
    }
}
