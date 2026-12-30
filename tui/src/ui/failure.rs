//! A command that failed, or a start that did, with all of its message.

use super::draw::{self, Framed};
use super::{agent::wrap_line, render_scrollbar, theme::Theme};
use crate::agent::markdown::visible;
use crate::app::{App, Panel};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;

/// The message as lines of at most `width` characters, with its line breaks and indentation.
fn message_lines(message: &str, width: usize) -> Vec<String> {
    visible(&message.replace('\t', "    ").replace('\r', "")).split('\n').flat_map(|l| wrap_line(l, width)).collect()
}

/// A panel with a message in its middle. A message that is too long starts at the top and
/// scrolls, and the bottom of the frame then says so. Returns the first line that is shown.
struct Message<'a> {
    title: String,
    headline: &'a str,
    lines: Vec<Line<'static>>,
    keys: &'a [(&'a str, &'a str)],
    scroll: usize,
}

fn message_panel(frame: &mut Frame, theme: &Theme, area: Rect, focused: bool, message: Message) -> usize {
    let panel = Framed::new(area, message.title, focused);
    let inner = panel.inner();
    let wide = wrapped_to(area) as u16;
    let (top, total) = draw::empty_state_in(
        frame,
        theme,
        wide,
        inner,
        message.headline,
        message.lines,
        message.keys,
        message.scroll,
    );
    draw::frame_panels(frame, theme, &[panel]);
    let viewport = inner.height as usize;
    if total > viewport && area.height > 1 {
        let hint = format!(" {}-{} of {total} \u{b7} \u{2191}\u{2193} scroll ", top + 1, top + viewport);
        let wide = (draw::width_of(&hint) as u16).min(inner.width);
        let at = Rect { x: area.right() - 1 - wide, y: area.bottom() - 1, width: wide, height: 1 };
        frame.render_widget(Line::styled(hint, Style::default().fg(theme.dim)), at);
    }
    render_scrollbar(frame, area, theme, total, top, viewport);
    top
}

/// The columns that a message is wrapped to inside `area`. The messages of a compiler have long
/// lines, so they get more room than other texts.
fn wrapped_to(area: Rect) -> usize {
    draw::column_of(Framed::new(area, "", false).inner(), 110) as usize
}

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output;
    let Some(failure) = &mut app.failure else { return };
    let error = Style::default().fg(theme.critical);
    let lines =
        message_lines(&failure.message, wrapped_to(area)).into_iter().map(|l| Line::styled(l, error)).collect();
    let room = (area.width as usize).saturating_sub(4);
    let title = match failure.what.is_empty() {
        true => " Failed ".to_string(),
        false => format!(" Failed: {} ", draw::cut(&failure.what, room.saturating_sub(8))),
    };
    let message =
        Message { title, headline: "That did not work", lines, keys: &[("Esc", "close")], scroll: failure.scroll };
    failure.scroll = message_panel(frame, theme, area, focused, message);
}

/// What to do after a start that left no analysis.
pub fn render_start_problem(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, why: &str) {
    let width = wrapped_to(area);
    let bold = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    let text = Style::default().fg(theme.text);
    let error = Style::default().fg(theme.critical);
    let mut lines: Vec<Line<'static>> =
        message_lines(why, width).into_iter().map(|l| Line::styled(l, error)).collect();
    lines.push(Line::from(""));
    lines.push(Line::styled("What to do next", bold));
    let folder = app.source_root.as_deref().unwrap_or("<folder>");
    for step in [
        "Type :analyze to try again, or press S outside the input.".to_string(),
        format!("chennai doctor {folder}  says which analyzer or program is missing."),
        format!("chennai analyze {folder}  makes the analysis and shows all messages."),
        "Start chennai again with --debug to see what it runs.".to_string(),
    ] {
        lines.extend(message_lines(&step, width).into_iter().map(|l| Line::styled(l, text)));
    }
    let message = Message {
        title: " Start ".to_string(),
        headline: "There is no analysis of the code",
        lines,
        keys: &[("Tab", "to the input"), ("^P", "search")],
        // The keys and the wheel that move in the Output panel scroll the reason.
        scroll: app.output_state.selected,
    };
    app.output_state.selected = message_panel(frame, theme, area, app.focus == Panel::Output, message);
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
            assert!(screen.contains("Esc") && screen.contains("close"));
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

    #[test]
    fn a_reason_that_is_longer_than_the_panel_is_read_to_its_end_by_scrolling() {
        for (width, height) in SIZES {
            let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
            app.focus = Panel::Output;
            let why: Vec<String> = (0..90).map(|i| format!("line {i} of the reason \u{6f22}\u{5b57}")).collect();
            app.bg_progress
                .lock()
                .unwrap()
                .push(BgTaskInfo { name: "atom".into(), status: BgStatus::Failed(why.join("\n")) });
            let screen = text_of(&drawn(&mut app, &Theme::no_color(), width, height));
            assert!(screen.contains("line 0 of the reason") && screen.contains("scroll"), "{width}x{height}");
            assert!(!screen.contains("chennai analyze"));
            let (state, len) = app.focused_list().expect("the reason takes the keys");
            state.end(len);
            let screen = text_of(&drawn(&mut app, &Theme::no_color(), width, height));
            assert!(screen.contains("line 89 of the reason") && screen.contains("chennai analyze"), "{width}x{height}");
        }
    }
}
