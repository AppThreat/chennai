//! The line at the bottom.

use super::draw::{accent_chip, keys, spans_width};
use super::theme::Theme;
use crate::app::{App, InitPhase, Panel};
use crate::keys as bindings;
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// The columns that a message gets before the hints for keys take them.
const MESSAGE: usize = 40;

/// Where the keys go and the three most useful keys there, then what is going on.
pub(super) fn render_status(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    let (place, shortcuts) = bindings::hints(app);
    let text = match app.status.is_empty() && matches!(app.init_phase, InitPhase::Starting) {
        true => "Initialising...".to_string(),
        false => one_line(&app.status),
    };
    let mut shortcuts: Vec<(&str, &str)> = shortcuts.iter().map(|(key, what)| (key.as_str(), *what)).collect();
    // The message keeps some room: first the longer hint on the right gives way, then keys.
    let room = area.width as usize;
    // That the code changed is said quietly, before what was done last, in fewer words where the
    // line is narrow.
    let changed = (app.code_changed() && app.analysis.note.is_none()).then(|| {
        // `S` is a key of the panels, and is a letter in the REPL.
        let key = app.focus != Panel::Repl && app.round.is_none();
        let scans = if key { "S scans again" } else { ":analyze scans again" };
        let since = if room >= 120 { " since the analysis" } else { "" };
        format!("code changed{since}, {scans}   ")
    });
    let message = text.chars().count().min(MESSAGE) + changed.as_ref().map_or(0, |said| said.len());
    let used = |shortcuts: &[(&str, &str)]| place.len() + 3 + spans_width(&keys(theme, shortcuts)) + 3;
    let mut hint: &[(&str, &str)] = &[("?", "keys"), ("^P", "search")];
    if used(&shortcuts) + message + spans_width(&keys(theme, hint)) + 1 > room {
        hint = &hint[..1];
    }
    while shortcuts.len() > 1 && used(&shortcuts) + message + spans_width(&keys(theme, hint)) + 1 > room {
        shortcuts.pop();
    }

    let mut spans = vec![accent_chip(theme, place), Span::raw(" ")];
    spans.extend(keys(theme, &shortcuts));
    spans.push(Span::raw("   "));
    if let Some(said) = changed {
        spans.push(Span::styled(said, Style::default().fg(theme.medium)));
    }
    spans.push(Span::styled(text, Style::default().fg(theme.dim)));

    let hint = Line::from(keys(theme, hint));
    let width = hint.width() as u16 + 1;
    let [status, right] = Layout::horizontal([Constraint::Min(0), Constraint::Length(width)]).areas(area);
    frame.render_widget(Paragraph::new(Line::from(spans)), status);
    frame.render_widget(Paragraph::new(hint).alignment(Alignment::Right), right);
}

#[cfg(test)]
mod tests {
    use crate::app::{App, Panel};
    use crate::model::{FlowSet, ResultTable, Summary};
    use crate::ui::testing::{SIZES, drawn, lines_of};
    use crate::ui::theme::Theme;

    /// The words of a line, one space between them.
    fn words(line: &str) -> String {
        line.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn a_message_is_seen_on_a_narrow_terminal() {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.focus = Panel::Repl;
        app.status = "agent not enabled".into();
        for (width, height) in SIZES {
            let last = lines_of(&drawn(&mut app, &Theme::dark(), width, height)).pop().unwrap();
            assert!(last.contains("agent not enabled") && words(&last).contains("REPL Enter run"), "{width}: {last}");
        }
    }

    #[test]
    fn the_last_line_says_where_the_keys_go_and_which_to_use() {
        for (width, height) in SIZES {
            let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
            let last = |app: &mut App| lines_of(&drawn(app, &Theme::dark(), width, height)).pop().unwrap();
            assert!(words(&last(&mut app)).starts_with("Summary Enter open Tab next panel v next view"));
            app.focus = Panel::Repl;
            assert!(words(&last(&mut app)).starts_with("REPL Enter run"), "{width}");
            app.focus = Panel::Output;
            app.settle(crate::app::Outcome::Table(ResultTable::default(), None));
            assert!(words(&last(&mut app)).starts_with("Table Enter details / filter"), "{}", last(&mut app));
            app.settle(crate::app::Outcome::Flows(FlowSet::default()));
            assert!(words(&last(&mut app)).starts_with("Flows Enter steps"), "{}", last(&mut app));
            app.help = Some(0);
            assert!(words(&last(&mut app)).starts_with("Keys"));
            assert!(words(&last(&mut app)).ends_with("? keys") || words(&last(&mut app)).ends_with("^P search"));
        }
    }
}
