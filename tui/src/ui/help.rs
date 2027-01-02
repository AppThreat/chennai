//! The overview of all keys, made from the table that the key handler uses, and of what can be
//! typed in the REPL.

use super::draw::{cut, key_chip, keys, popup, recede, spans_width, width_of};
use super::{render_scrollbar, theme::Theme};
use crate::app::{App, help_text};
use crate::keys::{Action, BINDINGS, Context};
use crate::views::{View, wrap};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};

/// The width of the column with the keys.
const KEYS: usize = 15;
/// From this many columns of text on, the keys stand in two columns.
const TWO: usize = 100;
/// The columns between the two.
const BETWEEN: usize = 4;
/// Where the descriptions of the commands of the REPL begin, in the text and on screen.
const COMMAND: usize = 31;
/// The heading over the words for the REPL, which are not keys.
const WORDS: &str = "Words for the REPL that open a view";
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
    rows.push(Row::Heading(WORDS.into()));
    entry(&mut rows, "findings".into(), "What the rules found");
    entry(&mut rows, ":triage".into(), "The undecided findings one at a time");
    entry(&mut rows, ":compare".into(), "What the latest scan or audit found that the one before it did not");
    entry(&mut rows, ":review".into(), "A review of your changes, or of what is named after it, such as 26 for a pull request");
    entry(&mut rows, ":fuzz".into(), "Readers of input that are worth fuzzing, and the runs with what they found");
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
    // The status line stays as it is, it says what the keys do.
    let above = Rect { height: screen.height.saturating_sub(1), ..screen };
    recede(frame, theme, above);
    let width = screen.width.saturating_sub(4).max(screen.width.min(80)).min(132);
    let area = Rect { x: (screen.width - width) / 2, width, ..above };
    let title = Span::styled(" Keys and commands ", Style::default().fg(theme.text).add_modifier(Modifier::BOLD));
    let mut hints = vec![Span::raw(" ")];
    hints.extend(keys(theme, &[("\u{2191}\u{2193}", "scroll"), ("Esc", "close")]));
    hints.push(Span::raw(" "));
    let block = popup(theme).title(Line::from(title)).title_bottom(Line::from(hints).right_aligned());
    let inner = block.inner(area);
    let text = Rect { x: inner.x + 1, width: inner.width.saturating_sub(2), ..inner };
    let lines = lines(app, theme, text.width as usize);
    let (viewport, total) = (inner.height as usize, lines.len());
    let top = top.min(total.saturating_sub(viewport));
    app.help = Some(top);
    frame.render_widget(Clear, area);
    frame.render_widget(block, area);
    let shown: Vec<Line> = lines.into_iter().skip(top).take(viewport).collect();
    frame.render_widget(Paragraph::new(shown), text);
    render_scrollbar(frame, area, theme, total, top, viewport);
}

/// The whole overview as lines of `width` columns: the sections of the keys, in two columns where
/// there is room, and under them what can be typed in the REPL.
fn lines(app: &App, theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let two = width >= TWO;
    let column = if two { (width - BETWEEN) / 2 } else { width };
    let mut sections: Vec<Vec<Line<'static>>> = vec![Vec::new()];
    let mut typed = Vec::new();
    let mut words = false;
    // The keys of an entry and the lines of what it does.
    let mut entry: Option<(String, Vec<String>)> = None;
    for row in rows(app, column) {
        match row {
            Row::Entry(keys, what) => {
                if keys.is_empty()
                    && let Some((_, lines)) = &mut entry
                {
                    lines.push(what);
                    continue;
                }
                if let Some((keys, what)) = entry.replace((keys, vec![what])) {
                    sections.last_mut().unwrap().extend(entry_lines(theme, &keys, &what, words));
                }
            }
            other => {
                if let Some((keys, what)) = entry.take() {
                    sections.last_mut().unwrap().extend(entry_lines(theme, &keys, &what, words));
                }
                match other {
                    Row::Heading(text) => {
                        words = text == WORDS;
                        sections.last_mut().unwrap().push(section_line(theme, &text, column));
                    }
                    Row::Gap => sections.push(Vec::new()),
                    Row::Text(text) => typed.extend(command_lines(theme, &text, width)),
                    Row::Entry(..) => {}
                }
            }
        }
    }
    sections.retain(|s| !s.is_empty());

    let mut lines = Vec::new();
    if two {
        // The sections stay in their order, and the columns are as even as that lets them be.
        let height = |some: &[Vec<Line>]| some.iter().map(|s| s.len() + 1).sum::<usize>();
        let cut_at = (0..=sections.len())
            .min_by_key(|&at| height(&sections[..at]).max(height(&sections[at..])))
            .unwrap_or(0);
        let second = sections.split_off(cut_at);
        let column_of = |sections: Vec<Vec<Line<'static>>>| {
            sections.into_iter().flat_map(|s| s.into_iter().chain([Line::default()])).collect::<Vec<_>>()
        };
        let (left, right) = (column_of(sections), column_of(second));
        let count = left.len().max(right.len());
        let (mut left, mut right) = (left.into_iter(), right.into_iter());
        for _ in 0..count {
            let mut spans = left.next().map_or_else(Vec::new, |l| l.spans);
            let pad = (column + BETWEEN).saturating_sub(spans_width(&spans));
            spans.push(Span::raw(" ".repeat(pad)));
            spans.extend(right.next().map_or_else(Vec::new, |l| l.spans));
            lines.push(Line::from(spans));
        }
    } else {
        for section in sections {
            lines.extend(section);
            lines.push(Line::default());
        }
    }
    lines.extend(typed);
    lines
}

/// The heading of a section: its name in bold and a rule to the end of the column.
fn section_line(theme: &Theme, name: &str, width: usize) -> Line<'static> {
    let name = cut(name, width);
    let rest = width.saturating_sub(width_of(&name) + 1);
    Line::from(vec![
        Span::styled(name, Style::default().fg(theme.text).add_modifier(Modifier::BOLD)),
        Span::raw(" "),
        Span::styled("\u{2500}".repeat(rest), Style::default().fg(theme.line)),
    ])
}

/// The keys of an entry as chips beside what they do. Keys that do not fit beside each other
/// share a chip or go on under each other. A word of the REPL is no key and has no chip.
fn entry_lines(theme: &Theme, shown: &str, what: &[String], word: bool) -> Vec<Line<'static>> {
    let mut chips: Vec<Vec<Span<'static>>> = Vec::new();
    if word {
        chips.push(vec![Span::styled(cut(shown, KEYS), Style::default().fg(theme.secondary))]);
    } else {
        // "1 to 9" is one range and not three keys.
        let names: Vec<&str> = match shown.contains(" to ") {
            true => vec![shown],
            false => shown.split_whitespace().collect(),
        };
        for name in &names {
            let chip = key_chip(theme, name);
            match chips.last_mut() {
                Some(line) if spans_width(line) + 1 + chip.width() <= KEYS => {
                    line.push(Span::raw(" "));
                    line.push(chip);
                }
                _ => chips.push(vec![chip]),
            }
        }
        // Keys that would take a second row as chips of their own share one, where that fits.
        if chips.len() > 1 && width_of(shown) + 2 <= KEYS {
            chips = vec![vec![key_chip(theme, shown)]];
        }
    }
    let count = chips.len().max(what.len());
    let mut chips = chips.into_iter();
    (0..count)
        .map(|i| {
            let mut spans = chips.next().unwrap_or_default();
            let pad = (KEYS + 1).saturating_sub(spans_width(&spans));
            spans.push(Span::raw(" ".repeat(pad)));
            spans.push(Span::styled(what.get(i).cloned().unwrap_or_default(), Style::default().fg(theme.text)));
            Line::from(spans)
        })
        .collect()
}

/// A line of the help about the REPL: a heading, or a command with what it does, which goes on
/// under itself where it is longer than the box is wide.
fn command_lines(theme: &Theme, line: &str, width: usize) -> Vec<Line<'static>> {
    let dim = Style::default().fg(theme.dim);
    if line.is_empty() {
        return vec![Line::default()];
    }
    if !line.starts_with(' ') {
        return vec![section_line(theme, line.trim_end_matches(':'), width)];
    }
    let body = &line[2.min(line.len())..];
    // A command is followed by two spaces or more. A remark in brackets or one that goes on from
    // the line before is not a command.
    let split = (!body.starts_with([' ', '('])).then(|| body.find("  ")).flatten();
    let Some(at) = split else {
        let room = width.saturating_sub(2).max(1);
        // A remark is dim. A command that is too long for its column stands as it is.
        let style = if body.starts_with([' ', '(']) { dim } else { Style::default().fg(theme.text) };
        return wrap(body.trim_start(), room).into_iter().map(|l| Line::styled(format!("  {l}"), style)).collect();
    };
    let (command, what) = (&body[..at], body[at..].trim_start());
    let column = COMMAND.min(width / 2).max(width_of(command).min(width / 2) + 2);
    wrap(what, width.saturating_sub(column + 2).max(8))
        .into_iter()
        .enumerate()
        .map(|(i, what)| {
            let command = if i == 0 { cut(command, column) } else { String::new() };
            let pad = column.saturating_sub(width_of(&command));
            Line::from(vec![
                Span::raw("  "),
                Span::styled(command, Style::default().fg(theme.secondary)),
                Span::raw(" ".repeat(pad)),
                Span::styled(what, Style::default().fg(theme.text)),
            ])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Summary;
    use crate::ui::testing::{SIZES, drawn, lines_of};
    use ratatui::style::Color;

    fn open() -> App {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.help = Some(0);
        app
    }

    #[test]
    fn every_line_fits_the_box_and_two_columns_stand_where_there_is_room() {
        for (width, height) in SIZES {
            let mut app = open();
            let screen = lines_of(&drawn(&mut app, &Theme::dark(), width, height));
            assert!(screen[0].contains("\u{256d} Keys and commands"), "{width}: {}", screen[0]);
            // The first heading has another one beside it.
            let headings = screen.iter().any(|l| l.contains("Anywhere") && l.matches(" \u{2500}\u{2500}\u{2500}").count() >= 2);
            assert_eq!(headings, width >= 120, "{width}x{height}: {screen:#?}");
            assert!(screen.iter().any(|l| l.contains(" Ctrl+P ")));
            let width = width.min(132) as usize - 2;
            for line in lines(&app, &Theme::dark(), width) {
                assert!(line.width() <= width, "{line}");
            }
        }
    }

    #[test]
    fn every_key_and_command_is_still_in_the_overview_and_the_end_is_reached() {
        for (width, height) in SIZES {
            let mut app = open();
            let all: String = lines(&app, &Theme::dark(), 76).iter().map(|l| l.to_string()).collect::<Vec<_>>().join("\n");
            for binding in BINDINGS {
                assert!(binding.shown().split_whitespace().all(|key| all.contains(key)), "{}", binding.shown());
            }
            assert!(all.contains("atom.file") && all.contains(":conversations"));
            app.scroll_help(Action::Bottom);
            let screen = lines_of(&drawn(&mut app, &Theme::dark(), width, height));
            let total = lines(&app, &Theme::dark(), width.saturating_sub(4).clamp(80, 132) as usize - 4).len();
            assert_eq!(app.help, Some(total.saturating_sub(height as usize - 3)), "{screen:#?}");
        }
    }

    #[test]
    fn it_is_drawn_without_color_when_there_are_none() {
        let mut app = open();
        let screen = drawn(&mut app, &Theme::no_color(), 120, 40);
        assert!(screen.content().iter().all(|c| (c.fg, c.bg) == (Color::Reset, Color::Reset)));
    }
}
