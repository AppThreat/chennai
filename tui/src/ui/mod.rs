//! Rendering: three stacked panels (Summary, REPL, Output) plus a status bar.

pub(crate) mod agent;
mod code;
mod detail;
mod failure;
pub mod findings;
mod flows;
pub mod help;
mod markdown;
pub mod palette;
mod repl;
pub mod sessions;
mod status;
mod summary;
mod table;
pub mod theme;

use crate::app::{App, Panel, Screen};
use agent::render_agent_transcript;
use flows::render_flows;
use repl::{render_completion_popup, render_repl};
use status::render_status;
use summary::{render_summary, render_summary_collapsed};
use table::render_output_table;
use detail::render_node_detail;
use theme::Theme;

use ratatui::layout::{Constraint, Direction, Layout, Margin, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Row, Scrollbar, ScrollbarOrientation, ScrollbarState};
use ratatui::Frame;

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme) {
    render_in(frame, app, theme, frame.area());
}

/// Draw a session into `area`, which is the screen or what a strip of sessions leaves of it. What
/// lies over the session, such as the palette, may cover the whole screen.
pub fn render_in(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    render_panels(frame, app, theme, area);
    // Drawn last, over the panels.
    palette::render(frame, app, theme);
    help::render(frame, app, theme);
}

fn render_panels(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    app.panel_rects.clear();

    if app.non_atom {
        // Non-atom mode: hide the atom summary panel, put the agent/repl panel at the bottom.
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(6),    // output (full remaining space)
                Constraint::Length(4), // repl (agent panel) at the bottom
                Constraint::Length(1), // status
            ])
            .split(area);

        app.panel_rects.push((Panel::Output, chunks[0]));
        app.panel_rects.push((Panel::Repl, chunks[1]));

        render_output(frame, app, theme, chunks[0]);
        render_repl(frame, app, theme, chunks[1]);
        render_status(frame, app, theme, chunks[2]);
        render_completion_popup(frame, app, theme);
        return;
    }

    // Atom-supported languages: three-panel layout (Summary, Output, REPL bottom).
    // Once a result is showing, the Summary panel collapses to a single line to give the result
    // more room; it expands again whenever it has focus (Tab or a click lands on it).
    let summary_collapsed = app.focus != Panel::Summary && app.screen() != Screen::Start;
    let summary_constraint = if summary_collapsed {
        Constraint::Length(1)
    } else {
        Constraint::Percentage(42)
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            summary_constraint,    // summary (collapsible)
            Constraint::Min(6),    // output
            Constraint::Length(4), // repl at the bottom
            Constraint::Length(1), // status
        ])
        .split(area);

    app.panel_rects.push((Panel::Summary, chunks[0]));
    app.panel_rects.push((Panel::Output, chunks[1]));
    app.panel_rects.push((Panel::Repl, chunks[2]));

    if summary_collapsed {
        render_summary_collapsed(frame, app, theme, chunks[0]);
    } else {
        render_summary(frame, app, theme, chunks[0]);
    }
    render_output(frame, app, theme, chunks[1]);
    render_repl(frame, app, theme, chunks[2]);
    render_status(frame, app, theme, chunks[3]);
    // Drawn last so it overlays the panels below the REPL input.
    render_completion_popup(frame, app, theme);
}

fn panel_block<'a>(title: String, focused: bool, theme: &Theme) -> Block<'a> {
    let border = if focused { theme.accent } else { theme.muted };
    let (kind, weight) = match focused {
        true => (BorderType::Thick, Modifier::BOLD),
        false => (BorderType::Plain, Modifier::empty()),
    };
    Block::default()
        .borders(Borders::ALL)
        .border_type(kind)
        .title(title)
        .border_style(Style::default().fg(border))
        .title_style(Style::default().fg(if focused { theme.accent } else { theme.header }).add_modifier(weight))
}

/// Render a vertical scrollbar on the right edge of `area` when content overflows.
fn render_scrollbar(frame: &mut Frame, area: Rect, theme: &Theme, len: usize, pos: usize, viewport: usize) {
    if len <= viewport {
        return;
    }
    let mut state = ScrollbarState::new(len).position(pos).viewport_content_length(viewport);
    let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
        .begin_symbol(None)
        .end_symbol(None)
        .style(Style::default().fg(theme.muted));
    frame.render_stateful_widget(bar, area.inner(Margin { vertical: 1, horizontal: 0 }), &mut state);
}

fn header_row<'a>(cols: &[&str], theme: &Theme) -> Row<'a> {
    Row::new(
        cols.iter()
            .map(|c| Cell::from(c.to_string()).style(Style::default().fg(theme.header).add_modifier(Modifier::BOLD)))
            .collect::<Vec<_>>(),
    )
}

fn row_style(selected: bool, focused: bool, theme: &Theme) -> Style {
    theme.row(selected, focused)
}

fn render_output(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output;
    app.table_header_cells.clear();
    let screen = app.screen();
    if screen != Screen::Start {
        app.starter_questions_area = None;
    }

    // The findings say why there is no analysis. Without them the panel says it.
    if screen == Screen::Start
        && let Some(why) = app.start_problem()
    {
        app.starter_questions_area = None;
        failure::render_start_problem(frame, app, theme, area, &why);
        return;
    }

    match screen {
        Screen::Failure => failure::render(frame, app, theme, area),
        Screen::Findings => findings::render(frame, app, theme, area),
        Screen::Agent => render_agent_transcript(frame, app, theme, area, focused),
        // A flow result takes over the Output panel as a view of its own.
        Screen::Flows => render_flows(frame, app, theme, area, focused),
        // When a node detail panel is open, split horizontally 40/60.
        Screen::Table if app.detail.is_some() => {
            let halves = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
                .split(area);
            render_output_table(frame, app, theme, halves[0]);
            render_node_detail(frame, app, theme, halves[1]);
        }
        Screen::Table | Screen::Start => render_output_table(frame, app, theme, area),
    }
}

/// `text` in at most `max` characters. A path keeps its end, where the file name and the line
/// are, and other text keeps its beginning.
fn shorten(text: &str, max: usize) -> String {
    let length = text.chars().count();
    let path = text.contains(['/', '\\']) && !text.contains(char::is_whitespace);
    if length <= max || !path {
        return truncate(text, max);
    }
    std::iter::once('…').chain(text.chars().skip(length + 1 - max.max(1))).collect()
}

/// Truncate a string to `max` display chars, appending an ellipsis when shortened.
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod testing {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;

    /// The sizes that screens are checked at.
    pub const SIZES: [(u16, u16); 3] = [(80, 24), (120, 40), (200, 60)];

    pub fn drawn(app: &mut App, theme: &Theme, width: u16, height: u16) -> Buffer {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| render(f, app, theme)).unwrap();
        terminal.backend().buffer().clone()
    }

    pub fn text_of(buffer: &Buffer) -> String {
        buffer.content().iter().map(|c| c.symbol()).collect()
    }

    /// The screen, one line for each row.
    pub fn lines_of(buffer: &Buffer) -> Vec<String> {
        buffer.content().chunks(buffer.area.width as usize).map(|row| row.iter().map(|c| c.symbol()).collect()).collect()
    }

    pub fn rendered_text(app: &mut App) -> String {
        text_of(&drawn(app, &Theme::dark(), 100, 40))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::testing::{SIZES, drawn, lines_of, rendered_text};
    use super::repl::REPL_PROMPT;
    use ratatui::style::Color;
    use crate::model::{Summary, SummaryRow};

    #[test]
    fn renders_three_panels_with_repl_prompt() {
        let summary = Summary {
            language: "JSSRC".into(),
            version: "0.1".into(),
            rows: vec![
                SummaryRow { label: "Files".into(), count: 8 },
                SummaryRow { label: "Methods".into(), count: 349 },
            ],
        };
        let mut app = App::new(None, "js-app.atom".into(), summary, None);
        let text = rendered_text(&mut app);
        assert!(text.contains("Summary"));
        assert!(text.contains("REPL"));
        assert!(text.contains("Output"));
        assert!(text.contains(REPL_PROMPT.trim()));
        assert!(text.contains("Files"));
        assert!(text.contains("349"));
    }

    #[test]
    fn a_path_that_is_too_long_keeps_its_file_name() {
        assert_eq!(shorten("src/main/java/org/shop/Orders.java:12", 17), "…p/Orders.java:12");
        assert_eq!(shorten("a/b.c", 16), "a/b.c");
        assert_eq!(shorten("a long sentence with a/b in it", 10), "a long se…");
    }

    #[test]
    fn without_colors_nothing_is_drawn_in_color_and_the_focus_and_the_choice_still_show() {
        let theme = Theme::no_color();
        for (width, height) in SIZES {
            let summary = Summary {
                language: "JSSRC".into(),
                version: "1".into(),
                rows: vec![SummaryRow { label: "Files".into(), count: 8 }, SummaryRow { label: "Methods".into(), count: 3 }],
            };
            let mut app = App::new(None, "x.atom".into(), summary, None);
            app.repl.record("atom.file", "done".into(), true);
            let screen = drawn(&mut app, &theme, width, height);
            for cell in screen.content() {
                assert_eq!((cell.fg, cell.bg), (Color::Reset, Color::Reset), "{:?}", cell.symbol());
            }
            // The thick border is the one of the focused panel, and the chosen row is reversed.
            let lines = lines_of(&screen);
            assert!(lines[0].starts_with('┏'), "{width}x{height}: {}", lines[0]);
            let row = lines.iter().position(|l| l.contains("Files")).unwrap();
            let cell = &screen[(2u16, row as u16)];
            assert!(cell.modifier.contains(Modifier::REVERSED | Modifier::BOLD));
        }
    }

    #[test]
    fn a_light_theme_draws_the_input_in_its_own_colors() {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        let theme = Theme::light();
        let screen = drawn(&mut app, &theme, 80, 24);
        assert!(screen.content().iter().any(|c| c.bg == theme.input_bg));
        assert!(screen.content().iter().all(|c| c.bg != Theme::dark().input_bg));
    }
}
