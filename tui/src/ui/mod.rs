//! Rendering: the bar at the top, the panels (Summary and Output), the input box and the status
//! line.

pub(crate) mod agent;
mod bar;
mod code;
mod detail;
pub(crate) mod draw;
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
use repl::{input_height, render_completion_popup, render_repl};
use status::render_status;
use summary::render_summary;
use table::render_output_table;
use detail::render_node_detail;
use theme::Theme;

use ratatui::layout::{Constraint, Direction, Layout, Margin, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Cell, Row, Scrollbar, ScrollbarOrientation, ScrollbarState};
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
    let input = input_height(app, area);

    // Atom-supported languages have the Summary panel. Once a result is showing, the bar at the
    // top stands for it, and it opens again when it has the focus (Tab or a click on the bar).
    // The other projects have no such panel.
    let collapsed = !app.non_atom && app.focus != Panel::Summary && app.screen() != Screen::Start;
    let summary = !app.non_atom && !collapsed;
    let [bar, top, output, repl, status] = Layout::vertical([
        Constraint::Length(1),
        if summary { Constraint::Percentage(42) } else { Constraint::Length(0) },
        Constraint::Min(6),
        Constraint::Length(input),
        Constraint::Length(1),
    ])
    .areas(area);

    if summary {
        app.panel_rects.push((Panel::Summary, top));
    } else if collapsed {
        app.panel_rects.push((Panel::Summary, bar));
    }
    app.panel_rects.push((Panel::Output, output));
    app.panel_rects.push((Panel::Repl, repl));

    bar::render(frame, app, theme, bar, collapsed);
    if summary {
        render_summary(frame, app, theme, top);
    } else {
        app.summary_rows_area = None; // no rows to hit-test while it is not shown
    }
    render_output(frame, app, theme, output);
    render_repl(frame, app, theme, repl);
    render_status(frame, app, theme, status);
    // Drawn last so it overlays the panels below the REPL input.
    render_completion_popup(frame, app, theme);
}

/// A panel of its own, with the border and title that all panels have.
fn panel_block<'a>(title: String, focused: bool, theme: &Theme) -> Block<'a> {
    draw::border(theme, focused).title(Line::styled(title, draw::title_style(theme, focused)))
}

/// Render a vertical scrollbar on the right edge of `area` when content overflows.
fn render_scrollbar(frame: &mut Frame, area: Rect, theme: &Theme, len: usize, pos: usize, viewport: usize) {
    if len <= viewport {
        return;
    }
    let mut state = ScrollbarState::new(len).position(pos).viewport_content_length(viewport);
    // A thin thumb on the border, without a track.
    let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
        .begin_symbol(None)
        .end_symbol(None)
        .track_symbol(None)
        .thumb_symbol("\u{2590}")
        .thumb_style(Style::default().fg(theme.line));
    frame.render_stateful_widget(bar, area.inner(Margin { vertical: 1, horizontal: 0 }), &mut state);
}

fn header_row<'a>(cols: &[&str], theme: &Theme) -> Row<'a> {
    Row::new(
        cols.iter()
            .map(|c| Cell::from(c.to_string()).style(Style::default().fg(theme.text).add_modifier(Modifier::BOLD)))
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

/// `text` in at most `max` columns. A path keeps its end, where the file name and the line are,
/// and other text keeps its beginning.
fn shorten(text: &str, max: usize) -> String {
    let path = text.contains(['/', '\\']) && !text.contains(char::is_whitespace);
    match path {
        true => draw::cut_start(text, max),
        false => draw::cut(text, max),
    }
}

/// Cut a string to `max` columns, with an ellipsis when it is shortened.
fn truncate(s: &str, max: usize) -> String {
    draw::cut(s, max)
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
            assert!(lines[1].starts_with('┏'), "{width}x{height}: {}", lines[1]);
            let row = lines.iter().position(|l| l.contains("Files") && l.starts_with('┃')).unwrap();
            let cell = &screen[(2u16, row as u16)];
            assert!(cell.modifier.contains(Modifier::REVERSED | Modifier::BOLD));
        }
    }

    #[test]
    fn a_light_theme_draws_the_input_in_its_own_colors() {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.focus = Panel::Repl;
        let theme = Theme::light();
        let screen = drawn(&mut app, &theme, 80, 24);
        let prompt = screen.content().iter().find(|c| c.symbol() == REPL_PROMPT.trim()).unwrap();
        assert_eq!(prompt.fg, theme.accent);
        let dark = Theme::dark();
        assert!(screen.content().iter().all(|c| c.fg != dark.accent && c.bg != dark.raised));
    }
}
