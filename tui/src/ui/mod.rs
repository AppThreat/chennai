//! Rendering: three stacked panels (Summary, REPL, Output) plus a status bar.

mod agent;
mod detail;
pub mod findings;
mod flows;
pub mod help;
mod markdown;
pub mod palette;
mod repl;
mod status;
mod summary;
mod table;
pub mod theme;

use crate::app::{App, Panel};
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
use ratatui::widgets::{Block, Borders, Cell, Row, Scrollbar, ScrollbarOrientation, ScrollbarState};
use ratatui::Frame;

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme) {
    render_panels(frame, app, theme);
    // Drawn last, over the panels.
    palette::render(frame, app, theme);
    help::render(frame, app, theme);
}

fn render_panels(frame: &mut Frame, app: &mut App, theme: &Theme) {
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
            .split(frame.area());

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
    let summary_collapsed =
        app.focus != Panel::Summary && (app.output.is_some() || app.flows.is_some() || app.agent_active || app.showing_findings());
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
        .split(frame.area());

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
    Block::default()
        .borders(Borders::ALL)
        .title(title)
        .border_style(Style::default().fg(border))
        .title_style(
            Style::default()
                .fg(if focused { theme.accent } else { theme.header })
                .add_modifier(Modifier::BOLD),
        )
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
    if selected {
        let bg = if focused { theme.selection_bg } else { theme.muted_selection_bg };
        Style::default().bg(bg).fg(theme.fg)
    } else {
        Style::default().fg(theme.fg)
    }
}

fn render_output(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output;
    app.table_header_cells.clear();

    // The findings are the first screen, and what shows when no other result does.
    if app.showing_findings() {
        app.starter_questions_area = None;
        findings::render(frame, app, theme, area);
        return;
    }

    // Agent transcript view takes priority when agent is or was active.
    if app.agent_active || (!app.agent_transcript.is_empty() && app.output.is_none() && app.flows.is_none()) {
        render_agent_transcript(frame, app, theme, area, focused);
        return;
    }

    // A flow result takes over the Output panel as a master/detail view.
    if app.flows.is_some() {
        render_flows(frame, app, theme, area, focused);
        return;
    }

    // When a node detail panel is open, split horizontally 60/40.
    if app.detail.is_some() {
        let halves = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
            .split(area);
        render_output_table(frame, app, theme, halves[0]);
        render_node_detail(frame, app, theme, halves[1]);
        return;
    }

    render_output_table(frame, app, theme, area);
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
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    pub fn rendered_text(app: &mut App) -> String {
        let theme = Theme::dark();
        let backend = TestBackend::new(100, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| render(f, app, &theme)).unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::testing::rendered_text;
    use super::repl::REPL_PROMPT;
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
}
