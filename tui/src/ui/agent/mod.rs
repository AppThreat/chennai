//! The answer of the agent, as it arrives and after it is done: the transcript with its footer,
//! what is shown before anything was asked, and the starter questions.

mod entries;
mod lines;
mod links;
mod starters;
#[cfg(test)]
mod tests;

pub(crate) use lines::Lines;
pub(super) use starters::render_starters;

use super::draw::{Framed, apart, cut, empty_state, frame_panels, keys, spans_width, spinner};
use super::markdown::is_table_line;
use super::{render_scrollbar, theme::Theme};
use crate::agent::markdown::visible;
use crate::app::{AgentEntry, App};
use lines::{Source, update_lines};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// Braille spinner frames for the "running" indicator.
pub(super) const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub(super) fn render_agent_transcript(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, focused: bool) {
    let panel = Framed::new(area, " Agent ", focused);
    let outer_inner = panel.inner();
    frame_panels(frame, theme, &[panel]);

    if outer_inner.height == 0 || outer_inner.width == 0 {
        return;
    }

    // Reserve the bottom row for a progress and usage footer once a run has started.
    let show_footer = app.chat.active || !app.chat.transcript.is_empty();
    let (inner, footer) = if show_footer && outer_inner.height >= 2 {
        // A free line above the footer, where the panel is high enough to spare it.
        let taken = if outer_inner.height >= 10 { 2 } else { 1 };
        (
            Rect { height: outer_inner.height - taken, ..outer_inner },
            Some(Rect { y: outer_inner.bottom() - 1, height: 1, ..outer_inner }),
        )
    } else {
        (outer_inner, None)
    };
    if let Some(footer_area) = footer {
        let line = agent_footer_line(app, theme, footer_area.width as usize);
        frame.render_widget(Paragraph::new(line), footer_area);
    }

    // Record the content area for mouse scroll hit-testing.
    app.agent_transcript_area = Some(inner);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let viewport = inner.height as usize;
    app.chat.viewport = viewport;

    if app.chat.transcript.is_empty() {
        render_nothing_yet(frame, app, theme, inner);
        return;
    }

    // Only the lines of what is on screen are made. `agent_scroll` is the index of the top
    // line, counted with what is known or guessed about the height of the entries above it.
    let width = inner.width as usize;
    update_lines(app, theme, width);
    // Set aside, so that the transcript can be read while the cache is changed.
    let mut cache = std::mem::take(&mut app.chat.lines);
    let window =
        cache.window(&Source::of(app, theme, width), viewport, app.chat.auto_scroll, app.chat.scroll);
    app.chat.lines = cache;
    // The lines are made for this width, so nothing is wrapped here.
    frame.render_widget(Paragraph::new(window.lines), inner);
    links::mark(frame, app, inner);

    // Record the extent so the scroll handlers can clamp on the next event.
    app.chat.auto_scroll = window.follow;
    app.chat.total_lines = window.total;
    app.chat.scroll = window.top;

    render_scrollbar(frame, area, theme, window.total, window.top, viewport);
}

/// What the panel says before there is a line of an answer.
fn render_nothing_yet(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    if app.chat.read_only {
        let detail = ["What is asked in chennai is shown here as it is answered.".to_string()];
        empty_state(frame, theme, area, "Nothing was asked yet", &detail, &[("q", "close")], 0);
    } else if app.chat.active {
        // The footer has the spinner and the key that stops it.
        let detail = ["The answer is shown here as it arrives.".to_string()];
        empty_state(frame, theme, area, "Waiting for the agent", &detail, &[], 0);
    } else {
        let headline = "Ask the agent about this project";
        let detail =
            ["Type a question below, or a command such as /security-review or /explain.".to_string()];
        empty_state(frame, theme, area, headline, &detail, &[("Enter", "ask"), ("^P", "search")], 0);
    }
}

/// Markdown of a model as lines, for a panel of `width` columns.
pub(super) fn answer_lines(text: &str, theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    entries::markdown_lines(&mut lines, text, theme, width);
    lines
}

/// How much of `text`, which starts outside a code block, reads the same whatever follows: up to
/// the last whole line after which no code block and no table is open.
fn settled(text: &str) -> usize {
    let (mut at, mut settled, mut in_block) = (0, 0, false);
    for line in text.split_inclusive('\n') {
        at += line.len();
        let Some(line) = line.strip_suffix('\n') else { break };
        let mut table = false;
        for shown in visible(line).split('\n') {
            let fence = shown.trim_start().starts_with("```");
            in_block ^= fence;
            table = !fence && !in_block && is_table_line(shown);
        }
        if !in_block && !table {
            settled = at;
        }
    }
    settled
}


/// Where `chars` are broken into rows of at most `width` columns, after a space where there is
/// one. The space at a break belongs to no row. A width below 8 breaks nothing.
pub(super) fn breaks(chars: &[char], width: usize) -> Vec<(usize, usize)> {
    let mut rows = Vec::new();
    let mut start = 0;
    if width >= 8 {
        while start < chars.len() {
            let (mut end, mut taken) = (start, 0);
            while end < chars.len() {
                taken += columns(chars[end]);
                if taken > width && end > start {
                    break;
                }
                end += 1;
            }
            if end == chars.len() {
                break;
            }
            match chars[start..=end].iter().rposition(|&c| c == ' ') {
                Some(space) if space > 0 => {
                    rows.push((start, start + space));
                    start += space + 1;
                }
                _ => {
                    rows.push((start, end));
                    start = end;
                }
            }
        }
    }
    if start < chars.len() || rows.is_empty() {
        rows.push((start, chars.len()));
    }
    rows
}

fn columns(c: char) -> usize {
    match c.is_ascii() {
        true => 1,
        // It makes the character before it two columns wide.
        _ if c == '\u{fe0f}' => 1,
        false => super::draw::width_of(c.encode_utf8(&mut [0; 4])),
    }
}

/// Wrap a long line at word boundaries to fit within `width` columns.
/// Returns multiple lines when the input exceeds the width.
pub(super) fn wrap_line(line: &str, width: usize) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    breaks(&chars, width).into_iter().map(|(s, e)| chars[s..e].iter().collect()).collect()
}

/// Format a count with `k`/`m` suffixes so token meters read `1.2k` / `3.4m`
/// instead of raw integers. Values under 1000 are shown verbatim, and a trailing
/// `.0` is trimmed (`2.0k` → `2k`).
pub(super) fn humanize_count(n: u32) -> String {
    fn scaled(v: f64, suffix: &str) -> String {
        let s = format!("{v:.1}");
        let s = s.strip_suffix(".0").map(str::to_string).unwrap_or(s);
        format!("{s}{suffix}")
    }
    let f = n as f64;
    if f >= 1_000_000.0 {
        scaled(f / 1_000_000.0, "m")
    } else if f >= 1_000.0 {
        scaled(f / 1_000.0, "k")
    } else {
        n.to_string()
    }
}

/// The line under the transcript: the tool that runs or how the run ended, the tokens that were
/// used, and at the right the key that matters now.
pub(super) fn agent_footer_line(app: &App, theme: &Theme, width: usize) -> Line<'static> {
    let dim = Style::default().fg(theme.dim);
    let mut left: Vec<Span> = vec![Span::raw("  ")];
    let part = |spans: &mut Vec<Span<'static>>, text: String, style: Style| {
        if spans.len() > 1 {
            spans.push(Span::styled("  \u{b7}  ", Style::default().fg(theme.faint)));
        }
        spans.push(Span::styled(text, style));
    };
    let last = app.chat.transcript.last();
    if app.chat.active {
        let turning = spinner(app.chat.spinner);
        part(&mut left, format!("{turning} working"), Style::default().fg(theme.accent));
        if let Some(tool) = &app.chat.last_tool {
            part(&mut left, cut(&visible(tool), width / 3), dim);
        }
    } else if matches!(last, Some(AgentEntry::StopReason(r)) if r == "cancelled") {
        part(&mut left, "cancelled".into(), dim);
    } else if !matches!(last, Some(AgentEntry::Done)) {
        // After a run that is done the transcript says so itself.
        part(&mut left, "\u{2713} done".into(), Style::default().fg(theme.ok));
    }
    if app.chat.total_in > 0 || app.chat.total_out > 0 {
        let used = format!(
            "\u{3a3} {} in / {} out",
            humanize_count(app.chat.total_in),
            humanize_count(app.chat.total_out)
        );
        part(&mut left, used, dim);
    }
    let shortcuts: &[(&str, &str)] = match (app.chat.read_only, app.chat.active) {
        (true, _) => &[("t", "thinking"), ("q", "close")],
        (false, true) => &[("Esc", "stop")],
        (false, false) => &[("t", "thinking")],
    };
    let mut right = keys(theme, shortcuts);
    right.push(Span::raw(" "));
    if spans_width(&left) + spans_width(&right) >= width {
        return Line::from(left);
    }
    Line::from(apart(left, right, width))
}
