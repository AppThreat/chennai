//! The answer of the agent, as it arrives and after it is done.

use super::{markdown::*, panel_block, render_scrollbar, theme::Theme};
use crate::app::{tool_label, AgentEntry, App};
use ratatui::layout::{Margin, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;

/// Braille spinner frames for the "running" indicator.
pub(super) const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub(super) fn render_agent_transcript(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, focused: bool) {
    let title = if app.agent_active {
        // Advance the spinner each frame while the agent is working.
        app.agent_spinner = app.agent_spinner.wrapping_add(1);
        let spin = SPINNER_FRAMES[(app.agent_spinner / 2) % SPINNER_FRAMES.len()];
        format!(" Agent Transcript {spin} running… ")
    } else {
        " Agent Transcript ".to_string()
    };
    let block = panel_block(title, focused, theme);
    let outer_inner = block.inner(area);
    frame.render_widget(block, area);

    if outer_inner.height == 0 || outer_inner.width == 0 { return; }

    // Reserve the bottom row for a progress/usage footer once a run has started.
    let show_footer = app.agent_active || !app.agent_transcript.is_empty();
    let (inner, footer) = if show_footer && outer_inner.height >= 2 {
        (
            Rect { height: outer_inner.height - 1, ..outer_inner },
            Some(Rect { y: outer_inner.y + outer_inner.height - 1, height: 1, ..outer_inner }),
        )
    } else {
        (outer_inner, None)
    };
    if let Some(footer_area) = footer {
        frame.render_widget(Paragraph::new(agent_footer_line(app, theme)), footer_area);
    }

    // Record the content area for mouse scroll hit-testing.
    app.agent_transcript_area = Some(inner);

    if inner.height == 0 || inner.width == 0 { return; }

    // Apply 1-char horizontal padding inside the panel.
    let content_area = inner.inner(Margin { horizontal: 1, vertical: 0 });
    if content_area.height == 0 || content_area.width == 0 { return; }

    let viewport = inner.height as usize;
    app.agent_viewport = viewport;
    let total = app.agent_transcript.len();

    if total == 0 {
        let hint = if app.agent_active {
            "Waiting for agent response…"
        } else {
            "Type a question in the REPL or use a /slash command to start the agent.\n\nExample: /security-review, /explain, what does this codebase do?"
        };
        let hint_lines: Vec<Line> = hint.lines().map(|l| {
            Line::from(Span::styled(l.to_string(), Style::default().fg(theme.muted)))
        }).collect();
        frame.render_widget(Paragraph::new(hint_lines).wrap(Wrap { trim: false }), content_area);
        return;
    }

    // Render every transcript entry to a flat list of lines, then take a
    // line-level window. `agent_scroll` is the index of the top visible line,
    // which gives smooth, uniform scrolling regardless of entry sizes.
    let line_counts: Vec<usize> = app.agent_transcript.iter().map(entry_line_count).collect();
    let all_lines: Vec<Line> = build_agent_lines(app, theme, &line_counts, content_area.width as usize);
    let total_lines = all_lines.len();
    let max_scroll = total_lines.saturating_sub(viewport);

    // Pin to the bottom while auto-scroll is engaged; otherwise clamp the user's
    // position to the current content extent.
    let line_scroll = if app.agent_auto_scroll {
        max_scroll
    } else {
        app.agent_scroll.min(max_scroll)
    };

    let end = (line_scroll + viewport).min(total_lines);
    let visible: Vec<Line> = all_lines[line_scroll..end].to_vec();
    frame.render_widget(Paragraph::new(visible).wrap(Wrap { trim: false }), content_area);
    drop(all_lines);

    // Record the extent so the scroll handlers can clamp on the next event.
    app.agent_total_lines = total_lines;
    app.agent_scroll = line_scroll;

    render_scrollbar(frame, area, theme, total_lines, line_scroll, viewport);
}

/// Build the full list of rendered lines from the agent transcript.
pub(super) fn build_agent_lines<'a>(app: &'a App, theme: &Theme, _line_counts: &[usize], width: usize) -> Vec<Line<'a>> {
    let mut lines: Vec<Line> = Vec::new();
    for entry in &app.agent_transcript {
        let start = lines.len();
        match entry {
            AgentEntry::UserQuery(text) => {
                // The submitted prompt, rendered as a distinct user message at the
                // top of the transcript with a chevron icon and accent styling.
                let icon_w = 2usize;
                for (i, raw) in text.split('\n').enumerate() {
                    for (j, wrapped) in wrap_line(raw, width.saturating_sub(icon_w)).into_iter().enumerate() {
                        let prefix = if i == 0 && j == 0 { "❯ " } else { "  " };
                        lines.push(Line::from(vec![
                            Span::styled(prefix, Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
                            Span::styled(
                                wrapped,
                                Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
                            ),
                        ]));
                    }
                }
            }
            AgentEntry::Text(text) => {
                let mut in_code = false;
                let mut table_buf: Vec<&str> = Vec::new();
                for line in text.split('\n') {
                    if let Some(lang) = line.trim_start().strip_prefix("```") {
                        flush_table_buf(&mut lines, &mut table_buf, theme);
                        in_code = !in_code;
                        let label = if in_code && !lang.trim().is_empty() {
                            format!("``` {}", lang.trim())
                        } else {
                            "```".to_string()
                        };
                        lines.push(Line::from(Span::styled(label, Style::default().fg(theme.muted))));
                    } else if in_code {
                        for wrapped in wrap_line(line, width.saturating_sub(2)) {
                            lines.push(Line::from(vec![
                                Span::styled("│ ", Style::default().fg(theme.muted)),
                                Span::styled(wrapped, Style::default().fg(theme.code)),
                            ]));
                        }
                    } else if is_table_line(line) {
                        table_buf.push(line);
                    } else {
                        flush_table_buf(&mut lines, &mut table_buf, theme);
                        for wrapped in wrap_line(line, width) {
                            lines.push(render_markdown_line(&wrapped, theme));
                        }
                    }
                }
                flush_table_buf(&mut lines, &mut table_buf, theme);
            }
            AgentEntry::Thinking(text) => {
                if app.agent_thinking_expanded {
                    for line in text.split('\n') {
                        for wrapped in wrap_line(line, width.saturating_sub(2)) {
                            lines.push(Line::from(vec![
                                Span::styled("💭 ", Style::default().fg(theme.muted)),
                                Span::styled(wrapped, Style::default().fg(theme.muted)),
                            ]));
                        }
                    }
                } else {
                    let preview: String = text.chars().take(120).collect();
                    let label = if text.len() > 120 { format!("{}…", preview) } else { preview };
                    lines.push(Line::from(vec![
                        Span::styled("💭 ", Style::default().fg(theme.muted)),
                        Span::styled(label, Style::default().fg(theme.muted)),
                    ]));
                }
            }
            AgentEntry::ToolCall { name, input, result, .. } => {
                if result.is_none() {
                    let spin = SPINNER_FRAMES[(app.agent_spinner / 2) % SPINNER_FRAMES.len()];
                    let display = tool_label(name);
                    let mut spans = vec![
                        Span::styled(spin.to_string(), Style::default().fg(theme.accent)),
                        Span::styled(" ", Style::default().fg(theme.fg)),
                        Span::styled(display.to_string(), Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
                    ];
                    if display == *name {
                        let input_str = serde_json::to_string(input).unwrap_or_default();
                        let preview: String = input_str.chars().take(width.saturating_sub(8)).collect();
                        spans.push(Span::styled(format!("({preview})"), Style::default().fg(theme.muted)));
                    }
                    lines.push(Line::from(spans));
                }
            }
            AgentEntry::Error(msg) => {
                for wrapped in wrap_line(msg, width) {
                    lines.push(Line::from(Span::styled(
                        format!("✗ {wrapped}"),
                        Style::default().fg(theme.error),
                    )));
                }
            }
            AgentEntry::Usage { .. } | AgentEntry::StopReason(_) => {}
            AgentEntry::Done => {
                lines.push(Line::from(Span::styled("  ✓ done", Style::default().fg(theme.num))));
            }
        }
        // Add a blank separator after each rendered entry for vertical spacing.
        if lines.len() > start {
            lines.push(Line::from(""));
        }
    }
    lines
}

/// Wrap a long line at word boundaries to fit within `width` columns.
/// Returns multiple lines when the input exceeds the width.
pub(super) fn wrap_line(line: &str, width: usize) -> Vec<String> {
    if width < 8 || line.chars().count() <= width {
        return vec![line.to_string()];
    }
    let mut result: Vec<String> = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    let mut start = 0;
    while start < chars.len() {
        let end = (start + width).min(chars.len());
        if end >= chars.len() {
            result.push(chars[start..].iter().collect());
            break;
        }
        // Try to break at a space (word boundary)
        if let Some(space) = chars[start..=end].iter().rposition(|&c| c == ' ') {
            if space > 0 {
                result.push(chars[start..start + space].iter().collect());
                start = start + space + 1;
            } else {
                result.push(chars[start..end].iter().collect());
                start = end;
            }
        } else {
            result.push(chars[start..end].iter().collect());
            start = end;
        }
    }
    result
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

/// One-line progress/usage footer for the agent panel: spinner + current tool
/// while running, a running token meter, and key hints.
pub(super) fn agent_footer_line<'a>(app: &App, theme: &Theme) -> Line<'a> {
    let mut spans: Vec<Span> = Vec::new();
    if app.agent_active {
        let spin = SPINNER_FRAMES[(app.agent_spinner / 2) % SPINNER_FRAMES.len()];
        spans.push(Span::styled(format!("{spin} working "), Style::default().fg(theme.accent)));
        if let Some(tool) = &app.agent_last_tool {
            spans.push(Span::styled(format!("· ⚙ {tool} "), Style::default().fg(theme.muted)));
        }
    } else {
        spans.push(Span::styled("✓ done ", Style::default().fg(theme.num)));
    }
    if app.agent_total_in > 0 || app.agent_total_out > 0 {
        spans.push(Span::styled(
            format!(
                "· Σ {} in / {} out ",
                humanize_count(app.agent_total_in),
                humanize_count(app.agent_total_out)
            ),
            Style::default().fg(theme.muted),
        ));
    }
    let hint = if app.agent_active { "· [c] cancel" } else { "· [t] thinking" };
    spans.push(Span::styled(hint.to_string(), Style::default().fg(theme.muted)));
    Line::from(spans)
}

/// Number of rendered lines a transcript entry occupies.
pub(super) fn entry_line_count(entry: &AgentEntry) -> usize {
    match entry {
        AgentEntry::UserQuery(t) => t.split('\n').count().max(1),
        AgentEntry::Text(t) => t.split('\n').count().max(1),
        AgentEntry::Thinking(_) => 1,
        AgentEntry::ToolCall { result, .. } => {
            if result.is_none() { 1 } else { 0 }
        }
        AgentEntry::Error(_) | AgentEntry::Done => 1,
        AgentEntry::Usage { .. } | AgentEntry::StopReason(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn humanize_count_uses_k_and_m_suffixes() {
        assert_eq!(humanize_count(0), "0");
        assert_eq!(humanize_count(999), "999");
        assert_eq!(humanize_count(1_000), "1k");
        assert_eq!(humanize_count(1_234), "1.2k");
        assert_eq!(humanize_count(12_500), "12.5k");
        assert_eq!(humanize_count(2_000_000), "2m");
        assert_eq!(humanize_count(3_450_000), "3.5m");
    }
}
