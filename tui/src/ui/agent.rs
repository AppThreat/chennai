//! The answer of the agent, as it arrives and after it is done.

use super::{code, markdown::*, panel_block, render_scrollbar, theme::Theme};
use crate::agent::markdown::visible;
use crate::app::{tool_label, AgentEntry, App};
use crate::highlight;
use ratatui::layout::{Margin, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;

/// Braille spinner frames for the "running" indicator.
pub(super) const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub(super) fn render_agent_transcript(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, focused: bool) {
    let title = if app.agent_active {
        let spin = SPINNER_FRAMES[app.agent_spinner % SPINNER_FRAMES.len()];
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

    // Only the lines of what is on screen are made. `agent_scroll` is the index of the top
    // line, counted with what is known or guessed about the height of the entries above it.
    let width = content_area.width as usize;
    update_lines(app, theme, width);
    // Set aside, so that the transcript can be read while the cache is changed.
    let mut cache = std::mem::take(&mut app.agent_lines);
    let window =
        cache.window(&Source::of(app, theme, width), viewport, app.agent_auto_scroll, app.agent_scroll);
    app.agent_lines = cache;
    frame.render_widget(Paragraph::new(window.lines).wrap(Wrap { trim: false }), content_area);

    // Record the extent so the scroll handlers can clamp on the next event.
    app.agent_auto_scroll = window.follow;
    app.agent_total_lines = window.total;
    app.agent_scroll = window.top;

    render_scrollbar(frame, area, theme, window.total, window.top, viewport);
}

/// The lines of the transcript. Those of the entries on screen are kept from one frame to the
/// next, and of the others only how many they are.
#[derive(Default)]
pub(crate) struct Lines {
    /// What all entries were made for.
    made_for: Option<(usize, bool, Theme)>,
    entries: Vec<Entry>,
    /// The entry and its line at the top of the last frame, and the index of that line.
    top: (usize, usize),
    shown: usize,
    /// How many lines the top line is to move by in the next frame.
    pub(crate) moved: isize,
    /// How high the entry at the top was before all heights were given up.
    rescale: Option<usize>,
    /// How often lines of an entry were made.
    #[cfg(test)]
    made: usize,
}

struct Entry {
    stamp: Stamp,
    /// How many lines it has, or about how many when they were never made.
    height: usize,
    exact: bool,
    /// Empty unless the entry is on screen or still growing.
    lines: Vec<Line<'static>>,
    /// The start of a text that is still growing, whose lines do not change any more.
    head: Head,
}

impl Entry {
    fn has_lines(&self) -> bool {
        self.exact && self.lines.len() == self.height
    }

    fn forget(&mut self) {
        self.lines = Vec::new();
        self.head = Head::default();
    }
}

/// The text that the first lines of an entry were made of.
#[derive(Default)]
struct Head {
    text: String,
    lines: usize,
}

/// What the lines are made of.
struct Source<'a> {
    transcript: &'a [AgentEntry],
    theme: &'a Theme,
    width: usize,
    expanded: bool,
    spinner: usize,
    /// Whether the last entry is still growing.
    streaming: bool,
}

impl<'a> Source<'a> {
    fn of(app: &'a App, theme: &'a Theme, width: usize) -> Self {
        Source {
            transcript: &app.agent_transcript,
            theme,
            width,
            expanded: app.agent_thinking_expanded,
            spinner: app.agent_spinner % SPINNER_FRAMES.len(),
            streaming: app.agent_streaming,
        }
    }

    fn grows(&self, i: usize) -> bool {
        self.streaming && i + 1 == self.transcript.len()
    }
}

/// What one frame shows of the transcript.
struct Window {
    lines: Vec<Line<'static>>,
    top: usize,
    total: usize,
    follow: bool,
}

impl Lines {
    /// Make the lines of entry `i` if they are not there, and say how many they are.
    fn make(&mut self, source: &Source, i: usize) -> usize {
        let kept = &mut self.entries[i];
        if !kept.has_lines() {
            match &source.transcript[i] {
                AgentEntry::Text(text) if source.grows(i) => grow_lines(kept, text, source.theme, source.width),
                entry => {
                    kept.lines = entry_lines(entry, source.theme, source.width, source.expanded, source.spinner);
                    kept.head = Head::default();
                }
            }
            kept.height = kept.lines.len();
            kept.exact = true;
            #[cfg(test)]
            {
                self.made += 1;
            }
        }
        self.entries[i].height
    }

    fn height(&mut self, source: &Source, i: usize) -> usize {
        match self.entries[i].exact {
            true => self.entries[i].height,
            false => self.make(source, i),
        }
    }

    /// The place `delta` lines from `at`, over entries whose heights are made to be known.
    fn step(&mut self, source: &Source, at: (usize, usize), delta: isize) -> (usize, usize) {
        let (mut i, mut line) = (at.0, at.1 as isize + delta);
        while line < 0 && i > 0 {
            i -= 1;
            line += self.height(source, i) as isize;
        }
        let mut line = line.max(0) as usize;
        while i + 1 < self.entries.len() {
            let height = self.height(source, i);
            if line < height {
                break;
            }
            line -= height;
            i += 1;
        }
        (i, line)
    }

    /// The place of the line with this index, as far as the heights above it are known.
    fn at_index(&mut self, source: &Source, mut index: usize) -> (usize, usize) {
        for i in 0..self.entries.len() {
            if index < self.entries[i].height {
                return (i, index.min(self.height(source, i).saturating_sub(1)));
            }
            index -= self.entries[i].height;
        }
        (self.entries.len() - 1, usize::MAX / 2)
    }

    /// The top of a frame that ends with the last line.
    fn bottom(&mut self, source: &Source, viewport: usize) -> (usize, usize) {
        let mut wanted = viewport;
        for i in (0..self.entries.len()).rev() {
            let height = self.height(source, i);
            if height >= wanted {
                return (i, height - wanted);
            }
            wanted -= height;
        }
        (0, 0)
    }

    /// How many lines there are from `at` to the end, counted no further than past `limit`.
    fn lines_from(&mut self, source: &Source, at: (usize, usize), limit: usize) -> usize {
        let mut count = 0;
        for i in at.0..self.entries.len() {
            count += self.height(source, i);
            if count > at.1 + limit {
                break;
            }
        }
        count.saturating_sub(at.1)
    }

    fn window(&mut self, source: &Source, viewport: usize, follow: bool, scroll: usize) -> Window {
        let moved = std::mem::take(&mut self.moved);
        let rescale = self.rescale.take();
        let mut follow = follow;
        let top = if follow {
            self.bottom(source, viewport)
        } else {
            let mut kept = (self.top.0.min(self.entries.len() - 1), self.top.1);
            // Another width or theme: stay as far into the entry as before.
            if let Some(before) = rescale.filter(|&before| before > 0) {
                kept.1 = kept.1 * self.height(source, kept.0) / before;
            }
            let top = if moved != 0 {
                self.step(source, kept, moved)
            } else if scroll == self.shown {
                self.step(source, kept, 0)
            } else {
                self.at_index(source, scroll)
            };
            let below = self.lines_from(source, top, viewport);
            // Whoever scrolls down to the end follows again.
            follow = moved > 0 && below <= viewport;
            match below < viewport {
                true => self.bottom(source, viewport),
                false => top,
            }
        };

        let mut lines: Vec<Line> = Vec::with_capacity(viewport);
        let (mut i, mut skip) = top;
        while i < self.entries.len() && lines.len() < viewport {
            self.make(source, i);
            let entry = &self.entries[i];
            lines.extend(entry.lines.iter().skip(skip).take(viewport - lines.len()).cloned());
            skip = skip.saturating_sub(entry.lines.len());
            i += 1;
        }

        // One entry more on each side stays, for the next step.
        let near = top.0.saturating_sub(1)..=i;
        for (at, entry) in self.entries.iter_mut().enumerate() {
            if !near.contains(&at) && !source.grows(at) && !entry.lines.is_empty() {
                entry.forget();
            }
        }

        let above: usize = self.entries[..top.0].iter().map(|e| e.height).sum();
        let total = above + self.entries[top.0..].iter().map(|e| e.height).sum::<usize>();
        self.top = top;
        self.shown = above + top.1;
        Window { lines, top: self.shown, total, follow }
    }
}

/// What tells whether the lines of an entry are still right: where its text is, how long it is,
/// and for a tool that runs, the frame of its spinner.
type Stamp = (u8, usize, usize, usize);

fn stamp_of(entry: &AgentEntry, spinner: usize) -> Stamp {
    let text = |kind, t: &String| (kind, t.as_ptr() as usize, t.len(), 0);
    match entry {
        AgentEntry::UserQuery(t) => text(0, t),
        AgentEntry::Text(t) => text(1, t),
        AgentEntry::Thinking(t) => text(2, t),
        AgentEntry::Error(t) => text(3, t),
        AgentEntry::ToolCall { _id, result: None, .. } => (4, _id.as_ptr() as usize, _id.len(), 1 + spinner),
        AgentEntry::ToolCall { _id, .. } => (4, _id.as_ptr() as usize, _id.len(), 0),
        AgentEntry::Usage { .. } | AgentEntry::StopReason(_) => (5, 0, 0, 0),
        AgentEntry::Done => (6, 0, 0, 0),
    }
}

/// Note which entries are new or have changed. Their lines are made when they are shown.
fn update_lines(app: &mut App, theme: &Theme, width: usize) {
    let made_for = (width, app.agent_thinking_expanded, theme.clone());
    let cache = &mut app.agent_lines;
    if cache.made_for.as_ref() != Some(&made_for) {
        cache.rescale = cache.entries.get(cache.top.0).filter(|e| e.exact).map(|e| e.height);
        cache.entries.clear();
        cache.made_for = Some(made_for);
    }
    cache.entries.truncate(app.agent_transcript.len());
    let spinner = app.agent_spinner % SPINNER_FRAMES.len();
    for (i, entry) in app.agent_transcript.iter().enumerate() {
        let grows = app.agent_streaming && i + 1 == app.agent_transcript.len();
        if !grows && let Some(kept) = cache.entries.get_mut(i) {
            kept.head.text = String::new();
        }
        let stamp = stamp_of(entry, spinner);
        if cache.entries.get(i).is_some_and(|e| e.stamp == stamp) {
            continue;
        }
        let height = estimate(entry, width);
        match cache.entries.get_mut(i) {
            Some(kept) => {
                kept.stamp = stamp;
                kept.height = height;
                kept.exact = false;
                // The start of a growing text is used again.
                if !grows {
                    kept.forget();
                }
            }
            None => cache.entries.push(Entry { stamp, height, exact: false, lines: Vec::new(), head: Head::default() }),
        }
    }
}

/// About how many lines an entry has, from the length of its text alone. An entry without lines
/// has none here either.
fn estimate(entry: &AgentEntry, width: usize) -> usize {
    let of = |len: usize| len / (width * 3 / 4).max(1) + 2;
    match entry {
        AgentEntry::UserQuery(t) | AgentEntry::Text(t) | AgentEntry::Error(t) => of(t.len()),
        AgentEntry::Thinking(_) | AgentEntry::Done | AgentEntry::ToolCall { result: None, .. } => 2,
        AgentEntry::StopReason(reason) if reason == "cancelled" => 2,
        AgentEntry::ToolCall { .. } | AgentEntry::Usage { .. } | AgentEntry::StopReason(_) => 0,
    }
}

/// Make the lines of a text of the model that is still growing. Those of its settled start are
/// kept, so that a long answer costs no more for each piece that arrives than a short one.
fn grow_lines(entry: &mut Entry, text: &str, theme: &Theme, width: usize) {
    if entry.head.text.is_empty() || !text.starts_with(&entry.head.text) {
        entry.head = Head::default();
    }
    entry.lines.truncate(entry.head.lines);
    let rest = &text[entry.head.text.len()..];
    let (settled, open) = rest.split_at(settled(rest));
    if let Some(lines) = settled.strip_suffix('\n') {
        markdown_lines(&mut entry.lines, &visible(lines), theme, width);
        entry.head.text.push_str(settled);
        entry.head.lines = entry.lines.len();
    }
    markdown_lines(&mut entry.lines, &visible(open), theme, width);
    entry.lines.push(Line::from(""));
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

/// The lines of one entry, with the empty line after it.
fn entry_lines(
    entry: &AgentEntry,
    theme: &Theme,
    width: usize,
    thinking_expanded: bool,
    spinner: usize,
) -> Vec<Line<'static>> {
    let mut lines: Vec<Line> = Vec::new();
    match entry {
        AgentEntry::UserQuery(text) => {
            // The submitted prompt, rendered as a distinct user message at the
            // top of the transcript with a chevron icon and accent styling.
            let icon_w = 2usize;
            for (i, raw) in visible(text).split('\n').enumerate() {
                for (j, wrapped) in wrap_line(raw, width.saturating_sub(icon_w)).into_iter().enumerate() {
                    let prefix = if i == 0 && j == 0 { "❯ " } else { "  " };
                    lines.push(Line::from(vec![
                        Span::styled(prefix, Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
                        Span::styled(wrapped, Style::default().fg(theme.fg).add_modifier(Modifier::BOLD)),
                    ]));
                }
            }
        }
        AgentEntry::Text(text) => markdown_lines(&mut lines, &visible(text), theme, width),
        AgentEntry::Thinking(text) => {
            let muted = Style::default().fg(theme.muted);
            if thinking_expanded {
                for line in visible(text).split('\n') {
                    for wrapped in wrap_line(line, width.saturating_sub(2)) {
                        lines.push(Line::from(vec![Span::styled("∴ ", muted), Span::styled(wrapped, muted)]));
                    }
                }
            } else {
                // Only the start of the text is read, however long it is.
                let end = text.char_indices().nth(1000).map_or(text.len(), |(at, _)| at);
                let start = visible(&text[..end]);
                let mut preview: String = start.chars().take(120).map(|c| if c == '\n' { ' ' } else { c }).collect();
                if end < text.len() || start.chars().count() > 120 {
                    preview.push('…');
                }
                lines.push(Line::from(vec![Span::styled("∴ ", muted), Span::styled(preview, muted)]));
            }
        }
        AgentEntry::ToolCall { name, input, result, .. } => {
            if result.is_none() {
                let display = visible(tool_label(name));
                let mut spans = vec![
                    Span::styled(SPINNER_FRAMES[spinner], Style::default().fg(theme.accent)),
                    Span::styled(" ", Style::default().fg(theme.fg)),
                    Span::styled(display.clone(), Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
                ];
                if display == *name {
                    let input_str = serde_json::to_string(input).unwrap_or_default();
                    let preview: String = input_str.chars().take(width.saturating_sub(8)).collect();
                    spans.push(Span::styled(format!("({})", visible(&preview)), Style::default().fg(theme.muted)));
                }
                lines.push(Line::from(spans));
            }
        }
        AgentEntry::Error(msg) => {
            for wrapped in wrap_line(&visible(msg), width) {
                lines.push(Line::from(Span::styled(format!("✗ {wrapped}"), Style::default().fg(theme.error))));
            }
        }
        AgentEntry::StopReason(reason) if reason == "cancelled" => {
            lines.push(Line::from(Span::styled("  cancelled", Style::default().fg(theme.muted))));
        }
        AgentEntry::Usage { .. } | AgentEntry::StopReason(_) => {}
        AgentEntry::Done => {
            lines.push(Line::from(Span::styled("  ✓ done", Style::default().fg(theme.num))));
        }
    }
    // Add a blank separator after each rendered entry for vertical spacing.
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines
}

/// The lines of a text of the model: Markdown, with its code highlighted.
fn markdown_lines(lines: &mut Vec<Line<'static>>, text: &str, theme: &Theme, width: usize) {
    let muted = Style::default().fg(theme.muted);
    // The language and the lines of the code block that is open.
    let mut block: Option<(String, Vec<&str>)> = None;
    let mut table_buf: Vec<&str> = Vec::new();
    for line in text.split('\n') {
        if let Some(lang) = line.trim_start().strip_prefix("```") {
            flush_table_buf(lines, &mut table_buf, theme);
            let lang = lang.trim();
            match block.take() {
                Some((language, code)) => {
                    code_lines(lines, &language, &code, theme, width);
                    lines.push(Line::from(Span::styled("```", muted)));
                }
                None => {
                    block = Some((lang.to_string(), Vec::new()));
                    let label = if lang.is_empty() { "```".to_string() } else { format!("``` {lang}") };
                    lines.push(Line::from(Span::styled(label, muted)));
                }
            }
        } else if let Some((_, code)) = &mut block {
            code.push(line);
        } else if is_table_line(line) {
            table_buf.push(line);
        } else {
            flush_table_buf(lines, &mut table_buf, theme);
            for wrapped in wrap_line(line, width) {
                lines.push(render_markdown_line(&wrapped, theme));
            }
        }
    }
    flush_table_buf(lines, &mut table_buf, theme);
    // A block that is still being streamed.
    if let Some((language, code)) = block {
        code_lines(lines, &language, &code, theme, width);
    }
}

/// The lines of a code block, wrapped, with the marks of its language.
fn code_lines(lines: &mut Vec<Line<'static>>, language: &str, code: &[&str], theme: &Theme, width: usize) {
    let extension = match language.to_ascii_lowercase().as_str() {
        "python" => "py",
        "javascript" => "js",
        "typescript" => "ts",
        "rust" => "rs",
        "kotlin" => "kt",
        "csharp" | "c#" => "cs",
        "c++" => "cpp",
        "ruby" => "rb",
        "golang" => "go",
        _ => language,
    }
    .to_ascii_lowercase();
    let marks = highlight::highlight(&format!("block.{extension}"), code);
    for (line, marks) in code.iter().zip(&marks) {
        let mut from = 0;
        for wrapped in wrap_line(line, width.saturating_sub(2)) {
            let start = line[from..].find(&wrapped).map_or(from, |at| from + at);
            from = (start + wrapped.len()).min(line.len());
            let mut spans = vec![Span::styled("│ ", Style::default().fg(theme.muted))];
            spans.extend(code::spans(&line[..from], marks, start, theme));
            lines.push(Line::from(spans));
        }
    }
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
        let spin = SPINNER_FRAMES[app.agent_spinner % SPINNER_FRAMES.len()];
        spans.push(Span::styled(format!("{spin} working "), Style::default().fg(theme.accent)));
        if let Some(tool) = &app.agent_last_tool {
            spans.push(Span::styled(format!("· ⚙ {tool} "), Style::default().fg(theme.muted)));
        }
    } else if matches!(app.agent_transcript.last(), Some(AgentEntry::StopReason(r)) if r == "cancelled") {
        spans.push(Span::styled("cancelled ", Style::default().fg(theme.muted)));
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
    let hint = if app.agent_active { "· Esc stops it" } else { "· [t] thinking" };
    spans.push(Span::styled(hint.to_string(), Style::default().fg(theme.muted)));
    Line::from(spans)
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

    use crate::agent::provider::AgentEvent;
    use crate::app::Panel;
    use crate::model::Summary;
    use crate::ui::testing::{SIZES, drawn, lines_of, text_of};

    fn running() -> App {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.agent_active = true;
        app.focus = Panel::Output;
        app.agent_transcript.push(AgentEntry::UserQuery("what is here?".into()));
        app
    }

    fn made_to_the_end(app: &mut App, theme: &Theme, width: usize) {
        update_lines(app, theme, width);
        let mut cache = std::mem::take(&mut app.agent_lines);
        cache.make(&Source::of(app, theme, width), app.agent_transcript.len() - 1);
        app.agent_lines = cache;
    }

    /// A transcript of entries of several heights, also none.
    fn long() -> App {
        let mut app = running();
        app.agent_active = false;
        for i in 0..400 {
            app.agent_transcript.push(AgentEntry::Text(format!("answer {i}\n").repeat(1 + i % 7) + &"wide ".repeat(i % 50)));
            app.agent_transcript.push(AgentEntry::ToolCall {
                _id: format!("call{i}"),
                name: "read_file".into(),
                input: serde_json::json!({}),
                result: Some("made up\n".repeat(1000)),
                is_error: false,
            });
        }
        app
    }

    /// Every line of the transcript, made at once.
    fn all_lines(app: &App, width: usize) -> Vec<String> {
        app.agent_transcript
            .iter()
            .flat_map(|e| entry_lines(e, &Theme::dark(), width, false, 0))
            .map(|line| line.to_string())
            .collect()
    }

    /// The lines of a frame, without drawing it.
    fn frame(app: &mut App, width: usize) -> Vec<String> {
        let theme = Theme::dark();
        update_lines(app, &theme, width);
        let mut cache = std::mem::take(&mut app.agent_lines);
        let window = cache.window(&Source::of(app, &theme, width), 20, app.agent_auto_scroll, app.agent_scroll);
        app.agent_lines = cache;
        (app.agent_scroll, app.agent_total_lines, app.agent_viewport) = (window.top, window.total, 20);
        app.agent_auto_scroll = window.follow;
        window.lines.iter().map(|line| line.to_string()).collect()
    }

    #[test]
    fn scrolling_goes_over_every_line_once_in_both_directions() {
        let mut app = long();
        let all = all_lines(&app, 60);
        let last = all.len() - 20;
        assert_eq!(frame(&mut app, 60), all[last..]);
        let mut at = last;
        for step in [1isize, 1, 7, 19, 300].iter().cycle() {
            if at == 0 {
                break;
            }
            app.agent_scroll_lines(-step);
            at = at.saturating_sub(*step as usize);
            assert_eq!(frame(&mut app, 60), all[at..at + 20], "up to {at}");
            assert!(!app.agent_auto_scroll);
        }
        for step in [1isize, 3, 19, 250].iter().cycle() {
            if app.agent_auto_scroll {
                break;
            }
            app.agent_scroll_lines(*step);
            at = (at + *step as usize).min(last);
            assert_eq!(frame(&mut app, 60), all[at..at + 20], "down to {at}");
        }
        assert_eq!(at, last, "following again at the end and not before");
    }

    #[test]
    fn lines_are_made_and_kept_for_what_is_on_screen_only() {
        let mut app = long();
        frame(&mut app, 60);
        assert!(app.agent_lines.made < 40, "{}", app.agent_lines.made);
        app.agent_scroll = 0;
        app.agent_auto_scroll = false;
        assert!(frame(&mut app, 60)[0].contains("what is here?"));
        let holding = app.agent_lines.entries.iter().filter(|e| !e.lines.is_empty()).count();
        assert!(holding < 20, "{holding}");
        // The same frame again makes nothing, and another width only what is shown.
        let made = app.agent_lines.made;
        frame(&mut app, 60);
        assert_eq!(app.agent_lines.made, made);
        frame(&mut app, 100);
        assert!(app.agent_lines.made - made < 20, "{}", app.agent_lines.made - made);
    }

    #[test]
    fn another_width_keeps_the_entry_at_the_top() {
        let mut app = long();
        frame(&mut app, 60);
        app.agent_scroll_lines(-500);
        let first = frame(&mut app, 60).into_iter().find(|l| l.starts_with("answer ")).unwrap();
        let again = frame(&mut app, 90);
        assert!(again.contains(&first), "{first}: {again:?}");
    }

    #[test]
    fn text_is_shown_while_it_arrives_and_goes_on_in_one_entry() {
        for (width, height) in SIZES {
            let mut app = running();
            app.apply_agent_event(AgentEvent::ThinkingDelta("Let me ".into()));
            app.apply_agent_event(AgentEvent::ThinkingDelta("look.".into()));
            app.apply_agent_event(AgentEvent::TextDelta("It is a ".into()));
            let screen = text_of(&drawn(&mut app, &Theme::dark(), width, height));
            assert!(screen.contains("Let me look.") && screen.contains("It is a"), "{width}x{height}");
            app.apply_agent_event(AgentEvent::TextDelta("web shop\u{1b}[2J.".into()));
            let screen = text_of(&drawn(&mut app, &Theme::dark(), width, height));
            assert!(screen.contains("It is a web shop"), "{width}x{height}");
            assert!(!screen.contains('\u{1b}'));
            app.apply_agent_event(AgentEvent::Done);
            assert_eq!(app.agent_transcript.len(), 4, "query, thinking, text, done");
            assert!(!app.agent_active && !app.agent_streaming);
        }
    }

    #[test]
    fn the_lines_of_finished_entries_are_made_once() {
        let mut app = running();
        for i in 0..20 {
            app.agent_transcript.push(AgentEntry::Text(format!("answer {i}")));
        }
        app.apply_agent_event(AgentEvent::TextDelta("more".into()));
        drawn(&mut app, &Theme::dark(), 80, 24);
        let first = app.agent_lines.made;
        assert!(first > 0 && first <= app.agent_transcript.len());
        drawn(&mut app, &Theme::dark(), 80, 24);
        assert_eq!(app.agent_lines.made, first);
        app.apply_agent_event(AgentEvent::TextDelta(" and more".into()));
        drawn(&mut app, &Theme::dark(), 80, 24);
        assert_eq!(app.agent_lines.made, first + 1);
        // Another width or theme needs other lines, and only for what is on screen.
        drawn(&mut app, &Theme::dark(), 120, 40);
        assert!(app.agent_lines.made > first + 1 && app.agent_lines.made <= first + 1 + app.agent_transcript.len());
        app.clear_transcript();
        app.agent_transcript.push(AgentEntry::Text("new".into()));
        assert!(text_of(&drawn(&mut app, &Theme::dark(), 120, 40)).contains("new"));
    }

    #[test]
    fn a_growing_answer_looks_as_it_does_when_it_is_made_at_once() {
        let answer = "# Head\nsome **text** that is long enough to be wrapped, twice over, at this width\n\n\
                      ```java\nint a = 1; /* b\n*/\n```\n| a | b |\n|---|---|\n| 1 | 2 |\nafter\u{2028}```\ncode\n```\n\n- end\n\
                      | x | y |\n";
        let chars: Vec<char> = answer.chars().collect();
        for step in [1, 3, 7, 40] {
            let mut app = running();
            let mut text = String::new();
            for piece in chars.chunks(step) {
                text.extend(piece);
                app.apply_agent_event(AgentEvent::TextDelta(piece.iter().collect()));
                let theme = Theme::dark();
                made_to_the_end(&mut app, &theme, 40);
                let whole = entry_lines(&AgentEntry::Text(text.clone()), &Theme::dark(), 40, false, 0);
                assert_eq!(app.agent_lines.entries.last().unwrap().lines, whole, "{step}: {text:?}");
            }
            app.apply_agent_event(AgentEvent::Done);
            made_to_the_end(&mut app, &Theme::dark(), 40);
            assert!(app.agent_lines.entries.iter().all(|e| e.head.text.is_empty()));
        }
    }

    #[test]
    fn only_the_open_end_of_a_growing_answer_is_read_again() {
        let mut app = running();
        app.apply_agent_event(AgentEvent::TextDelta("a line of the answer\n".repeat(1000)));
        app.apply_agent_event(AgentEvent::TextDelta("and the end".into()));
        made_to_the_end(&mut app, &Theme::dark(), 80);
        let head = &app.agent_lines.entries.last().unwrap().head;
        assert_eq!((head.text.len(), head.lines), (21_000, 1000));
    }

    #[test]
    fn the_code_of_an_answer_is_highlighted_also_while_the_block_is_open() {
        let theme = Theme::dark();
        let mut app = running();
        app.apply_agent_event(AgentEvent::TextDelta("```java\nreturn \"a\";\n".into()));
        let screen = drawn(&mut app, &theme, 80, 24);
        let lines = lines_of(&screen);
        let row = lines.iter().position(|l| l.contains("return \"a\";")).unwrap();
        let column = lines[row].chars().position(|c| c == 'r').unwrap() as u16;
        assert_eq!(screen[(column, row as u16)].fg, theme.keyword);
    }
}
