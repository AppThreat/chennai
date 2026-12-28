//! The lines of the transcript. Only those on screen are made, and they are kept from one frame
//! to the next.

use super::entries::{entry_lines, markdown_lines};
use super::{SPINNER_FRAMES, settled};
use crate::agent::markdown::visible;
use crate::app::{AgentEntry, App};
use crate::ui::theme::Theme;
use ratatui::text::Line;

/// The lines of the transcript. Those of the entries on screen are kept from one frame to the
/// next, and of the others only how many they are.
#[derive(Default)]
pub(crate) struct Lines {
    /// What all entries were made for.
    made_for: Option<(usize, bool, Theme)>,
    pub(super) entries: Vec<Entry>,
    /// The entry and its line at the top of the last frame, and the index of that line.
    top: (usize, usize),
    shown: usize,
    /// How many lines the top line is to move by in the next frame.
    pub(crate) moved: isize,
    /// How high the entry at the top was before all heights were given up.
    rescale: Option<usize>,
    /// How often lines of an entry were made.
    #[cfg(test)]
    pub(super) made: usize,
}

pub(super) struct Entry {
    stamp: Stamp,
    /// How many lines it has, or about how many when they were never made.
    height: usize,
    exact: bool,
    /// Empty unless the entry is on screen or still growing.
    pub(super) lines: Vec<Line<'static>>,
    /// The start of a text that is still growing, whose lines do not change any more.
    pub(super) head: Head,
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
pub(super) struct Head {
    pub(super) text: String,
    pub(super) lines: usize,
}

/// What the lines are made of.
pub(super) struct Source<'a> {
    transcript: &'a [AgentEntry],
    theme: &'a Theme,
    width: usize,
    expanded: bool,
    spinner: usize,
    /// Whether the last entry is still growing.
    streaming: bool,
}

impl<'a> Source<'a> {
    pub(super) fn of(app: &'a App, theme: &'a Theme, width: usize) -> Self {
        Source {
            transcript: &app.chat.transcript,
            theme,
            width,
            expanded: app.chat.thinking_expanded,
            spinner: app.chat.spinner % SPINNER_FRAMES.len(),
            streaming: app.chat.streaming,
        }
    }

    fn grows(&self, i: usize) -> bool {
        self.streaming && i + 1 == self.transcript.len()
    }
}

/// What one frame shows of the transcript.
pub(super) struct Window {
    pub(super) lines: Vec<Line<'static>>,
    pub(super) top: usize,
    pub(super) total: usize,
    pub(super) follow: bool,
}

impl Lines {
    /// Make the lines of entry `i` if they are not there, and say how many they are.
    pub(super) fn make(&mut self, source: &Source, i: usize) -> usize {
        let kept = &mut self.entries[i];
        if !kept.has_lines() {
            match &source.transcript[i] {
                AgentEntry::Text(text) if source.grows(i) => grow_lines(kept, text, source.theme, source.width),
                entry => {
                    let before_tool = tool_follows(source.transcript, i);
                    kept.lines =
                        entry_lines(entry, source.theme, source.width, source.expanded, source.spinner, before_tool);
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

    pub(super) fn window(&mut self, source: &Source, viewport: usize, follow: bool, scroll: usize) -> Window {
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
/// and for a tool its state, the frame of its spinner and whether another tool follows it.
type Stamp = (u8, usize, usize, usize);

/// Whether the next entry that has lines is another tool call. The two then stand together.
pub(super) fn tool_follows(transcript: &[AgentEntry], i: usize) -> bool {
    let shown = |e: &&AgentEntry| match e {
        AgentEntry::Usage { .. } => false,
        AgentEntry::StopReason(reason) => reason == "cancelled",
        _ => true,
    };
    matches!(transcript[i + 1..].iter().find(shown), Some(AgentEntry::ToolCall { .. }))
}

fn stamp_of(transcript: &[AgentEntry], i: usize, spinner: usize) -> Stamp {
    let text = |kind, t: &String| (kind, t.as_ptr() as usize, t.len(), 0);
    match &transcript[i] {
        AgentEntry::UserQuery(t) => text(0, t),
        AgentEntry::Text(t) => text(1, t),
        AgentEntry::Thinking(t) => text(2, t),
        AgentEntry::Error(t) => text(3, t),
        AgentEntry::ToolCall { _id, result, is_error, .. } => {
            let state = match result {
                None => 2 + spinner,
                Some(_) => usize::from(*is_error),
            };
            let state = 2 * state + usize::from(tool_follows(transcript, i));
            (4, _id.as_ptr() as usize, _id.len(), state)
        }
        AgentEntry::Usage { .. } | AgentEntry::StopReason(_) => (5, 0, 0, 0),
        AgentEntry::Done => (6, 0, 0, 0),
    }
}

/// Note which entries are new or have changed. Their lines are made when they are shown.
pub(super) fn update_lines(app: &mut App, theme: &Theme, width: usize) {
    let made_for = (width, app.chat.thinking_expanded, theme.clone());
    let cache = &mut app.chat.lines;
    if cache.made_for.as_ref() != Some(&made_for) {
        cache.rescale = cache.entries.get(cache.top.0).filter(|e| e.exact).map(|e| e.height);
        cache.entries.clear();
        cache.made_for = Some(made_for);
    }
    cache.entries.truncate(app.chat.transcript.len());
    let spinner = app.chat.spinner % SPINNER_FRAMES.len();
    for (i, entry) in app.chat.transcript.iter().enumerate() {
        let grows = app.chat.streaming && i + 1 == app.chat.transcript.len();
        if !grows && let Some(kept) = cache.entries.get_mut(i) {
            kept.head.text = String::new();
        }
        let stamp = stamp_of(&app.chat.transcript, i, spinner);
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
        AgentEntry::Thinking(_) | AgentEntry::Done | AgentEntry::ToolCall { .. } => 2,
        AgentEntry::StopReason(reason) if reason == "cancelled" => 2,
        AgentEntry::Usage { .. } | AgentEntry::StopReason(_) => 0,
    }
}

/// Make the lines of a text of the model that is still growing. Those of its settled start are
/// kept, so that a long answer costs no more for each piece that arrives than a short one.
fn grow_lines(entry: &mut Entry, text: &str, theme: &Theme, width: usize) {
    if entry.head.text.is_empty() || !text.starts_with(&entry.head.text) {
        entry.head = Head::default();
    }
    // What was taken off the end of the head last time were empty lines.
    entry.lines.resize(entry.head.lines, Line::default());
    let rest = &text[entry.head.text.len()..];
    let (settled, open) = rest.split_at(settled(rest));
    if let Some(lines) = settled.strip_suffix('\n') {
        markdown_lines(&mut entry.lines, &visible(lines), theme, width);
        entry.head.text.push_str(settled);
        entry.head.lines = entry.lines.len();
    }
    markdown_lines(&mut entry.lines, &visible(open), theme, width);
    while entry.lines.last().is_some_and(|l| l.width() == 0) {
        entry.lines.pop();
    }
    if !entry.lines.is_empty() {
        entry.lines.push(Line::default());
    }
}
