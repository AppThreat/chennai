//! The files that the tools of the transcript were called with, as links.

use crate::app::{AgentEntry, App};
use crate::outside::places;
use ratatui::Frame;
use ratatui::layout::Rect;
use std::path::Path;

/// The most calls, from the newest one, whose files are looked for.
const CALLS: usize = 200;

/// Mark the paths of tool calls that the rows of `area` show.
pub(super) fn mark(frame: &mut Frame, app: &App, area: Rect) {
    if !places::collecting() {
        return;
    }
    let root = app.source_root.as_deref().map(Path::new);
    let buffer = frame.buffer_mut();
    // A row of a tool call begins with its gutter and the mark of its state.
    let rows: Vec<Rect> = area.rows().filter(|row| buffer[(row.x + 2.min(row.width - 1), row.y)].symbol() != " ").collect();
    let inputs = app.chat.transcript.iter().rev().filter_map(|entry| match entry {
        AgentEntry::ToolCall { input, .. } => Some(input),
        _ => None,
    });
    let named = |input: &'_ serde_json::Value| {
        ["path", "file", "file_path"].map(|name| input.get(name).and_then(|f| f.as_str()).map(str::to_string))
    };
    let mut files: Vec<String> = inputs.take(CALLS).flat_map(named).flatten().collect();
    // Of two that a row shows, the longer one is marked last and stays.
    files.sort_by(|a, b| (a.len(), a).cmp(&(b.len(), b)));
    files.dedup();
    for file in &files {
        for &row in &rows {
            places::whole(buffer, row, root, file);
        }
    }
}
