//! The side of the pane: it reads the file and draws the transcript with the view of the interface.

use super::{Change, LOG, VIEWER_LOCK, WRITER_LOCK};
use crate::app::{AgentEntry, App};
use crate::model::Summary;
use crate::shared::run::is_mine;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// What a pane shows, read from the folder of an interface.
pub struct Viewer {
    pub app: App,
    log: File,
    folder: PathBuf,
    read: u64,
    rest: Vec<u8>,
    /// Held while the pane is open, so that the interface knows.
    _lock: File,
}

/// What a key or the wheel does to the view. Nothing reaches the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scroll {
    Up,
    Down,
    PageUp,
    PageDown,
    Top,
    Bottom,
    Thinking,
}

/// A folder that only this user can read, and no link.
fn private(folder: &Path) -> Result<(), String> {
    let there = folder.symlink_metadata().map_err(|e| e.to_string())?;
    #[cfg(unix)]
    let open = std::os::unix::fs::PermissionsExt::mode(&there.permissions()) & 0o077 != 0;
    #[cfg(not(unix))]
    let open = false;
    match there.is_dir() && is_mine(&there) && !open {
        true => Ok(()),
        false => Err("it is not a folder of this user alone".into()),
    }
}

impl Viewer {
    pub fn open(folder: &Path) -> Result<Viewer, String> {
        let failed = |why: String| format!("the transcript of the agent cannot be shown: {why}");
        private(folder).map_err(failed)?;
        let lock = File::options()
            .read(true)
            .write(true)
            .open(folder.join(VIEWER_LOCK))
            .map_err(|e| failed(e.to_string()))?;
        lock.try_lock().map_err(|_| failed("a pane shows it already".into()))?;
        let log = File::open(folder.join(LOG)).map_err(|e| failed(e.to_string()))?;
        let mut app = App::new(None, "agent".into(), Summary::default(), None);
        app.chat.read_only = true;
        Ok(Viewer { app, log, folder: folder.to_path_buf(), read: 0, rest: Vec::new(), _lock: lock })
    }

    /// Whether the interface that writes is still there.
    pub fn writer_lives(&self) -> bool {
        crate::terminals::held(&self.folder.join(WRITER_LOCK))
    }

    /// Take what was written since the last call, and say whether the view changed.
    pub fn read(&mut self) -> bool {
        if self.log.seek(SeekFrom::Start(self.read)).is_err() {
            return false;
        }
        let mut new = Vec::new();
        let Ok(count) = self.log.read_to_end(&mut new) else { return false };
        self.read += count as u64;
        self.rest.extend(new);
        let Some(end) = self.rest.iter().rposition(|&b| b == b'\n') else { return false };
        let lines: Vec<u8> = self.rest.drain(..=end).collect();
        for line in lines.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            if let Ok(change) = serde_json::from_slice(line) {
                self.apply(change);
            }
        }
        true
    }

    fn apply(&mut self, change: Change) {
        match change {
            Change::Reset => self.app.clear_transcript(),
            Change::Set(at, kept) => {
                let transcript = &mut self.app.chat.transcript;
                let next = transcript.len();
                match transcript.get_mut(at) {
                    Some(entry) => *entry = kept.into(),
                    None if at == next => transcript.push(kept.into()),
                    None => {}
                }
            }
            Change::Add(at, more) => {
                if let Some(AgentEntry::Text(text) | AgentEntry::Thinking(text)) = self.app.chat.transcript.get_mut(at) {
                    text.push_str(&more);
                }
            }
            Change::Length(length) => self.app.chat.transcript.truncate(length),
            Change::State { active, streaming } => {
                self.app.chat.active = active;
                self.app.chat.streaming = streaming;
            }
        }
    }

    pub fn scroll(&mut self, how: Scroll) {
        let app = &mut self.app;
        match how {
            Scroll::Up => app.agent_scroll_up(),
            Scroll::Down => app.agent_scroll_down(),
            Scroll::PageUp => app.agent_page_up(),
            Scroll::PageDown => app.agent_page_down(),
            Scroll::Top => {
                app.chat.scroll = 0;
                app.chat.lines.moved = 0;
                app.chat.auto_scroll = false;
            }
            Scroll::Bottom => app.chat.auto_scroll = true,
            Scroll::Thinking => app.chat.thinking_expanded = !app.chat.thinking_expanded,
        }
    }
}
