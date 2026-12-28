//! The side of the interface: it sees what changed of the transcript and hands it to a thread,
//! which takes secrets out and writes it.

use super::{Change, Kept, LOG, VIEWER_LOCK, WRITER_LOCK};
use crate::agent::redact;
use crate::app::{AgentEntry, Chat};
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The least time between two looks at the transcript.
const PAUSE: Duration = Duration::from_millis(80);
/// How long a pane has to start before it is taken for closed.
const START: Duration = Duration::from_secs(30);

/// What tells whether an entry changed: its kind, where its text is and how long, and for a tool
/// whether it has its result.
type Stamp = (u8, usize, usize, bool);

/// What the thread is given of one look.
struct Look {
    /// Whether this is another conversation than the last.
    other: bool,
    length: usize,
    /// The entries that changed, with their places.
    changed: Vec<(usize, AgentEntry)>,
    active: bool,
    streaming: bool,
}

/// A pane that follows the transcript. Dropping it removes what was written.
pub struct AgentPane {
    folder: Option<tempfile::TempDir>,
    send: Option<mpsc::Sender<Look>>,
    writer: Option<JoinHandle<()>>,
    /// What was last handed on of each entry, and whether it was still arriving then.
    stamps: Vec<(Stamp, bool)>,
    conversation: Option<(u64, u64)>,
    state: (usize, bool, bool),
    looked: Option<Instant>,
    opened: Instant,
    seen: bool,
}

fn stamp(entry: &AgentEntry) -> Stamp {
    let text = |kind, t: &String| (kind, t.as_ptr() as usize, t.len(), false);
    match entry {
        AgentEntry::UserQuery(t) => text(0, t),
        AgentEntry::Thinking(t) => text(1, t),
        AgentEntry::Text(t) => text(2, t),
        AgentEntry::ToolCall { name, result, .. } => {
            let length = result.as_ref().map_or(name.len(), String::len);
            (3, name.as_ptr() as usize, length, result.is_some())
        }
        AgentEntry::Error(t) => text(4, t),
        AgentEntry::Usage { input_tokens, output_tokens } => (5, *input_tokens as usize, *output_tokens as usize, false),
        AgentEntry::StopReason(t) => text(6, t),
        AgentEntry::Done => (7, 0, 0, false),
    }
}

impl AgentPane {
    /// Make the folder that a pane reads. The folder is [`AgentPane::folder`].
    pub fn new() -> io::Result<AgentPane> {
        AgentPane::in_folder(crate::shared::run::temp_dir("agent-pane")?)
    }

    fn in_folder(folder: tempfile::TempDir) -> io::Result<AgentPane> {
        #[cfg(unix)]
        std::fs::set_permissions(folder.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        let path = folder.path().to_path_buf();
        let lock = crate::terminals::private_file(&path.join(WRITER_LOCK))?;
        lock.try_lock().map_err(io::Error::other)?;
        crate::terminals::private_file(&path.join(VIEWER_LOCK))?;
        let log = crate::terminals::private_file(&path.join(LOG))?;
        let (send, looks) = mpsc::channel();
        let writer = std::thread::spawn(move || {
            write(log, looks);
            drop(lock);
        });
        Ok(AgentPane {
            folder: Some(folder),
            send: Some(send),
            writer: Some(writer),
            stamps: Vec::new(),
            conversation: None,
            state: (0, false, false),
            looked: None,
            opened: Instant::now(),
            seen: false,
        })
    }

    pub fn folder(&self) -> &Path {
        self.folder.as_ref().map_or(Path::new(""), |f| f.path())
    }

    /// Whether the pane is open or still being opened. A pane that was closed stays closed.
    pub fn alive(&mut self) -> bool {
        let held = crate::terminals::held(&self.folder().join(VIEWER_LOCK));
        self.seen |= held;
        held || !self.seen && self.opened.elapsed() < START
    }

    /// Hand on what changed of `chat` since the last look, at most every 80 milliseconds.
    pub fn follow(&mut self, chat: &Chat) {
        if self.looked.is_some_and(|at| at.elapsed() < PAUSE) {
            return;
        }
        let conversation = (chat.id(), chat.turn);
        let other = self.conversation != Some(conversation);
        if other {
            self.stamps.clear();
        }
        let mut changed = Vec::new();
        for (at, entry) in chat.transcript.iter().enumerate() {
            // An entry that stops arriving is handed on once more, for the part that was held back.
            let now = (stamp(entry), chat.streaming && at + 1 == chat.transcript.len());
            if self.stamps.get(at) != Some(&now) {
                changed.push((at, entry.clone()));
                match self.stamps.get_mut(at) {
                    Some(stamp) => *stamp = now,
                    None => self.stamps.push(now),
                }
            }
        }
        self.stamps.truncate(chat.transcript.len());
        let state = (chat.transcript.len(), chat.active, chat.streaming);
        if !other && changed.is_empty() && state == self.state {
            return;
        }
        self.conversation = Some(conversation);
        self.state = state;
        self.looked = Some(Instant::now());
        if let Some(send) = &self.send {
            let _ = send.send(Look { other, length: state.0, changed, active: state.1, streaming: state.2 });
        }
    }
}

impl Drop for AgentPane {
    fn drop(&mut self) {
        self.send = None;
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

/// The part of a text that is still arriving and can be taken for whole: up to its last space, and
/// not into a private key whose end has not come. A secret that is only half there would not be
/// known for one.
fn settled(text: &str) -> &str {
    let mut end = text.rfind(char::is_whitespace).map_or(0, |at| at + 1);
    if let Some(key) = text.rfind("-----BEGIN ")
        && !text[key..].contains("-----END ")
    {
        end = end.min(key);
    }
    &text[..end]
}

fn clean(entry: AgentEntry, grows: bool) -> Kept {
    let text = |t: &str| redact::redact_secrets(t);
    let part = |t: &str| text(if grows { settled(t) } else { t });
    match entry {
        AgentEntry::UserQuery(t) => Kept::Question(text(&t)),
        AgentEntry::Thinking(t) => Kept::Thinking(part(&t)),
        AgentEntry::Text(t) => Kept::Text(part(&t)),
        AgentEntry::ToolCall { _id, name, mut input, result, is_error } => {
            redact::redact_value(&mut input);
            Kept::Tool { id: _id, name, input, result: result.map(|r| text(&r)), failed: is_error }
        }
        AgentEntry::Error(t) => Kept::Error(text(&t)),
        AgentEntry::Usage { input_tokens, output_tokens } => Kept::Usage(input_tokens, output_tokens),
        AgentEntry::StopReason(t) => Kept::Stop(text(&t)),
        AgentEntry::Done => Kept::Done,
    }
}

/// The lines that bring a reader from `written` to what `look` says.
fn changes(written: &mut Vec<Kept>, look: Look) -> Vec<Change> {
    let mut changes = Vec::new();
    if look.other {
        written.clear();
        changes.push(Change::Reset);
    }
    for (at, entry) in look.changed {
        let grows = look.streaming && at + 1 == look.length;
        let now = clean(entry, grows);
        let more = match (written.get(at), &now) {
            (Some(Kept::Text(old)), Kept::Text(new)) | (Some(Kept::Thinking(old)), Kept::Thinking(new)) => {
                new.strip_prefix(old.as_str()).map(str::to_string)
            }
            _ => None,
        };
        match more {
            Some(more) if more.is_empty() => continue,
            Some(more) => changes.push(Change::Add(at, more)),
            None if written.get(at) == Some(&now) => continue,
            None => changes.push(Change::Set(at, now.clone())),
        }
        match written.get_mut(at) {
            Some(old) => *old = now,
            None => written.push(now),
        }
    }
    written.truncate(look.length);
    changes.push(Change::Length(look.length));
    changes.push(Change::State { active: look.active, streaming: look.streaming });
    changes
}

fn write(mut log: File, looks: mpsc::Receiver<Look>) {
    let mut written = Vec::new();
    while let Ok(look) = looks.recv() {
        let mut text = Vec::new();
        for change in changes(&mut written, look) {
            if serde_json::to_writer(&mut text, &change).is_ok() {
                text.push(b'\n');
            }
        }
        if log.write_all(&text).is_err() {
            return;
        }
    }
}

/// The folder of a pane for tests, which needs no run.
#[cfg(test)]
pub(super) fn for_test(dir: &Path) -> (AgentPane, std::path::PathBuf) {
    let folder = tempfile::tempdir_in(dir).unwrap();
    let path = folder.path().to_path_buf();
    (AgentPane::in_folder(folder).unwrap(), path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_that_is_arriving_is_written_up_to_its_last_space_and_then_added_to() {
        let mut written = Vec::new();
        let look = |text: &str, streaming| Look {
            other: false,
            length: 1,
            changed: vec![(0, AgentEntry::Text(text.into()))],
            active: streaming,
            streaming,
        };
        let token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        let first = changes(&mut written, look(&format!("the token {}", &token[..12]), true));
        assert_eq!(first[0], Change::Set(0, Kept::Text("the token ".into())));
        let then = changes(&mut written, look(&format!("the token {token} is"), true));
        assert!(matches!(&then[0], Change::Add(0, more) if more.contains("redacted") && !more.contains("abcdef")), "{then:?}");
        let done = changes(&mut written, look(&format!("the token {token} is used"), false));
        assert_eq!(done[0], Change::Add(0, "is used".into()));
    }

    #[test]
    fn a_private_key_that_has_not_ended_is_held_back() {
        assert_eq!(settled("a key: -----BEGIN RSA PRIVATE KEY-----\nMIIE abc "), "a key: ");
        assert_eq!(settled("half a wo"), "half a ");
        assert_eq!(settled("word"), "");
    }
}
