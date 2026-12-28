//! The transcript of the agent in a pane of its own, which follows the conversation that the
//! interface shows while that goes on with other things.
//!
//! The interface writes what changes of the transcript into a file that only the user can read, in
//! a new folder of that kind, with secrets taken out as in the conversations that are kept
//! ([`writer`]). `chennai agent-pane <folder>`, which is opened in a split, reads it and draws it
//! with the same view ([`view`]). The pane takes no commands for the agent. Each side holds a lock
//! on a file of its own, so that each notices when the other is gone, and closing one does no harm
//! to the other.

pub mod view;
mod writer;

pub use writer::AgentPane;

use crate::app::AgentEntry;
use serde::{Deserialize, Serialize};

/// The file that is written, and the locks of the two sides.
const LOG: &str = "transcript.jsonl";
const WRITER_LOCK: &str = "writer.lock";
const VIEWER_LOCK: &str = "viewer.lock";

/// One line of the file.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Change {
    /// Another conversation begins: nothing of what was there stays.
    Reset,
    /// The entry at this place, which is new or changed.
    Set(usize, Kept),
    /// More of the text of the entry at this place.
    Add(usize, String),
    /// How many entries there are.
    Length(usize),
    /// Whether the agent works, and whether the last entry still grows.
    State { active: bool, streaming: bool },
}

/// An [`AgentEntry`] as it is written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kept {
    Question(String),
    Thinking(String),
    Text(String),
    Tool { id: String, name: String, input: serde_json::Value, result: Option<String>, failed: bool },
    Error(String),
    Usage(u32, u32),
    Stop(String),
    Done,
}

impl From<Kept> for AgentEntry {
    fn from(kept: Kept) -> AgentEntry {
        match kept {
            Kept::Question(text) => AgentEntry::UserQuery(text),
            Kept::Thinking(text) => AgentEntry::Thinking(text),
            Kept::Text(text) => AgentEntry::Text(text),
            Kept::Tool { id, name, input, result, failed } => {
                AgentEntry::ToolCall { _id: id, name, input, result, is_error: failed }
            }
            Kept::Error(why) => AgentEntry::Error(why),
            Kept::Usage(input_tokens, output_tokens) => AgentEntry::Usage { input_tokens, output_tokens },
            Kept::Stop(reason) => AgentEntry::StopReason(reason),
            Kept::Done => AgentEntry::Done,
        }
    }
}

#[cfg(test)]
mod tests;
