//! What was asked and answered in a project, kept below `.chen/conversations`.
//!
//! A conversation is a sealed file with the questions, the answers and the names of the tools that
//! were used, with secrets taken out. The model's own history is not kept. A conversation can be
//! read again, and the next question then carries a short summary of it.

use super::{App, AgentEntry, Screen};
use crate::agent::markdown::{clip, visible};
use crate::agent::{redact, seal};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Where the conversations of a project are, below `.chen`.
pub(crate) const FOLDER: &str = "conversations";
/// The most characters of one question or answer that are kept.
const MAX_KEPT: usize = 100_000;
/// How many of the last questions a summary holds, and how much of each.
const SUMMED: usize = 3;
const MAX_SUMMED: usize = 600;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Turn {
    question: String,
    answer: String,
    #[serde(default)]
    tools: Vec<String>,
}

#[derive(Debug, Default)]
pub(crate) struct Conversation {
    /// Whether conversations are kept at all.
    pub(crate) kept: bool,
    file: Option<PathBuf>,
    turns: Vec<Turn>,
    /// The question of the last turn, by [`App::agent_turn`].
    last: u64,
    /// What the next question carries of a conversation that is taken up again.
    summary: Option<String>,
}

impl Conversation {
    /// The next question begins another conversation.
    pub(crate) fn end(&mut self) {
        *self = Conversation { kept: self.kept, ..Default::default() };
    }

    /// The question as the model gets it.
    pub(crate) fn with_summary(&mut self, question: &str) -> String {
        match self.summary.take() {
            Some(summary) => format!("{summary}\nThe question now: {question}"),
            None => question.to_string(),
        }
    }
}

fn folder(root: &Path) -> PathBuf {
    crate::shared::places::conversations(root)
}

/// The conversations of the project at `root` that this user's chennai wrote, the latest first.
fn all(root: &Path) -> Vec<(PathBuf, Vec<Turn>)> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(folder(root))
        .into_iter()
        .flatten()
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    let read = |path: PathBuf| Some((serde_json::from_str(&seal::read(&path)?).ok()?, path));
    files.into_iter().rev().filter_map(read).map(|(turns, path)| (path, turns)).collect()
}

fn summary(turns: &[Turn]) -> String {
    let short = |text: &str| clip(&text.split_whitespace().collect::<Vec<_>>().join(" "), MAX_SUMMED);
    let mut said = String::from(
        "This takes up an earlier conversation about this project. The code may have changed since. In short:\n",
    );
    for turn in &turns[turns.len().saturating_sub(SUMMED)..] {
        said.push_str(&format!("Asked: {}\nAnswered: {}\n", short(&turn.question), short(&turn.answer)));
    }
    said
}

impl App {
    /// Add the question that has just been answered to the conversation's file.
    pub(crate) fn keep_conversation(&mut self) {
        let Some(root) = self.findings.root().map(Path::to_path_buf).filter(|_| self.conversation.kept) else { return };
        let Some(AgentEntry::UserQuery(question)) = self.agent_transcript.first() else { return };
        let clean = |text: &str| clip(&redact::redact_secrets(text), MAX_KEPT);
        let mut turn = Turn { question: clean(question), answer: String::new(), tools: Vec::new() };
        let mut answer = String::new();
        for entry in &self.agent_transcript {
            match entry {
                AgentEntry::Text(text) => answer.push_str(text),
                AgentEntry::Error(why) => answer.push_str(&format!("\nThe run failed: {why}\n")),
                AgentEntry::ToolCall { name, .. } => turn.tools.push(name.clone()),
                _ => {}
            }
        }
        turn.answer = clean(&answer);
        let conversation = &mut self.conversation;
        if conversation.last == self.agent_turn {
            conversation.turns.pop();
        }
        conversation.last = self.agent_turn;
        conversation.turns.push(turn);
        let file = conversation.file.get_or_insert_with(|| {
            let time = std::time::UNIX_EPOCH.elapsed().unwrap_or_default().as_millis();
            folder(&root).join(format!("{time:015}-{}.json", std::process::id()))
        });
        let written = serde_json::to_string_pretty(&conversation.turns).map_err(|e| e.to_string());
        let written = written.and_then(|text| {
            std::fs::create_dir_all(folder(&root)).map_err(|e| e.to_string())?;
            seal::write(file, &text)
        });
        if let Err(why) = written {
            self.status = format!("the conversation was not kept: {why}");
        }
    }

    /// `:conversations` lists what was asked in this project before, and `:conversations N` shows
    /// one, which the next question then takes up.
    pub(crate) fn conversations_command(&mut self, text: &str) {
        let (status, ok) = match self.conversations_step(text.split_whitespace().nth(1)) {
            Ok(status) => (status, true),
            Err(why) => (why, false),
        };
        self.repl.record(text, status.clone(), ok);
        self.status = status.lines().next().unwrap_or_default().to_string();
    }

    fn conversations_step(&mut self, number: Option<&str>) -> Result<String, String> {
        let root = self.findings.root().map(Path::to_path_buf).ok_or("there is no project folder to look in yet")?;
        let mut all = all(&root);
        if all.is_empty() {
            return Err("no conversation is kept for this project".into());
        }
        let Some(number) = number else {
            let lines = all.iter().take(20).enumerate().map(|(n, (_, turns))| {
                let first = turns.first().map_or("", |t| &t.question);
                format!("{:>3}  {} question(s): {}", n + 1, turns.len(), clip(&visible(first).replace('\n', " "), 80))
            });
            let lines = lines.collect::<Vec<_>>().join("\n");
            return Ok(format!(":conversations N shows one and takes it up\n{lines}"));
        };
        let at = number.parse::<usize>().ok().filter(|n| (1..=all.len()).contains(n));
        let at = at.ok_or_else(|| format!("there is no conversation {number}"))?;
        if self.agent_active {
            return Err("the agent is still answering".into());
        }
        let (file, turns) = all.swap_remove(at - 1);
        self.clear_transcript();
        for turn in &turns {
            self.agent_transcript.push(AgentEntry::UserQuery(visible(&turn.question)));
            self.agent_transcript.push(AgentEntry::Text(visible(&turn.answer)));
            self.agent_transcript.push(AgentEntry::Done);
        }
        self.agent_history.clear();
        self.conversation.summary = Some(summary(&turns));
        self.conversation.file = Some(file);
        self.conversation.last = 0;
        self.conversation.turns = turns;
        self.choose(Screen::Agent);
        Ok("the next question takes up this conversation".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Summary;

    fn app(root: &Path, kept: bool) -> App {
        let mut app = App::new(None, "x".into(), Summary::default(), None);
        app.findings.set_root(root.to_path_buf());
        app.conversation.kept = kept;
        app
    }

    fn answered(app: &mut App, question: &str, answer: &str) {
        app.clear_transcript();
        app.agent_transcript.push(AgentEntry::UserQuery(question.into()));
        app.agent_transcript.push(AgentEntry::Text(answer.into()));
        app.keep_conversation();
    }

    #[test]
    fn a_conversation_is_kept_without_secrets_and_taken_up_with_a_summary() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = app(dir.path(), true);
        answered(&mut first, "Is token=ghp_abcdefghijklmnopqrstuvwxyz0123456789 used?", "It is not.");
        answered(&mut first, "And now?", "No.");
        let files = all(dir.path());
        assert_eq!((files.len(), files[0].1.len()), (1, 2));
        let written = std::fs::read_to_string(&files[0].0).unwrap();
        assert!(!written.contains("ghp_abcdefghij"), "{written}");

        let mut later = app(dir.path(), true);
        later.conversations_command(":conversations 1");
        assert_eq!(later.agent_transcript.len(), 6);
        let asked = later.conversation.with_summary("Why?");
        assert!(asked.contains("Asked: And now?") && asked.ends_with("The question now: Why?"), "{asked}");
        assert_eq!(later.conversation.with_summary("Why?"), "Why?");
        answered(&mut later, "Why?", "Because.");
        assert_eq!(all(dir.path())[0].1.len(), 3);

        // A file that chennai did not write is not read.
        std::fs::write(folder(dir.path()).join("999999999999999-1.json"), "[]").unwrap();
        assert_eq!(all(dir.path()).len(), 1);
    }

    #[test]
    fn nothing_is_kept_when_conversations_are_turned_off() {
        let dir = tempfile::tempdir().unwrap();
        answered(&mut app(dir.path(), false), "Why?", "Because.");
        assert!(!dir.path().join(".chen").exists());
    }
}
