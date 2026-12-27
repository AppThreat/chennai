//! The conversation as it is drawn. The core keeps the transcript of the question that runs; this
//! keeps what is drawn of it and of the questions before it, and takes over only what is new, so
//! that a long answer costs what arrived and not all of it every time.

use crate::state::rich;
use chennai::agent::markdown::visible;
use chennai::app::{AgentEntry, App};
use chennai::export::Turn;
use std::sync::Arc;

/// A part of an answer is cut off at a blank line when it is this long.
const PART: usize = 3000;
/// And at any line when no blank line came for this long.
const MOST: usize = 12_000;
/// Longer lines are broken, so that laying one out does not stall the window.
const LINE: usize = 2000;
/// The most of a tool's answer or of the model's reasoning that is drawn. All of it is copied.
pub const DRAWN: usize = 20_000;

/// Markdown that grows, in parts that no longer change and the one that still does.
#[derive(Default, Debug)]
pub struct Answer {
    /// All of it, with control characters made visible.
    pub source: String,
    pub parts: Vec<Arc<str>>,
    pub tail: String,
    /// The bytes of the core's text that were taken.
    taken: usize,
    line: usize,
}

/// The mark that a fenced block of code was opened with, when `text` ends inside one.
fn open_fence(text: &str) -> Option<String> {
    let mut open: Option<String> = None;
    for line in text.lines() {
        let line = line.trim_start();
        let Some(mark) = line.chars().next().filter(|c| matches!(c, '`' | '~')) else { continue };
        let length = line.chars().take_while(|c| *c == mark).count();
        if length < 3 {
            continue;
        }
        match &open {
            None => open = Some(mark.to_string().repeat(length)),
            Some(fence) if fence.starts_with(mark) && length >= fence.len() && line[length..].trim().is_empty() => {
                open = None
            }
            Some(_) => {}
        }
    }
    open
}

impl Answer {
    fn take(&mut self, text: &str) {
        let Some(new) = text.get(self.taken..).filter(|n| !n.is_empty()) else { return };
        self.taken = text.len();
        let new = visible(new);
        self.source.push_str(&new);
        for c in new.chars() {
            if c == '\n' {
                self.line = 0;
            } else if self.line >= LINE {
                self.tail.push('\n');
                self.line = 0;
            }
            self.tail.push(c);
            self.line += usize::from(c != '\n');
        }
        while self.tail.len() > PART && self.cut() {}
    }

    /// Take a part off the front of the tail. Returns whether there was a place to.
    fn cut(&mut self) -> bool {
        let mut from = PART;
        while !self.tail.is_char_boundary(from) {
            from -= 1;
        }
        // A blank line outside of a block of code, where the Markdown before it is complete.
        let blank = self.tail[from..]
            .match_indices("\n\n")
            .map(|(at, _)| from + at + 2)
            .take_while(|at| *at <= MOST)
            .find(|at| open_fence(&self.tail[..*at]).is_none());
        if let Some(at) = blank {
            if at >= self.tail.len() {
                return false;
            }
            let rest = self.tail.split_off(at);
            self.parts.push(std::mem::replace(&mut self.tail, rest).into());
            return true;
        }
        if self.tail.len() <= MOST {
            return false;
        }
        let mut most = MOST;
        while !self.tail.is_char_boundary(most) {
            most -= 1;
        }
        let at = self.tail[..most].rfind('\n').map_or(most, |at| at + 1);
        let mut rest = self.tail.split_off(at);
        let mut front = std::mem::take(&mut self.tail);
        if let Some(fence) = open_fence(&front) {
            // The block goes on in the next part.
            front.push_str(&format!("\n{fence}\n"));
            rest = format!("{fence}\n{rest}");
        }
        self.parts.push(front.into());
        self.tail = rest;
        true
    }
}

#[derive(Debug)]
pub struct Tool {
    pub name: String,
    /// What the call is about, in one line.
    pub about: String,
    pub input: String,
    /// [`Self::input`] and [`Self::result`] as they are read, in Markdown.
    pub asked: Arc<str>,
    pub answered: Option<Arc<str>>,
    /// The file that the call was about.
    pub file: Option<String>,
    pub result: Option<Arc<str>>,
    pub failed: bool,
    pub open: bool,
}

#[derive(Debug)]
pub enum Block {
    Question(String),
    Answer(Answer),
    Thinking { text: String, open: bool },
    Tool(Tool),
    /// Something that the run says about itself, and whether it is a failure.
    Note { text: String, failed: bool },
    /// Where a run ended, with the tokens that it used.
    End { input: u32, output: u32 },
    /// An entry of the core that draws nothing.
    Nothing,
}

#[derive(Default)]
pub struct Transcript {
    pub blocks: Vec<Block>,
    /// The first block of the question that the core's transcript holds.
    base: usize,
    turn: u64,
}

/// The first [`DRAWN`] bytes of `text`, with a note when there is more.
pub fn drawn(text: &str) -> String {
    let mut most = DRAWN.min(text.len());
    while !text.is_char_boundary(most) {
        most -= 1;
    }
    let mut out: String = text[..most]
        .lines()
        .map(|l| match l.char_indices().nth(400) {
            Some((at, _)) => format!("{}...", &l[..at]),
            None => l.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    if most < text.len() {
        out.push_str(&format!("\n... {} more bytes, which Copy takes too", text.len() - most));
    }
    out
}

fn about(input: &serde_json::Value) -> String {
    let Some(map) = input.as_object() else { return String::new() };
    let value = |v: &serde_json::Value| v.as_str().map_or_else(|| v.to_string(), String::from);
    let pairs: Vec<String> = map.iter().take(3).map(|(k, v)| format!("{k}={}", value(v))).collect();
    chennai::views::one_line(&pairs.join("  "))
}

fn new_block(entry: &AgentEntry, app: &App) -> Block {
    match entry {
        AgentEntry::UserQuery(text) => Block::Question(visible(text)),
        AgentEntry::Text(_) => Block::Answer(Answer::default()),
        AgentEntry::Thinking(_) => Block::Thinking { text: String::new(), open: false },
        AgentEntry::ToolCall { name, input, .. } => Block::Tool(Tool {
            asked: rich::data(&input.to_string(), None, drawn).into(),
            answered: None,
            file: ["path", "file"].iter().find_map(|key| input.get(*key)?.as_str()).map(String::from),
            name: visible(name),
            about: about(input),
            input: visible(&serde_json::to_string_pretty(input).unwrap_or_default()),
            result: None,
            failed: false,
            open: false,
        }),
        AgentEntry::Error(text) => Block::Note { text: visible(text), failed: true },
        AgentEntry::StopReason(reason) => match reason.as_str() {
            "end_turn" | "stop" | "tool_use" | "tool_calls" => Block::Nothing,
            "cancelled" => Block::Note { text: "Stopped.".into(), failed: false },
            other => Block::Note { text: format!("The answer ended early: {}", visible(other)), failed: false },
        },
        AgentEntry::Done => Block::End { input: app.agent_total_in, output: app.agent_total_out },
        AgentEntry::Usage { .. } => Block::Nothing,
    }
}

impl Transcript {
    /// Take over what the core's transcript has that is not here yet.
    pub fn sync(&mut self, app: &App) {
        if app.agent_turn() != self.turn {
            self.turn = app.agent_turn();
            if app.agent_transcript.is_empty() && app.agent_history.is_empty() {
                // The session was cleared.
                self.blocks.clear();
            }
            self.base = self.blocks.len();
        }
        for (i, entry) in app.agent_transcript.iter().enumerate() {
            let at = self.base + i;
            if at == self.blocks.len() {
                self.blocks.push(new_block(entry, app));
            }
            let Some(block) = self.blocks.get_mut(at) else { break };
            match (block, entry) {
                (Block::Answer(answer), AgentEntry::Text(text)) => answer.take(text),
                (Block::Thinking { text, .. }, AgentEntry::Thinking(new)) if text.len() < DRAWN => {
                    let cut = new.char_indices().nth(DRAWN).map_or(new.len(), |(at, _)| at);
                    if visible(&new[..cut]) != *text {
                        *text = visible(&new[..cut]);
                    }
                }
                (Block::Tool(tool), AgentEntry::ToolCall { result: Some(result), is_error, .. })
                    if tool.result.is_none() =>
                {
                    tool.answered = Some(rich::data(result, tool.file.as_deref(), drawn).into());
                    tool.result = Some(visible(result).into());
                    tool.failed = *is_error;
                }
                _ => {}
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// The answer of the run that ends at the block `end`, as Markdown.
    pub fn answer_before(&self, end: usize) -> String {
        let run = self.blocks[..end.min(self.blocks.len())]
            .iter()
            .rev()
            .take_while(|b| !matches!(b, Block::Question(_)));
        let mut texts: Vec<&str> = run
            .filter_map(|b| match b {
                Block::Answer(a) => Some(a.source.trim()),
                _ => None,
            })
            .collect();
        texts.reverse();
        texts.join("\n\n")
    }

    pub fn has_question(&self) -> bool {
        self.blocks.iter().any(|b| matches!(b, Block::Question(_)))
    }

    /// The questions and what was answered to each, without the tools and the reasoning.
    pub fn turns(&self) -> Vec<Turn> {
        let mut turns: Vec<Turn> = Vec::new();
        for block in &self.blocks {
            match (block, turns.last_mut()) {
                (Block::Question(question), _) => turns.push(Turn { question: question.clone(), answer: String::new() }),
                // The lines about what a run cost are not part of an answer.
                (Block::Answer(answer), Some(turn)) if !answer.source.trim_start().starts_with("[profile]") => {
                    let answer = answer.source.trim();
                    if !turn.answer.is_empty() && !answer.is_empty() {
                        turn.answer.push_str("\n\n");
                    }
                    turn.answer.push_str(answer);
                }
                _ => {}
            }
        }
        turns
    }

    /// Everything that was asked and answered, as Markdown.
    pub fn markdown(&self) -> String {
        let mut out = String::new();
        for block in &self.blocks {
            match block {
                Block::Question(q) => out.push_str(&format!("## {}\n\n", q.replace('\n', " "))),
                Block::Answer(a) => out.push_str(&format!("{}\n\n", a.source.trim())),
                _ => {}
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take(pieces: &[&str]) -> Answer {
        let mut answer = Answer::default();
        let mut all = String::new();
        for piece in pieces {
            all.push_str(piece);
            answer.take(&all);
        }
        answer
    }

    #[test]
    fn a_long_answer_is_drawn_in_parts_that_hold_all_of_it() {
        let paragraph = format!("{}\n\n", "word ".repeat(100));
        let pieces = vec![paragraph.as_str(); 40];
        let answer = take(&pieces);
        assert!(answer.parts.len() > 3, "{}", answer.parts.len());
        assert!(answer.parts.iter().all(|p| p.len() <= MOST && p.ends_with("\n\n")));
        let joined = answer.parts.concat() + &answer.tail;
        assert_eq!(joined, answer.source);
    }

    #[test]
    fn a_block_of_code_that_is_cut_is_closed_and_opened_again() {
        let code = format!("```java\n{}", "int a = 1;\n".repeat(3000));
        let answer = take(&[&code]);
        for part in &answer.parts {
            assert!(open_fence(part).is_none(), "a part ends inside its block");
        }
        assert!(answer.tail.starts_with("```"));
    }

    #[test]
    fn a_line_without_an_end_is_broken_and_copied_as_it_was() {
        let line = "a".repeat(10_000);
        let answer = take(&[&line]);
        assert!(answer.tail.lines().all(|l| l.len() <= LINE));
        assert_eq!(answer.source, line);
    }
}
