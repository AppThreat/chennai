//! One conversation with the agent, and the conversations that a session holds beside each
//! other. One of them is current. The runs of all of them go on, and [`crate::driver::Driver`]
//! looks after each.

use super::turns::Ticket;
use super::*;
use crate::agent::provider::{AgentEvent, Message};
use crate::agent::state::RunState;
use crate::agent::AgentCtx;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Tells the conversations of a process apart.
pub type ChatId = u64;

fn number() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// What a run of a conversation does now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Idle,
    /// The question waits: for a turn, for the analysis or for the engine.
    Waiting,
    Running,
}

pub struct Chat {
    id: ChatId,
    pub active: bool,
    pub rx: Option<mpsc::Receiver<AgentEvent>>,
    pub cancel: Arc<AtomicBool>,
    /// Rendered transcript entries for the agent view.
    pub transcript: Vec<AgentEntry>,
    /// Scroll position in the agent transcript, measured in rendered lines (the
    /// index of the top visible line).
    pub scroll: usize,
    /// Total rendered line count and viewport height of the transcript, recorded
    /// during render so the scroll handlers can clamp without re-rendering.
    pub total_lines: usize,
    pub viewport: usize,
    /// Whether to auto-scroll to the bottom as new content arrives.
    pub auto_scroll: bool,
    /// Whether the last entry of the transcript still grows with what arrives.
    pub(crate) streaming: bool,
    /// The transcript is only shown, in a pane that takes no commands for the agent.
    pub(crate) read_only: bool,
    /// The lines of the transcript that are made already.
    pub(crate) lines: crate::ui::agent::Lines,
    /// The agent's last recorded query text (for scrollback entry update).
    pub query_text: String,
    /// Override prompt body loaded from a slash-command template, if any. It is
    /// appended to the base system prompt rather than replacing it, so the atom
    /// summary and grounding rules are always present.
    pub slash_prompt: Option<String>,
    /// Tool allowlist for the active slash command (`tools:` frontmatter).
    pub slash_tools: Option<Vec<String>>,
    /// Effort override for the active slash command (`effort:` frontmatter).
    pub slash_effort: Option<String>,
    /// Whether the report has been saved for the current agent run.
    pub report_saved: bool,
    /// Where the last report was written.
    pub report_path: Option<PathBuf>,
    /// The call of the agent whose flows are in the flow view.
    pub(crate) flows: Option<String>,
    /// Whether flows were found while the conversation was parked, so that they are still to be
    /// put into the flow view.
    pub(crate) flows_waiting: bool,
    /// How often the transcript was begun anew, which tells one question of the agent from the next.
    pub(crate) turn: u64,
    /// Conversation history (LLM messages) carried across prompts so follow-up
    /// questions retain context from earlier turns. Seeded into each new agent
    /// run and refreshed when the run completes. Cleared by `clear_session`.
    pub history: Vec<Message>,
    /// What is kept of the questions and answers.
    pub(crate) kept: super::conversation::Conversation,
    /// When true, thinking blocks are shown in full (not collapsed to 120-char preview).
    pub thinking_expanded: bool,
    /// Cumulative token usage across the current agent run (for the usage meter).
    pub total_in: u32,
    pub total_out: u32,
    /// Animation frame for the running spinner.
    pub spinner: usize,
    /// Name of the most recently invoked tool (shown in the progress footer).
    pub last_tool: Option<String>,
    /// When true, the next agent run uses orchestrator mode (triggered by
    /// `/orchestrate` or `/audit`). Cleared after the run starts.
    pub orchestrate_once: bool,
    /// Free-text objective passed after `/orchestrate [objective...]` or
    /// `/audit [objective...]`. Fed into the orchestrator's seed prompt.
    pub orchestrate_objective: Option<String>,
    /// Where the conversation keeps the state of its runs.
    pub(crate) run_state: RunState,
    /// The context of the next run of the agent, which a thread is making, and what the user should
    /// know about the facts that are in it.
    pub(crate) preparing: Option<mpsc::Receiver<(AgentCtx, Vec<String>)>>,
    /// The number of the question, which is its place in the line for a turn.
    pub(crate) asked: u64,
    pub(crate) ticket: Option<Ticket>,
}

impl Default for Chat {
    fn default() -> Self {
        Chat {
            id: number(),
            active: false,
            rx: None,
            cancel: Default::default(),
            transcript: Vec::new(),
            scroll: 0,
            total_lines: 0,
            viewport: 0,
            auto_scroll: true,
            streaming: false,
            read_only: false,
            lines: Default::default(),
            query_text: String::new(),
            slash_prompt: None,
            slash_tools: None,
            slash_effort: None,
            report_saved: false,
            report_path: None,
            flows: None,
            flows_waiting: false,
            turn: 0,
            history: Vec::new(),
            kept: Default::default(),
            thinking_expanded: false,
            total_in: 0,
            total_out: 0,
            spinner: 0,
            last_tool: None,
            orchestrate_once: false,
            orchestrate_objective: None,
            run_state: RunState::default(),
            preparing: None,
            asked: 0,
            ticket: None,
        }
    }
}

impl Chat {
    pub fn id(&self) -> ChatId {
        self.id
    }

    pub fn progress(&self) -> Progress {
        match (self.active, self.rx.is_some() || self.preparing.is_some()) {
            (false, _) => Progress::Idle,
            (true, false) => Progress::Waiting,
            (true, true) => Progress::Running,
        }
    }

    /// Take the number of a new question, which makes the run of this conversation due.
    pub(crate) fn begin(&mut self) {
        self.active = true;
        self.rx = None;
        self.preparing = None;
        self.ticket = None;
        self.asked = number();
        // A run that was stopped may still look at the flag that it was given.
        self.cancel = Default::default();
    }

    /// Whether the last run ended with a failure.
    pub fn failed(&self) -> bool {
        !self.active && self.transcript.iter().rev().any(|e| matches!(e, AgentEntry::Error(_)))
    }

    /// The first question of the conversation, also of one that was taken up.
    pub fn first_question(&self) -> Option<&str> {
        self.kept.first_question().or_else(|| {
            self.transcript.iter().find_map(|e| match e {
                AgentEntry::UserQuery(q) => Some(q.as_str()),
                _ => None,
            })
        })
    }

    /// The file of `.chen/conversations` that this conversation is kept in.
    pub fn saved_in(&self) -> Option<&std::path::Path> {
        self.kept.file()
    }
}

/// The session and its conversations.
impl App {
    /// The current conversation and the parked ones.
    pub fn chats(&self) -> impl Iterator<Item = &Chat> {
        std::iter::once(&self.chat).chain(&self.parked)
    }

    pub fn chat_of(&self, id: ChatId) -> Option<&Chat> {
        self.chats().find(|c| c.id == id)
    }

    /// Whether the run of the current conversation has the place where results are shown.
    pub(crate) fn chat_in_front(&self) -> bool {
        self.chat.active && !self.chat_apart
    }

    /// Whether any conversation of the session has a run that waits or goes on.
    pub fn any_running(&self) -> bool {
        self.chats().any(|c| c.active)
    }

    /// Whether what is asked and answered here is kept in the project.
    pub fn keeps_conversations(&self) -> bool {
        self.chat.kept.kept
    }

    /// Keep the conversations of the session from here on, or do not.
    pub fn set_keeps_conversations(&mut self, keep: bool) {
        for chat in std::iter::once(&mut self.chat).chain(&mut self.parked) {
            chat.kept.kept = keep;
        }
    }

    /// Begin another conversation and make it current.
    pub fn new_chat(&mut self) -> ChatId {
        let mut chat = Chat::default();
        chat.kept.kept = self.chat.kept.kept;
        chat.thinking_expanded = self.chat.thinking_expanded;
        self.parked.push(std::mem::replace(&mut self.chat, chat));
        self.chat.id
    }

    /// Make the conversation `id` current. Flows that it found meanwhile are shown now.
    pub fn show_chat(&mut self, id: ChatId) -> bool {
        if self.chat.id == id {
            return true;
        }
        let Some(at) = self.parked.iter().position(|c| c.id == id) else { return false };
        std::mem::swap(&mut self.chat, &mut self.parked[at]);
        if std::mem::take(&mut self.chat.flows_waiting) {
            self.install_pending_flows();
        }
        true
    }

    /// Stop the run of the conversation `id`, if one goes on, keep what it has answered so far and
    /// forget the conversation. The current one is followed by a parked one, or by an empty one
    /// when there is none.
    pub fn close_chat(&mut self, id: ChatId) {
        if self.chat.id == id {
            self.keep_unfinished();
        } else if let Some(away) = self.step_into(id) {
            self.keep_unfinished();
            self.step_back(away);
        }
        if let Some(at) = self.parked.iter().position(|c| c.id == id) {
            self.parked.remove(at).cancel.store(true, Ordering::SeqCst);
        } else if self.chat.id == id {
            let closed = if self.parked.is_empty() {
                self.new_chat();
                self.parked.pop()
            } else {
                self.parked.pop().map(|next| std::mem::replace(&mut self.chat, next))
            };
            if let Some(closed) = closed {
                closed.cancel.store(true, Ordering::SeqCst);
            }
        }
        self.waker.wake();
    }

    /// The conversations that are not current.
    pub(crate) fn parked_chats(&self) -> Vec<ChatId> {
        self.parked.iter().map(|c| c.id).collect()
    }

    /// Do `work` with the conversation `id` in the place of the current one. What the work finds
    /// and says does not reach what the session shows.
    pub(crate) fn step_into(&mut self, id: ChatId) -> Option<Away> {
        let at = self.parked.iter().position(|c| c.id == id)?;
        std::mem::swap(&mut self.chat, &mut self.parked[at]);
        self.away = true;
        Some(Away { at, status: self.status.clone() })
    }

    pub(crate) fn step_back(&mut self, away: Away) {
        std::mem::swap(&mut self.chat, &mut self.parked[away.at]);
        self.away = false;
        self.status = away.status;
    }

    /// Stop the runs of all conversations.
    pub fn cancel_all(&mut self) {
        for chat in std::iter::once(&mut self.chat).chain(&mut self.parked) {
            chat.cancel.store(true, Ordering::SeqCst);
            chat.ticket = None;
        }
        self.waker.wake();
    }
}

/// What [`App::step_into`] changed.
pub(crate) struct Away {
    at: usize,
    status: String,
}
