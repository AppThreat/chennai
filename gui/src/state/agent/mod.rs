//! The state of the Agent section: the question that is typed, the conversation and what can be
//! done with it. The core asks the model; nothing here talks to it.

mod tabs;
mod transcript;

use super::tabs::Tabs;
use super::{Jobs, Open, SectionState, State};
use chennai::present::FileIndex;
use rune::{TextEdit, Tx};

pub use tabs::{AgentTab, KeptList, Mark, Meta};
pub use transcript::{Answer, Block, DRAWN, Tool, Transcript, drawn};

/// The commands of the agent that the question field completes.
pub const SLASH: [(&str, &str); 7] = [
    ("/security-review", "Audit the code for vulnerabilities"),
    ("/code-review", "Review the code for bugs and quality"),
    ("/explain", "Explain how the code works"),
    ("/trace", "Follow a data flow from end to end"),
    ("/audit", "Audit with several agents, which can take long and many tokens"),
    ("/orchestrate", "Give an objective to several agents"),
    ("/clear", "Forget the conversation"),
];

/// How many parts of the conversation are drawn at once, the last ones.
pub const SHOWN: usize = 60;

#[derive(Default)]
pub struct AgentState {
    pub question: TextEdit,
    pub transcript: Transcript,
    /// The chosen entry of the list of commands, when that is open.
    pub slash: usize,
    /// The list of commands was closed for what is typed now.
    pub slash_closed: bool,
    /// How many more parts than [`SHOWN`] are drawn.
    pub earlier: usize,
    /// Whether the user has scrolled away from the end.
    pub away: bool,
    /// A block was opened or closed, so what the user looks at stays where it is and the end is
    /// not followed until they go there.
    pub held: bool,
    /// What the tab is, beside what is on screen of it.
    pub meta: Meta,
    pub tabs: Tabs<AgentTab>,
    /// The new name of the tab on screen, while it is typed.
    pub renaming: Option<TextEdit>,
    /// The tab that is to be closed once the question about its run is answered.
    pub closing: Option<u64>,
    /// The list of the conversations that are kept, while it is open.
    pub kept_list: Option<KeptList>,
}

impl AgentState {
    pub fn follow_end(&mut self) {
        self.away = false;
        self.held = false;
    }

    /// The commands that fit what is typed.
    pub fn commands(&self) -> Vec<(&'static str, &'static str)> {
        let typed = self.question.text.as_str();
        if self.slash_closed || !typed.starts_with('/') || typed.contains(char::is_whitespace) {
            return Vec::new();
        }
        SLASH.into_iter().filter(|(c, _)| c.starts_with(typed) && *c != typed).collect()
    }
}

impl SectionState for AgentState {
    fn refresh(&mut self, project: &mut Open, _jobs: &Jobs) {
        self.follow(&project.driver.app);
        self.transcript.sync(&project.driver.app);
    }
}

impl State {
    /// Put a question to the agent. Returns whether it was taken.
    pub fn ask(&mut self, question: &str, tx: &mut Tx) -> bool {
        let text = question.trim().to_string();
        let free = self.app().is_some_and(|a| a.agent_enabled && !a.chat.active);
        if text.is_empty() || (!free && text != "/clear") {
            return false;
        }
        let toasts = self.toasts.len();
        self.command(tx, |app| app.question(&text));
        self.toasts.truncate(toasts);
        self.agent.follow_end();
        self.agent.earlier = 0;
        tx.scroll_to_bottom_instant("transcript");
        true
    }

    pub fn send_question(&mut self, tx: &mut Tx) {
        let question = self.agent.question.text.clone();
        if self.ask(&question, tx) {
            self.agent.question = TextEdit::default();
            self.agent.question.focused = true;
            self.agent.slash = 0;
        }
    }

    pub fn complete_command(&mut self, at: usize) {
        if let Some((command, _)) = self.agent.commands().get(at) {
            self.agent.question = TextEdit::new(format!("{command} "));
            self.agent.question.focused = true;
            self.agent.slash = 0;
        }
    }

    pub fn stop_agent(&mut self, tx: &mut Tx) {
        if self.app().is_some_and(|a| a.chat.active) {
            self.explore_command(tx, |app| app.cancel_agent());
        }
    }

    /// Open or close a tool call or a piece of reasoning.
    pub fn toggle_block(&mut self, at: usize) {
        match self.agent.transcript.blocks.get_mut(at) {
            Some(Block::Tool(tool)) => tool.open = !tool.open,
            Some(Block::Thinking { open, .. }) => *open = !*open,
            _ => return,
        }
        self.agent.held = true;
    }

    /// Follow a link of an answer. A place of the project opens its code, a finding its page, and
    /// a web address is asked about. Nothing else opens.
    pub fn answer_link(&mut self, target: &str, tx: &mut Tx) {
        if let Some(place) = target.strip_prefix("chennai:file:") {
            let (path, line) = place.rsplit_once(':').unwrap_or((place, ""));
            // Only a file that the project has, whatever the answer wrote.
            let file = self.explore.files.as_ref().and_then(|f: &std::sync::Arc<FileIndex>| f.resolve(path)).map(String::from);
            match file {
                Some(file) => self.open_code(&file, line.parse().ok()),
                None => self.toast("The project has no such file", tx),
            }
        } else if let Some(id) = target.strip_prefix("chennai:finding:") {
            if self.app().is_some_and(|a| a.findings.all.iter().any(|f| f.id == id)) {
                self.show_finding(id, tx);
            }
        } else if target.starts_with("https://") || target.starts_with("http://") {
            self.link = Some(target.to_string());
        } else {
            self.toast("This link is not opened", tx);
        }
    }
}
