//! The conversations of a project, one in each tab. The core holds them and runs them; the one
//! of the tab on screen is its current one.

use super::super::tabs::{Places, Tabs};
use super::{AgentState, State, Transcript};
use crate::state::Tabbed;
use chennai::agent::markdown::visible;
use chennai::app::{App, ChatId, ChatProgress, Opened, Saved, read_conversation, saved_conversations};
use rune::{TextEdit, Tx};
use std::path::Path;
use std::sync::Arc;

/// The most characters of a title.
const TITLE: usize = 60;

#[derive(Debug, Default, Clone)]
pub struct Meta {
    /// The conversation of the core, and none before the tab was on screen.
    pub chat: ChatId,
    /// The name that was given to it.
    pub name: Option<String>,
    /// Whether it ran or waited when it was last looked at.
    busy: bool,
    /// An answer or a failure arrived that was not looked at.
    pub news: bool,
    pub places: Places,
}

#[derive(Default)]
pub struct AgentTab {
    pub meta: Meta,
    pub question: TextEdit,
    transcript: Transcript,
    slash: usize,
    slash_closed: bool,
    earlier: usize,
    away: bool,
    held: bool,
}

/// What a tab says about its conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Running,
    Waiting,
    Failed,
    New,
}

impl Mark {
    pub fn word(self) -> &'static str {
        match self {
            Mark::Running => "Running",
            Mark::Waiting => "Waits",
            Mark::Failed => "Failed",
            Mark::New => "New",
        }
    }
}

/// The conversations of the project that are kept, to open one again.
#[derive(Default)]
pub struct KeptList {
    /// Nothing while they are read.
    pub all: Option<Arc<Vec<Saved>>>,
    pub filter: TextEdit,
    /// The chosen one of those that are listed.
    pub at: usize,
}

impl KeptList {
    /// Those whose first question has all words of the filter.
    pub fn listed(&self) -> Vec<&Saved> {
        let words = self.filter.text.to_lowercase();
        let fits = |saved: &&Saved| {
            let question = saved.first_question.to_lowercase();
            words.split_whitespace().all(|word| question.contains(word))
        };
        self.all.iter().flat_map(|all| all.iter()).filter(fits).collect()
    }
}

impl Tabbed for AgentState {
    type Kept = AgentTab;

    fn tabs(&self) -> &Tabs<AgentTab> {
        &self.tabs
    }

    fn tabs_mut(&mut self) -> &mut Tabs<AgentTab> {
        &mut self.tabs
    }

    fn trade(&mut self, kept: &mut AgentTab) {
        use std::mem::swap;
        swap(&mut self.meta, &mut kept.meta);
        swap(&mut self.question, &mut kept.question);
        swap(&mut self.transcript, &mut kept.transcript);
        swap(&mut self.slash, &mut kept.slash);
        swap(&mut self.slash_closed, &mut kept.slash_closed);
        swap(&mut self.earlier, &mut kept.earlier);
        swap(&mut self.away, &mut kept.away);
        swap(&mut self.held, &mut kept.held);
    }
}

impl AgentState {
    pub fn meta_of(&self, at: usize) -> &Meta {
        if at == self.tabs.at { &self.meta } else { &self.tabs.list[at].kept.meta }
    }

    /// Take notice of what the conversations of the other tabs do.
    pub(super) fn follow(&mut self, app: &App) {
        if app.chat_of(self.meta.chat).is_none() {
            self.meta.chat = app.chat.id();
        }
        self.meta.busy = app.chat.progress() != ChatProgress::Idle;
        self.meta.news = false;
        for tab in self.tabs.waiting_mut() {
            let Some(chat) = app.chat_of(tab.meta.chat) else { continue };
            let busy = chat.progress() != ChatProgress::Idle;
            tab.meta.news |= tab.meta.busy && !busy;
            tab.meta.busy = busy;
        }
    }

    /// The name of the tab at `at`, or else the first question of its conversation.
    pub fn title(&self, app: &App, at: usize) -> String {
        let meta = self.meta_of(at);
        let asked = || app.chat_of(meta.chat).and_then(|c| c.first_question());
        let words = meta.name.as_deref().or_else(asked).unwrap_or("New conversation");
        let line = words.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut title: String = visible(&line).chars().take(TITLE).collect();
        if title.len() < visible(&line).len() {
            title.push('\u{2026}');
        }
        title
    }

    pub fn mark(&self, app: &App, at: usize) -> Option<Mark> {
        let meta = self.meta_of(at);
        let chat = app.chat_of(meta.chat)?;
        Some(match chat.progress() {
            ChatProgress::Running => Mark::Running,
            ChatProgress::Waiting => Mark::Waiting,
            ChatProgress::Idle if chat.failed() => Mark::Failed,
            ChatProgress::Idle if meta.news => Mark::New,
            ChatProgress::Idle => return None,
        })
    }

    /// Whether nothing was asked, typed or named in the tab on screen.
    pub fn is_fresh(&self) -> bool {
        self.transcript.is_empty() && self.question.text.is_empty() && self.meta.name.is_none()
    }

    /// The tab that has the conversation saved in `file`.
    pub fn tab_of(&self, app: &App, file: &Path) -> Option<usize> {
        (0..self.tabs.list.len()).find(|at| app.chat_of(self.meta_of(*at).chat).and_then(|c| c.saved_in()) == Some(file))
    }
}

impl State {
    /// Change the conversations of the core, then look at them again.
    fn with_chats(&mut self, tx: &mut Tx, change: impl FnOnce(&mut App)) {
        let Some(app) = self.app_mut() else { return };
        change(app);
        self.tick(tx);
        self.refresh();
    }

    pub(crate) fn new_conversation(&mut self, tx: &mut Tx) {
        self.finish_rename();
        self.agent.add_tab();
        let Some(chat) = self.app_mut().map(App::new_chat) else { return };
        self.agent.meta.chat = chat;
        self.agent.question.focused = true;
        self.with_chats(tx, |_| {});
        self.reveal_tab(tx);
        tx.focus("question", false);
    }

    /// The conversation of the tab that came on screen becomes the current one of the core.
    pub(crate) fn agent_tab_shown(&mut self, tx: &mut Tx) {
        let id = self.agent.meta.chat;
        self.agent.meta.news = false;
        let Some(app) = self.app_mut() else { return };
        let chat = if app.show_chat(id) { id } else { app.new_chat() };
        self.agent.meta.chat = chat;
        self.with_chats(tx, |_| {});
    }

    /// Close the conversation at `at`, after a question when it runs or waits.
    pub(crate) fn close_conversation(&mut self, at: usize, tx: &mut Tx) {
        let chat = self.agent.meta_of(at).chat;
        let busy = self.app().and_then(|a| a.chat_of(chat)).is_some_and(|c| c.active);
        if busy {
            self.agent.closing = Some(self.agent.tabs.list[at].id);
        } else {
            self.drop_conversation(at, tx);
        }
    }

    /// Close the conversation of the question that is open about it.
    pub fn close_asked_conversation(&mut self, tx: &mut Tx) {
        if let Some(at) = self.agent.closing.take().and_then(|id| self.agent.tabs.index_of(id)) {
            self.drop_conversation(at, tx);
        }
    }

    fn drop_conversation(&mut self, at: usize, tx: &mut Tx) {
        self.agent.renaming = None;
        let chat = self.agent.meta_of(at).chat;
        let shown = at == self.agent.tabs.at;
        let only = self.agent.tabs.list.len() == 1;
        self.agent.remove_tab(at);
        if shown && !only {
            self.agent_tab_shown(tx);
        }
        self.with_chats(tx, |app| app.close_chat(chat));
        if only {
            // The core has begun an empty one in its place.
            self.agent.meta.chat = self.app().map_or(0, |a| a.chat.id());
            self.with_chats(tx, |_| {});
        }
    }

    /// List the conversations that are kept for the project.
    pub fn list_conversations(&mut self, tx: &mut Tx) {
        let Some(root) = self.app().and_then(|a| a.findings.root()).map(Path::to_path_buf) else {
            self.toast("There is no project folder to look in", tx);
            return;
        };
        let mut filter = TextEdit::default();
        filter.focused = true;
        self.agent.kept_list = Some(KeptList { filter, ..Default::default() });
        tx.focus("kept-filter", true);
        self.jobs.run(
            move || saved_conversations(&root),
            |s, all, _| {
                if let Some(list) = &mut s.agent.kept_list {
                    list.all = Some(Arc::new(all));
                }
            },
        );
    }

    /// Show the kept conversation at `at` of the list: in its tab when it has one, else in the
    /// tab on screen when that is empty, else in a new one.
    pub fn open_kept(&mut self, at: usize, tx: &mut Tx) {
        let Some(list) = self.agent.kept_list.take() else { return };
        let Some(file) = list.listed().get(at).map(|saved| saved.file.clone()) else { return };
        if let Some(tab) = self.app().and_then(|app| self.agent.tab_of(app, &file)) {
            self.select_tab(tab, tx);
            return;
        }
        let Some(root) = self.app().and_then(|a| a.findings.root()).map(Path::to_path_buf) else { return };
        if !self.agent.is_fresh() {
            self.new_tab(tx);
        }
        let tab = self.agent.tabs.current();
        self.jobs.run(
            move || read_conversation(&root, &file),
            move |s, read, tx| match read {
                Ok(opened) => s.take_kept(tab, opened, tx),
                Err(why) => s.toast(why, tx),
            },
        );
    }

    /// Put a conversation that was read into the tab `tab`, which may not be on screen any more.
    fn take_kept(&mut self, tab: u64, opened: Opened, tx: &mut Tx) {
        let Some(mut at) = self.agent.tabs.index_of(tab) else { return };
        let chat = self.agent.meta_of(at).chat;
        // Something was asked there while the file was read.
        if self.app().and_then(|a| a.chat_of(chat)).is_some_and(|c| !c.transcript.is_empty()) {
            self.new_conversation(tx);
            at = self.agent.tabs.at;
        }
        let chat = self.agent.meta_of(at).chat;
        let back = self.agent.meta.chat;
        let Some(project) = self.hub.project(self.shown) else { return };
        let app = &mut project.driver.app;
        app.show_chat(chat);
        let failed = app.take_conversation(opened).err();
        if at == self.agent.tabs.at {
            self.agent.transcript.sync(app);
            tx.scroll_to_bottom_instant("transcript");
        } else {
            self.agent.tabs.list[at].kept.transcript.sync(app);
        }
        app.show_chat(back);
        if let Some(why) = failed {
            self.toast(why, tx);
        }
        self.tick(tx);
        self.refresh();
    }

    /// Type a new name for the conversation at `at`.
    pub fn rename_conversation(&mut self, at: usize, tx: &mut Tx) {
        self.select_tab(at, tx);
        let Some(app) = self.app() else { return };
        let mut name = TextEdit::new(self.agent.title(app, self.agent.tabs.at));
        name.focused = true;
        self.agent.renaming = Some(name);
        tx.focus("tab-name", true);
    }

    /// Take the name that was typed. Without one the first question names the tab again.
    pub fn finish_rename(&mut self) {
        if let Some(typed) = self.agent.renaming.take() {
            let name = typed.text.trim();
            self.agent.meta.name = (!name.is_empty()).then(|| name.to_string());
        }
    }
}
