//! The tabs of each project as they were left, kept in chennai's own configuration folder.
//! Conversations are named by the files that the core keeps in the project, files by their
//! paths, and results only by what asked for them: nothing is run or sent to a model when they
//! come back. Text that was typed and not sent comes back too, unless it looks like a secret.

use super::State;
use super::explore::{Data, ExploreTab, Restored};
use super::source::CodePane;
use super::tabs::Tabbed;
use chennai::app::{App, Opened, looks_like_dsl_or_command, read_conversation};
use chennai::hub::SessionId;
use chennai::views::View;
use rune::TextEdit;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

/// Puts the tabs of one project into the file.
pub(super) type Write = Box<dyn FnOnce() + Send>;

/// The most projects whose tabs are kept.
const PROJECTS: usize = 64;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Strip<T> {
    at: usize,
    tabs: Vec<T>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Conversation {
    file: Option<PathBuf>,
    name: Option<String>,
    /// What was typed and not sent.
    question: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct FileAt {
    path: Option<String>,
    line: Option<u32>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Query {
    asked: Option<String>,
    /// The command of the view, when a view gave the result.
    view: Option<String>,
    pinned: bool,
    /// The command line, as it was not yet run.
    line: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Project {
    agent: Strip<Conversation>,
    files: Strip<FileAt>,
    explore: Strip<Query>,
}

type All = BTreeMap<String, Project>;

/// One writer at a time reads the file, changes its project and puts it back.
static WRITING: Mutex<()> = Mutex::new(());

fn read(file: &Path) -> All {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    serde_json::from_str(&text).unwrap_or_default()
}

/// Put the tabs of the project at `path` into the file. Without conversations to look at, those
/// of the file stay.
fn put(file: &Path, path: String, mut project: Project, keep_conversations: bool) {
    let _writing = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
    let mut all = read(file);
    let before = all.remove(&path);
    if keep_conversations && let Some(before) = before {
        project.agent = before.agent;
    }
    while all.len() >= PROJECTS {
        all.pop_first();
    }
    all.insert(path, project);
    if let Err(why) = write(file, &all) {
        eprintln!("chennai-gui: the tabs were not saved in {}: {why}", file.display());
    }
}

fn write(file: &Path, all: &All) -> std::io::Result<()> {
    if let Some(folder) = file.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let beside = file.with_extension("json.new");
    std::fs::write(&beside, serde_json::to_string_pretty(all)?)?;
    std::fs::rename(beside, file)
}

/// The words that can be kept and run again: a command or a view, not a question for a model,
/// and nothing that looks like a secret.
fn query(asked: &str, view: Option<View>) -> Query {
    let command = view.is_some() || (!asked.starts_with(['/', ':']) && looks_like_dsl_or_command(asked));
    let clean = chennai::agent::redact::redact_secrets(asked) == asked;
    Query {
        asked: (command && clean).then(|| asked.to_string()),
        view: view.map(|v| v.command().to_string()),
        pinned: false,
        line: None,
    }
}

/// Typed text that may be kept: some words, with nothing that looks like a secret.
fn unsent(text: &str) -> Option<String> {
    let clean = chennai::agent::redact::redact_secrets(text) == text;
    (clean && !text.trim().is_empty()).then(|| text.to_string())
}

impl State {
    /// The file of the tabs, beside the settings.
    fn tabs_file(&self) -> Option<PathBuf> {
        Some(self.settings_file.as_ref()?.with_file_name("tabs.json"))
    }

    /// Bring back the tabs that the project on screen had.
    pub(super) fn restore_tabs(&mut self) {
        let (Some(file), Some(session)) = (self.tabs_file(), self.session()) else {
            self.tabs_restored = true;
            return;
        };
        let path = session.path.display().to_string();
        let root = self.app().and_then(|a| a.findings.root()).map(Path::to_path_buf);
        self.jobs.run(
            move || {
                let kept = read(&file).remove(&path)?;
                let opened: Vec<Option<Opened>> = kept
                    .agent
                    .tabs
                    .iter()
                    .map(|tab| read_conversation(root.as_deref()?, tab.file.as_deref()?).ok())
                    .collect();
                Some((kept, opened))
            },
            |s, kept, tx| {
                if let Some((kept, opened)) = kept {
                    s.restore_files(kept.files);
                    s.restore_results(kept.explore);
                    s.restore_conversations(kept.agent, opened);
                    s.go(s.section);
                    s.tick(tx);
                    s.refresh();
                }
                s.tabs_restored = true;
            },
        );
    }

    fn restore_files(&mut self, kept: Strip<FileAt>) {
        // What was opened meanwhile is not written over.
        if self.files.tabs.list.len() > 1 || self.files.file.is_some() {
            return;
        }
        for (i, tab) in kept.tabs.into_iter().enumerate() {
            if i > 0 {
                self.files.add_tab();
            }
            let Some(path) = tab.path else { continue };
            self.files.file = Some(path.clone());
            self.files.cursor = Some(path.clone());
            self.files.line = tab.line;
            self.files.doc = CodePane::of(&path);
        }
        self.files.select(kept.at);
        let Some(project) = self.hub.project(self.shown) else { return };
        let root = project.root();
        self.files.doc.resume(root, &self.jobs, |s| &mut s.files.doc);
    }

    fn restore_results(&mut self, kept: Strip<Query>) {
        if self.explore.tabs.list.len() > 1 || !self.explore.results.is_empty() {
            return;
        }
        for (i, tab) in kept.tabs.into_iter().enumerate() {
            if i > 0 {
                self.explore.add_tab();
            }
            let view = tab.view.and_then(|word| View::ALL.into_iter().find(|v| v.command() == word));
            self.explore.restored = tab.asked.map(|asked| Restored { asked, view });
            self.explore.pinned = tab.pinned;
            if let Some(line) = tab.line {
                self.explore.line = TextEdit::new(line);
            }
        }
        self.explore.select(kept.at);
    }

    fn restore_conversations(&mut self, kept: Strip<Conversation>, opened: Vec<Option<Opened>>) {
        let takes = self.app().is_some_and(|a| a.agent_enabled && a.keeps_conversations());
        if !takes || self.agent.tabs.list.len() > 1 || !self.agent.is_fresh() {
            return;
        }
        let Some(project) = self.hub.project(self.shown) else { return };
        let app = &mut project.driver.app;
        let mut shown = 0;
        let mut taken = 0;
        for (i, (tab, opened)) in kept.tabs.into_iter().zip(opened).enumerate() {
            let chat = if taken == 0 { app.chat.id() } else { app.new_chat() };
            let opened = opened.is_some_and(|opened| app.take_conversation(opened).is_ok());
            if !opened && tab.name.is_none() && tab.question.is_none() {
                // It was deleted, or there is nothing to it.
                if taken > 0 {
                    app.close_chat(chat);
                }
                continue;
            }
            if taken > 0 {
                self.agent.add_tab();
            }
            self.agent.meta.chat = chat;
            self.agent.meta.name = tab.name;
            if let Some(question) = tab.question {
                self.agent.question = TextEdit::new(question);
            }
            self.agent.transcript.sync(app);
            if i <= kept.at {
                shown = taken;
            }
            taken += 1;
        }
        self.agent.select(shown);
        app.show_chat(self.agent.meta.chat);
    }

    /// What the tabs of the project on screen are.
    fn kept_tabs(&self, app: &App) -> Project {
        let tabs = (0..self.agent.tabs.list.len()).map(|at| {
            let meta = self.agent.meta_of(at);
            let file = app.chat_of(meta.chat).and_then(|c| c.saved_in()).map(Path::to_path_buf);
            let name = meta.name.as_deref().map(chennai::agent::redact::redact_secrets);
            let question = match at == self.agent.tabs.at {
                true => &self.agent.question,
                false => &self.agent.tabs.list[at].kept.question,
            };
            Conversation { file, name, question: unsent(&question.text) }
        });
        let agent = match app.keeps_conversations() {
            true => Strip { at: self.agent.tabs.at, tabs: tabs.collect() },
            false => Strip::default(),
        };
        let files = (0..self.files.tabs.list.len()).map(|at| {
            let tab = &self.files.tabs.list[at].kept;
            let (path, line) = match at == self.files.tabs.at {
                true => (&self.files.file, self.files.line),
                false => (&tab.file, tab.line),
            };
            FileAt { path: path.clone(), line }
        });
        let explore = (0..self.explore.tabs.list.len()).map(|at| {
            let tab: &ExploreTab = &self.explore.tabs.list[at].kept;
            let explore = &self.explore;
            let (result, restored, line, pinned) = match at == explore.tabs.at {
                true => (explore.shown_result(), &explore.restored, &explore.line, explore.pinned),
                false => (tab.results.get(tab.at), &tab.restored, &tab.line, tab.pinned),
            };
            let kept = match (result, restored) {
                // Only the core's own results can be asked for again.
                (Some(r), _) if r.number < 1 << 62 && matches!(r.data, Data::Table(_) | Data::Flows(_)) => query(&r.asked, r.view),
                (_, Some(r)) => query(&r.asked, r.view),
                _ => Query::default(),
            };
            Query { pinned, line: unsent(&line.text), ..kept }
        });
        Project {
            agent,
            files: Strip { at: self.files.tabs.at, tabs: files.collect() },
            explore: Strip { at: self.explore.tabs.at, tabs: explore.collect() },
        }
    }

    /// What writes down the tabs of the project on screen, which can be done on another thread.
    fn tabs_write(&mut self) -> Option<Write> {
        if !self.tabs_restored || !self.ready() {
            return None;
        }
        let (file, path) = (self.tabs_file()?, self.session()?.path.display().to_string());
        let app = self.app()?;
        // Without a model the conversations cannot be looked at, and stay as they were.
        let keep = !app.agent_enabled && app.keeps_conversations();
        let project = self.kept_tabs(app);
        Some(Box::new(move || put(&file, path, project, keep)))
    }

    pub(super) fn tabs_write_of(&mut self, id: SessionId) -> Option<Write> {
        self.at_desk(id, State::tabs_write).flatten()
    }

    /// Write down the tabs of every project, for when the window is gone.
    pub fn save_all_tabs(&mut self) {
        let ids: Vec<SessionId> = self.hub.sessions().iter().map(|s| s.id).collect();
        for id in ids {
            if let Some(write) = self.tabs_write_of(id) {
                write();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_commands_and_views_are_kept_to_be_run_again() {
        let kept = |asked: &str, view| query(asked, view).asked.is_some();
        assert!(kept("dataflows", None) && kept("atom.method.internal", None));
        assert!(kept("Data flows", Some(View::Flows)));
        for asked in ["what does this code do?", "/security-review", ":session delete", "grep AKIAIOSFODNN7EXAMPLE"] {
            assert!(!kept(asked, None), "{asked}");
        }
    }
}
