//! Notifications of the system, while the window is not in front: a workflow ended, the agent has
//! answered, the project asks something or its analysis failed. A notification holds the name of
//! the project and counts, and never code, paths or words of a model.

mod system;

pub use system::System;

use super::{Section, State};
use crate::state::settings::Notifications;
use chennai::app::{AgentEntry, App, ChatId, ChatProgress};
use chennai::findings::Progress;
use chennai::hub::workflow::{Kind, Status, Workflow};
use chennai::hub::{SessionId, State as Session};
use rune::Tx;
use std::collections::HashMap;

/// How long one event waits for more, so that those that come together are one notification.
const TOGETHER: f64 = 2.0;
/// The most events that a notification names one by one.
const NAMED: usize = 3;
/// The most characters of the name of a project.
const NAME: usize = 60;

/// Where a click on a notification goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub session: SessionId,
    pub page: Section,
    /// The workflow that is chosen there.
    pub run: Option<u32>,
    /// The conversation whose tab is shown there.
    pub chat: Option<ChatId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub title: String,
    pub body: String,
    pub target: Target,
}

/// What is called when a notification is clicked, on any thread.
pub type Clicked = Box<dyn Fn(Target) + Send + Sync>;

/// How notifications leave the program. Tests give one of their own.
pub trait Notifier: Send + Sync {
    /// Show `note`. It returns at once.
    fn send(&self, note: Note);

    /// Call `clicked` for the clicks that the system tells of.
    fn listen(&self, _clicked: Clicked) {}
}

/// Shows nothing, which is what a window does that was not given the system's.
pub struct Quiet;

impl Notifier for Quiet {
    fn send(&self, _: Note) {}
}

/// Something that is worth a notification.
#[derive(Debug, Clone)]
struct Event {
    project: String,
    words: String,
    target: Target,
}

/// What was seen last, to tell what has changed, and what waits to be sent.
#[derive(Default)]
pub struct Notices {
    workflows: HashMap<u32, Status>,
    /// The conversations that have a run.
    running: HashMap<(SessionId, ChatId), bool>,
    /// Whether a session asks something, and whether its analysis failed.
    sessions: HashMap<SessionId, (bool, bool)>,
    waiting: Vec<Event>,
    /// When what waits is sent, on the clock of the window.
    due: Option<f64>,
}

impl Notices {
    pub fn due(&self, now: f64) -> bool {
        self.due.is_some_and(|at| now >= at)
    }

    /// The window is looked at, so nothing is to be told.
    pub fn forget(&mut self) {
        self.waiting.clear();
        self.due = None;
    }
}

fn counted(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// What is said of a workflow that ended, when it did not end because it was told to.
fn ended(w: &Workflow) -> Option<String> {
    let kind = match w.kind {
        Kind::Scan => "Scan",
        Kind::Audit { .. } => "Audit",
        Kind::Patch(_) => "Patch",
        Kind::Question(_) => "Question",
        Kind::Bom => "SBOM",
        Kind::Review(_) => "Review",
        Kind::Fuzz(_) => "Fuzz",
    };
    let how = match w.status {
        Status::Done => "done",
        Status::Partial => "partly done",
        Status::Failed => "failed",
        _ => return None,
    };
    let counts = matches!(w.kind, Kind::Scan | Kind::Audit { .. } | Kind::Fuzz(_)) && w.status != Status::Failed;
    let found = if counts { format!(", {}", counted(w.record.findings, "finding")) } else { String::new() };
    Some(format!("{kind} {how}{found}"))
}

fn failed(app: &App) -> bool {
    let task = app.bg_progress.lock().is_ok_and(|tasks| {
        let failed = |t: &chennai::app::BgTaskInfo| matches!(t.status, chennai::app::BgStatus::Failed(_));
        tasks.iter().any(|t| !["cdxgen", chennai::app::DEPSCAN].contains(&t.name.as_str()) && failed(t))
    });
    let again = app.analysis.note.as_deref().is_some_and(|n| n.contains("failed") || n.contains("could not be opened"));
    task || again || matches!(app.findings.progress, Progress::Failed(_))
}

/// Put the events that came together into one notification. There is at least one.
fn compose(events: &[Event]) -> Note {
    let name = |project: &str| {
        let clean = chennai::views::one_line(project);
        clean.chars().take(NAME).collect::<String>()
    };
    let one = events.iter().all(|e| e.target.session == events[0].target.session);
    let mut lines: Vec<String> = events
        .iter()
        .take(NAMED)
        .map(|e| match one {
            true => e.words.clone(),
            false => format!("{}: {}", name(&e.project), e.words),
        })
        .collect();
    if events.len() > NAMED {
        lines.push(format!("and {} more", events.len() - NAMED));
    }
    let title = if one { name(&events[0].project) } else { "chennai".to_string() };
    // A click goes to what happened last.
    let target = events[events.len() - 1].target;
    Note { title, body: lines.join("\n"), target }
}

impl State {
    /// Take notice of what has changed since the last look, and keep what is worth telling.
    pub(super) fn watch(&mut self, tx: &mut Tx) {
        let events = self.events();
        if self.notices.waiting.is_empty() && events.is_empty() {
            return;
        }
        if self.in_front || self.settings.notifications == Notifications::Off {
            self.notices.forget();
            return;
        }
        self.notices.waiting.extend(events);
        if self.notices.due.is_none() {
            let at = tx.clock() + TOGETHER;
            self.notices.due = Some(at);
            tx.wake_at(at);
        }
    }

    /// What happened since the last call. What is seen for the first time is not news.
    fn events(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        let seen = &mut self.notices;
        let sessions = self.hub.sessions();
        let mut running = HashMap::new();
        let mut conditions = HashMap::new();
        for session in sessions {
            let id = session.id;
            let target = |page, chat| Target { session: id, page, run: None, chat };
            let mut tell = |words: &str, target| {
                out.push(Event { project: session.name().to_string(), words: words.to_string(), target });
            };
            let asks = matches!(session.state, Session::Asking(..));
            let broken = matches!(session.state, Session::Failed(_)) || session.driver().is_some_and(|d| failed(&d.app));
            let before = seen.sessions.get(&id);
            if asks && before.is_some_and(|b| !b.0) {
                tell("A question about the project waits for an answer", target(Section::Overview, None));
            }
            if broken && before.is_some_and(|b| !b.1) {
                tell("The analysis failed", target(Section::Overview, None));
            }
            conditions.insert(id, (asks, broken));
            let Some(driver) = session.driver() else { continue };
            for chat in driver.app.chats() {
                let busy = chat.progress() != ChatProgress::Idle;
                let was = seen.running.get(&(id, chat.id())).copied().unwrap_or(false);
                let stopped = matches!(chat.transcript.last(), Some(AgentEntry::StopReason(why)) if why == "cancelled");
                if was && !busy && !stopped {
                    let words = if chat.failed() { "The agent could not answer" } else { "The agent has answered" };
                    tell(words, target(Section::Agent, Some(chat.id())));
                }
                running.insert((id, chat.id()), busy);
            }
        }
        for w in self.hub.workflows() {
            let before = seen.workflows.insert(w.number, w.status);
            if before.is_some_and(|s| !s.is_over())
                && let Some(words) = ended(w)
            {
                let target = Target { session: w.session, page: Section::Workflows, run: Some(w.number), chat: None };
                out.push(Event { project: w.project.clone(), words, target });
            }
        }
        (seen.running, seen.sessions) = (running, conditions);
        out
    }

    /// Send what has waited for more, unless the window has come to the front since.
    pub(super) fn send_notices(&mut self) {
        let events = std::mem::take(&mut self.notices.waiting);
        self.notices.due = None;
        if !events.is_empty() && !self.in_front && self.settings.notifications == Notifications::On {
            self.notifier.send(compose(&events));
        }
    }

    /// Turn the notifications on or off, and remember it.
    pub fn set_notifications(&mut self, on: bool, tx: &mut Tx) {
        self.settings.notifications = if on { Notifications::On } else { Notifications::Off };
        if !on {
            self.notices.forget();
        }
        self.save_settings();
        self.say_unsaved(tx);
    }

    /// Rune says whether the window is the one that is in front.
    pub fn window_in_front(&mut self, in_front: bool) {
        self.in_front = in_front;
        if in_front {
            self.notices.forget();
        }
    }

    /// A notification was clicked: bring the window forward, on the project and page it was about.
    pub fn come_to(&mut self, target: Target, tx: &mut Tx) {
        tx.focus_window("main");
        let Some(at) = self.hub.index_of(target.session) else { return };
        // A question that is open keeps what is behind it.
        if self.modal() {
            return;
        }
        self.switch_project(at, tx);
        if !self.ready() {
            return;
        }
        self.visit(target.page, tx);
        if let Some(run) = target.run.filter(|n| self.workflow(*n).is_some()) {
            (self.workflows.compare, self.workflows.fuzz) = (None, None);
            self.choose_workflow(crate::state::workflows::Item::Now(run));
        }
        let tab = target.chat.and_then(|chat| {
            (0..self.agent.tabs.list.len()).find(|at| self.agent.meta_of(*at).chat == chat)
        });
        if let Some(tab) = tab {
            self.select_tab(tab, tx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(session: SessionId, project: &str, words: &str) -> Event {
        let target = Target { session, page: Section::Workflows, run: None, chat: None };
        Event { project: project.into(), words: words.into(), target }
    }

    #[test]
    fn events_that_come_together_are_one_notification() {
        let one = compose(&[event(1, "shop", "Scan done, 2 findings")]);
        assert_eq!((one.title.as_str(), one.body.as_str()), ("shop", "Scan done, 2 findings"));

        let two = compose(&[event(1, "shop", "Scan done, 2 findings"), event(2, "bank", "The agent has answered")]);
        assert_eq!(two.title, "chennai");
        assert_eq!(two.body, "shop: Scan done, 2 findings\nbank: The agent has answered");
        assert_eq!(two.target.session, 2);

        let many = compose(&(0..5).map(|_| event(1, "shop", "Patch done")).collect::<Vec<_>>());
        assert_eq!(many.body, "Patch done\nPatch done\nPatch done\nand 2 more");
    }

    #[test]
    fn the_name_of_a_project_is_one_short_line() {
        let note = compose(&[event(1, &format!("a\u{1b}]0;x\nb\u{202e}{}", "n".repeat(200)), "Patch done")]);
        assert!(!note.title.chars().any(|c| c.is_control() || c == '\u{202e}'), "{}", note.title);
        assert!(note.title.chars().count() <= NAME);
    }
}
