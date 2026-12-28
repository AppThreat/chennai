//! The open projects. The core's [`Hub`] holds one session for each; the window keeps a [`Desk`]
//! for each with what was looked at in it. The fields of [`State`] are the desk of the project on
//! screen, and the desks of the others wait beside them.

use super::{Section, State, Visit, agent, components, explore, files, findings, overview, palette, scrolls, start, workflows};
use crate::args::Args;
use chennai::config::Limits;
use chennai::driver::Driver;
use chennai::hub::{Hub, SessionId, State as Session, Template};
use chennai::shared::programs;
use chennai::wake::Waker;
use rune::Tx;
use std::path::{Path, PathBuf};

/// The hub of the window.
pub struct Sessions(Hub);

impl Sessions {
    pub fn new(template: Template, waker: Waker) -> Self {
        Sessions(Hub::new(template, Limits::load(), waker))
    }
}

impl Default for Sessions {
    fn default() -> Self {
        Sessions::new(Template::new(Args::default().config()), Waker::default())
    }
}

impl std::ops::Deref for Sessions {
    type Target = Hub;

    fn deref(&self) -> &Hub {
        &self.0
    }
}

impl std::ops::DerefMut for Sessions {
    fn deref_mut(&mut self) -> &mut Hub {
        &mut self.0
    }
}

impl Sessions {
    /// The session with `id`, when it is open and has its driver.
    pub fn project(&mut self, id: Option<SessionId>) -> Option<super::Open<'_>> {
        let at = self.0.index_of(id?)?;
        self.0.driver_mut(at).map(|driver| super::Open { driver })
    }

    pub fn driver_of(&self, id: Option<SessionId>) -> Option<&Driver> {
        let at = self.0.index_of(id?)?;
        self.0.sessions()[at].driver()
    }
}

/// What the workflows and the model are started with.
pub fn template(args: &Args) -> Template {
    Template {
        engine: args.engine.clone(),
        system_prompt: args.system_prompt.clone(),
        min_severity: args.min_severity,
        export: args.export.clone(),
        ..Template::new(args.config())
    }
}

/// The `chennai` that runs the workflows: the one beside this program, or beside its bundle on
/// macOS, or else the one on PATH.
pub fn find_chennai() -> Option<PathBuf> {
    let name = format!("chennai{}", std::env::consts::EXE_SUFFIX);
    let exe = std::env::current_exe().ok();
    // `chennai.app/Contents/MacOS/chennai-gui` has three folders above its own.
    let beside = exe.iter().flat_map(|exe| [exe.ancestors().nth(1), exe.ancestors().nth(4)]).flatten();
    beside.map(|dir| dir.join(&name)).find(|p| p.is_file()).or_else(|| programs::on_path("chennai"))
}

/// What is kept of one project while another is on screen.
#[derive(Default)]
pub struct Desk {
    section: Section,
    start: start::Start,
    overview: overview::OverviewState,
    findings: findings::FindingsState,
    files: files::FilesState,
    explore: explore::ExploreState,
    components: components::ComponentsState,
    agent: agent::AgentState,
    workflows: workflows::WorkflowsState,
    palette: palette::PaletteState,
    visits: Vec<Visit>,
    visit: usize,
    link: Option<String>,
    compare: bool,
    patching: Option<(Vec<String>, usize)>,
    scrolls: scrolls::Scrolls,
    tabs_restored: bool,
}

impl Desk {
    pub(super) fn starting(&self) -> bool {
        self.start.phase == start::Phase::Starting
    }
}

impl State {
    /// Change places between what is on screen and `desk`.
    fn trade(&mut self, desk: &mut Desk) {
        use std::mem::swap;
        swap(&mut self.section, &mut desk.section);
        swap(&mut self.start, &mut desk.start);
        swap(&mut self.overview, &mut desk.overview);
        swap(&mut self.findings, &mut desk.findings);
        swap(&mut self.files, &mut desk.files);
        swap(&mut self.explore, &mut desk.explore);
        swap(&mut self.components, &mut desk.components);
        swap(&mut self.agent, &mut desk.agent);
        swap(&mut self.workflows, &mut desk.workflows);
        swap(&mut self.palette, &mut desk.palette);
        swap(&mut self.visits, &mut desk.visits);
        swap(&mut self.visit, &mut desk.visit);
        swap(&mut self.link, &mut desk.link);
        swap(&mut self.compare, &mut desk.compare);
        swap(&mut self.patching, &mut desk.patching);
        swap(&mut self.scrolls, &mut desk.scrolls);
        swap(&mut self.tabs_restored, &mut desk.tabs_restored);
    }

    /// Put the desk of the session `id` on screen, and the one that is there away. Without an id
    /// the window shows the welcome page.
    pub(crate) fn bring(&mut self, id: Option<SessionId>) {
        if self.shown == id {
            return;
        }
        let kept = self.shown.filter(|old| self.hub.index_of(*old).is_some());
        let mut away = Desk::default();
        self.trade(&mut away);
        if let Some(old) = kept {
            self.desks.insert(old, away);
        }
        if let Some(mut desk) = id.and_then(|id| self.desks.remove(&id)) {
            self.trade(&mut desk);
        }
        self.shown = id;
        self.jobs.set_project(id.unwrap_or_default());
        // What the window starts for this project from now on ends with it.
        if let Some(scope) = id.and_then(|id| self.hub.index_of(id)).and_then(|at| self.hub.scope(at)) {
            scope.enter();
        }
        self.deadline = None;
    }

    /// Do `work` as the project `id` would be on screen, which is not drawn by that. Returns
    /// nothing when it was closed.
    pub fn at_desk<T>(&mut self, id: SessionId, work: impl FnOnce(&mut State) -> T) -> Option<T> {
        self.hub.index_of(id)?;
        let before = self.shown;
        self.bring(Some(id));
        let done = work(self);
        if before != Some(id) {
            self.bring(before.filter(|b| self.hub.index_of(*b).is_some()));
            // What was done can have looked after the sessions while this one was away.
            self.refresh();
        }
        Some(done)
    }

    /// Show the project at `at` of the hub.
    pub fn switch_project(&mut self, at: usize, tx: &mut Tx) {
        if at >= self.hub.sessions().len() {
            return;
        }
        self.hub.switch_to(at);
        self.show_current(tx);
    }

    /// The project after or before the one on screen.
    pub fn step_project(&mut self, by: isize, tx: &mut Tx) {
        self.hub.switch_by(by);
        self.show_current(tx);
    }

    /// Show the current session of the hub with all as it was left.
    pub(crate) fn show_current(&mut self, tx: &mut Tx) {
        let id = self.hub.current().map(|s| s.id);
        if id == self.shown {
            return;
        }
        let keys = self.scrolls.keys();
        self.bring(id);
        self.scrolls.restore(keys, tx);
        for pane in [&mut self.findings.doc, &mut self.files.doc, &mut self.explore.doc] {
            pane.back(tx);
        }
        // A short list of projects may have its row out of sight.
        if let Some(at) = self.index() {
            tx.scroll_into_view(format!("project-{at}"));
        }
        self.tick(tx);
        self.refresh();
        if self.ready() {
            self.switch(self.section);
        }
    }

    /// The project on screen, by its place in the hub.
    pub fn index(&self) -> Option<usize> {
        self.hub.index_of(self.shown?)
    }

    /// What the project at `at` still does that closing it would end.
    pub fn busy(&self, at: usize) -> Vec<&'static str> {
        let Some(session) = self.hub.sessions().get(at) else { return Vec::new() };
        // Looking at an analysis again loses nothing.
        let looking = ["checking the analysis", "looking at the rest of the project"];
        let own = session.working().filter(|what| !looking.contains(what));
        let workflows = self.hub.workflows().iter().filter(|w| w.session == session.id && !w.status.is_over());
        own.into_iter().chain(workflows.map(|w| w.kind.name())).collect()
    }

    /// Close the project `id`, after a question when something runs in it.
    pub fn close_project(&mut self, id: SessionId, tx: &mut Tx) {
        if !self.hub.loses_work(id) {
            self.end_project(id);
            self.show_after_close(tx);
        } else {
            self.closing = Some(id);
        }
    }

    /// The project that is on screen now that another one was closed.
    pub fn show_after_close(&mut self, tx: &mut Tx) {
        self.closing = None;
        self.tick(tx);
        self.refresh();
        if self.ready() {
            self.switch(self.section);
        }
    }

    /// Close the project `id` without a question. Its programs take a few seconds to end, which
    /// the window does not wait for.
    pub fn end_project(&mut self, id: SessionId) {
        let Some(at) = self.hub.index_of(id) else { return };
        let tabs = self.tabs_write_of(id);
        if self.shown == Some(id) {
            self.shown = None;
            let mut gone = Desk::default();
            self.trade(&mut gone);
            self.jobs.set_project(0);
        }
        self.desks.remove(&id);
        self.hub.close(at);
        self.remember_projects();
        let closing = self.hub.take_closing();
        let before = self.ending.take();
        self.ending = Some(std::thread::spawn(move || {
            if let Some(write) = tabs {
                write();
            }
            for thread in before.into_iter().chain(closing) {
                thread.join().ok();
            }
        }));
        if self.shown.is_none() {
            self.bring(self.hub.current().map(|s| s.id));
        }
        // The start page shows what this project has by now.
        if self.shown.is_none() {
            self.read_projects();
        }
    }

    /// Close every project, because the window is left. The threads that end what they ran are
    /// given back.
    pub fn end_projects(&mut self) -> Vec<std::thread::JoinHandle<()>> {
        self.shown = None;
        self.desks.clear();
        let mut closing = self.hub.close_all();
        closing.extend(self.ending.take());
        closing
    }

    /// The session that already has `path` open.
    pub fn session_of(&self, path: &Path) -> Option<usize> {
        use chennai::shared::programs::RealPath;
        let path = path.real_path().unwrap_or_else(|_| path.to_path_buf());
        self.hub.sessions().iter().position(|s| s.path == path)
    }

    /// The question that the start of the project on screen asks.
    pub fn question(&self) -> Option<&str> {
        match &self.hub.sessions().get(self.index()?)?.state {
            Session::Asking(question, _) => Some(question),
            _ => None,
        }
    }

    /// Answer the question of the project on screen.
    pub fn answer(&mut self, yes: bool, tx: &mut Tx) {
        self.hub.answer(yes);
        self.tick(tx);
    }
}
