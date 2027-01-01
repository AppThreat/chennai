//! Several open projects in one process. Each [`Session`] has its own [`Driver`] and its own
//! [`Scope`] for the programs it starts. Nothing here draws, so a terminal and a window use it
//! alike: they forward keys to the current session, call [`Hub::tick`] when the waker calls, and
//! show the [`Row`] of each session.
//!
//! A session that is not looked at keeps working, and is looked after only when one of its own
//! threads has something for it.
//!
//! A [`Workflow`] is a command of chennai that runs beside the sessions, as a process of its own.

mod jobs;
pub mod recent;
pub mod workflow;

use crate::app::{App, InitPhase, Places};
use crate::config::{Config, Limits};
use crate::driver::Driver;
use crate::engine::Engine;
use crate::shared::run::Scope;
use crate::startup::{Host, Notice, Options, Project, asking::is_declined};
use crate::wake::Waker;
pub use jobs::{Past, Start, parse_command, read_past, reports, when};
pub use workflow::{Kind, Status, Workflow};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Instant;

pub type SessionId = u32;

/// What every session that the hub opens is started with.
#[derive(Clone)]
pub struct Template {
    pub config: Config,
    pub engine: Option<String>,
    pub system_prompt: Option<PathBuf>,
    pub min_severity: Option<crate::agent::report::MinSeverity>,
    pub export: Vec<crate::agent::report::ExportFormat>,
}

impl Template {
    pub fn new(config: Config) -> Self {
        Template { config, engine: None, system_prompt: None, min_severity: None, export: Vec::new() }
    }

    /// The options of the project at `path`.
    pub fn options(&self, path: &Path, waker: Waker) -> Options {
        Options {
            path: Some(path.to_path_buf()),
            engine: self.engine.clone(),
            system_prompt: self.system_prompt.clone(),
            min_severity: self.min_severity,
            export: self.export.clone(),
            waker,
            ..Options::new(self.config.clone())
        }
    }
}

/// What the user asked for that is not a matter of the current session alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Switch(SessionId),
    /// Go to the finding with this id in another session.
    Finding(SessionId, String),
    /// Ask for the path of a project to open.
    Open,
    /// Show the list of sessions.
    List,
    /// Close the current session.
    Close,
    /// Start a workflow for the current session.
    Start(Start),
    /// Compare the latest run with the one before it, or the saved report with this file.
    Compare(Option<String>),
    /// Show the fuzz targets and runs.
    Fuzz,
    /// Show the workflows.
    Workflows,
    /// Choose the theme with this name, or show the picker.
    Theme(Option<String>),
    /// Open the transcript of the agent in a pane of its own.
    AgentPane,
    /// Show the list of all projects.
    Projects,
    /// Show what depends on what among the components, as far as it matches the words.
    DependencyTree(String),
}

enum FromOpening {
    Ask(String, mpsc::Sender<bool>),
    Done(Result<Box<Driver>, String>),
}

pub enum State {
    Opening,
    /// The start has a question and waits for the answer.
    Asking(String, mpsc::Sender<bool>),
    Open(Box<Driver>),
    Failed(String),
}

/// What a strip or a list shows about one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub id: SessionId,
    pub name: String,
    /// What it does, or else what it has, in a few words.
    pub state: String,
    /// What it works on, while it works.
    pub working: Option<&'static str>,
    /// Whether it asks a question.
    pub asks: bool,
    /// Whether something ended in it while another session was looked at.
    pub unread: bool,
}

impl Row {
    pub fn needs_you(&self) -> bool {
        self.asks || self.unread
    }
}

pub struct Session {
    pub id: SessionId,
    pub path: PathBuf,
    pub state: State,
    /// The engine was ended to save memory, and is opened again when the session is looked at.
    pub asleep: bool,
    row: Row,
    scope: Scope,
    /// Set by the threads of the session when they have something for it.
    dirty: Arc<AtomicBool>,
    opening: Option<mpsc::Receiver<FromOpening>>,
    used: Instant,
}

impl Session {
    pub fn row(&self) -> &Row {
        &self.row
    }

    pub fn name(&self) -> &str {
        &self.row.name
    }

    pub fn driver(&self) -> Option<&Driver> {
        match &self.state {
            State::Open(driver) => Some(driver),
            _ => None,
        }
    }

    /// What the session works on now.
    pub fn working(&self) -> Option<&'static str> {
        match &self.state {
            State::Opening => Some("opening"),
            State::Open(driver) => work_of(&driver.app),
            _ => None,
        }
    }

    /// Bring [`Session::row`] up to date, and say whether it changed. `seen` is whether the
    /// session is the one that is looked at.
    fn look(&mut self, seen: bool, workflows: &[Workflow]) -> bool {
        let working = self.working();
        let mine = || workflows.iter().filter(|w| w.session == self.id);
        let running = mine().find(|w| matches!(w.status, Status::Running | Status::Stopping));
        let state = match &self.state {
            State::Opening => "opening".into(),
            State::Asking(..) => "asks a question".into(),
            State::Failed(why) if is_declined(why) => "not analyzed".into(),
            State::Failed(why) => format!("failed: {why}"),
            State::Open(driver) => match working {
                Some("agent") => {
                    let busy = driver.app.chats().find(|c| c.active);
                    format!("agent: {}", busy.and_then(|c| c.last_tool.as_deref()).unwrap_or("thinking"))
                }
                // What is there is said while the other parts of the project are looked at.
                Some(LOOKING) => match &driver.app.findings.looking {
                    Some(part) => format!("{}, looking at {part}", counted(driver.app.findings.open_count())),
                    None => LOOKING.into(),
                },
                Some(what) => what.into(),
                None if running.is_some() => running.map(Workflow::words).unwrap_or_default(),
                None if self.asleep => "asleep".into(),
                None => match failure_of(&driver.app) {
                    Some(failure) => failure,
                    None if driver.app.findings.all.is_empty() => "ready".into(),
                    None => counted(driver.app.findings.open_count()),
                },
            },
        };
        // The check of an analysis that is there already is no news when it ends.
        let ended = self.row.working.is_some_and(|w| w != CHECKING) && working.is_none();
        let row = Row {
            id: self.id,
            name: self.row.name.clone(),
            state: crate::views::one_line(&state),
            working: working.or(running.map(|w| w.kind.name())),
            asks: matches!(self.state, State::Asking(..)),
            unread: !seen && (self.row.unread || ended),
        };
        let changed = row != self.row;
        self.row = row;
        changed
    }
}

fn counted(findings: usize) -> String {
    match findings {
        1 => "1 finding".to_string(),
        n => format!("{n} findings"),
    }
}

const CHECKING: &str = "checking the analysis";
const LOOKING: &str = "looking at the rest of the project";

/// What to say about a session where something that was to be looked at was not. It begins with
/// "failed", which is what is left of it where there is little room.
fn failure_of(app: &App) -> Option<String> {
    let findings = &app.findings;
    let analyzer = app.bg_progress.lock().ok().and_then(|tasks| {
        let failed = |t: &&crate::app::BgTaskInfo| !["cdxgen", crate::app::DEPSCAN].contains(&t.name.as_str()) && matches!(t.status, crate::app::BgStatus::Failed(_));
        tasks.iter().rev().find(failed).map(|t| t.name.clone())
    });
    let why = if matches!(findings.progress, crate::findings::Progress::Failed(_)) {
        "the rules were not applied".to_string()
    } else if !findings.missed.is_empty() {
        format!("{} not analyzed", findings.missed.join(", "))
    } else {
        analyzer.clone()?
    };
    Some(match findings.open_count() {
        0 => format!("failed: {why}"),
        n => format!("failed: {why}, {n} findings"),
    })
}

/// What `app` works on now, in the words of a list of sessions.
fn work_of(app: &App) -> Option<&'static str> {
    if app.any_running() {
        Some("agent")
    } else if app.init_phase == InitPhase::Starting {
        let making = app.bg_progress.lock().is_ok_and(|tasks| {
            tasks.iter().any(|t| t.status == crate::app::BgStatus::Running)
        });
        Some(if making { "making the analysis" } else { "opening the analysis" })
    } else if app.scan_is_running() {
        Some("scanning")
    } else if app.pending.is_some() {
        Some("running a query")
    } else if app.posting.is_some() {
        Some("posting a review")
    } else if app.analysis.is_running() {
        Some(CHECKING)
    } else if app.whole.is_running() {
        Some(LOOKING)
    } else if app.depscan.is_running() {
        Some("dep-scan")
    } else {
        None
    }
}

/// Answers the questions of a start by way of the interface.
struct Asks {
    to: mpsc::Sender<FromOpening>,
    waker: Waker,
}

impl Host for Asks {
    fn confirm(&self, question: &str) -> bool {
        let (tx, rx) = mpsc::channel();
        if self.to.send(FromOpening::Ask(question.to_string(), tx)).is_err() {
            return false;
        }
        self.waker.wake();
        // The sender is dropped when the session is closed.
        rx.recv().unwrap_or(false)
    }

    fn notice(&self, _: Notice) {}
}

/// A session that has a name and a waker, and whose driver is still to come.
pub struct Reserved {
    pub path: PathBuf,
    /// For the options of the project, so that its threads wake the hub.
    pub waker: Waker,
    dirty: Arc<AtomicBool>,
    scope: Scope,
}

impl Reserved {
    /// The same session for the project at `path`.
    pub fn at(self, path: PathBuf) -> Self {
        Reserved { path, ..self }
    }

    /// The scope that the start of the project is to run in.
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
}

pub struct Hub {
    sessions: Vec<Session>,
    current: usize,
    /// The session before this one, for switching back and forth.
    before: Option<SessionId>,
    template: Template,
    pub limits: Limits,
    /// Whose turn it is to have a question answered, over all sessions.
    places: Places,
    waker: Waker,
    next: SessionId,
    /// In the order in which they were asked for, which is the order in which queued ones start.
    workflows: Vec<Workflow>,
    next_workflow: u32,
    /// The chennai that runs the workflows.
    program: Option<PathBuf>,
    /// The runs of earlier times of each session, and whether more were read since the last tick.
    past: Arc<Mutex<BTreeMap<SessionId, Vec<Past>>>>,
    past_loaded: Arc<AtomicBool>,
    /// The threads that end what closed sessions ran.
    closing: Vec<std::thread::JoinHandle<()>>,
    /// The frame of the spinners of the sessions and of the workflows.
    pub spinner: usize,
}

impl Hub {
    /// A hub with no session. `waker` is called when any session has something to show.
    pub fn new(template: Template, limits: Limits, waker: Waker) -> Hub {
        crate::shared::slots::share(limits.analyzers, limits.model_calls);
        Hub {
            sessions: Vec::new(),
            current: 0,
            before: None,
            template,
            limits,
            places: Places::new(limits.conversations),
            waker,
            next: 0,
            workflows: Vec::new(),
            next_workflow: 0,
            program: None,
            past: Default::default(),
            past_loaded: Default::default(),
            spinner: 0,
            closing: Vec::new(),
        }
    }

    /// Change how much is done at once. Analyzers and calls of the model keep the limits that the
    /// process began with.
    pub fn set_limits(&mut self, limits: Limits) {
        self.places.set_most(limits.conversations);
        self.limits = limits;
        self.start_queued();
        self.waker.wake();
    }

    pub fn template(&self) -> &Template {
        &self.template
    }

    /// Start the next sessions and workflows with `template`, such as when the settings of the
    /// model are known only after the hub was made.
    pub fn set_template(&mut self, template: Template) {
        self.template = template;
    }

    /// The projects of the sessions, in their order, as [`recent::save`] takes them.
    pub fn paths(&self) -> Vec<PathBuf> {
        self.sessions.iter().map(|session| session.path.clone()).collect()
    }

    pub fn sessions(&self) -> &[Session] {
        &self.sessions
    }

    /// Whether a session or a workflow is at work, which a spinner shows.
    pub fn animating(&self) -> bool {
        self.sessions.iter().any(|s| s.row.working.is_some())
            || self.current().and_then(Session::driver).is_some_and(|d| d.app.animating())
    }

    pub fn current(&self) -> Option<&Session> {
        self.sessions.get(self.current)
    }

    pub fn current_index(&self) -> usize {
        self.current
    }

    pub fn index_of(&self, id: SessionId) -> Option<usize> {
        self.sessions.iter().position(|s| s.id == id)
    }

    pub fn reserve(&self, path: &Path) -> Reserved {
        let dirty = Arc::new(AtomicBool::new(true));
        let (flag, all) = (dirty.clone(), self.waker.clone());
        let waker = Waker::new(move || {
            flag.store(true, Ordering::SeqCst);
            all.wake();
        });
        Reserved { path: path.to_path_buf(), waker, dirty, scope: Scope::default() }
    }

    fn add(&mut self, reserved: Reserved, state: State) -> SessionId {
        use crate::shared::programs::RealPath;
        let path = reserved.path.real_path().unwrap_or(reserved.path);
        self.next += 1;
        let mut name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let taken = |name: &str| self.sessions.iter().any(|s| s.row.name == crate::views::one_line(name));
        if taken(&name) {
            // The parent folder where it tells them apart, else a number.
            let parent = path.parent().and_then(Path::file_name).map(|p| p.to_string_lossy().into_owned());
            let longer = parent.map(|parent| format!("{parent}/{name}"));
            let other = !self.sessions.iter().any(|s| s.path == path);
            name = match longer.filter(|longer| other && !taken(longer)) {
                Some(longer) => longer,
                None => (2..).map(|n| format!("{name}#{n}")).find(|n| !taken(n)).unwrap_or(name),
            };
        }
        let row = Row {
            id: self.next,
            name: crate::views::one_line(&name),
            state: String::new(),
            working: None,
            asks: false,
            unread: false,
        };
        let mut session = Session {
            id: self.next,
            path,
            state,
            asleep: false,
            row,
            scope: reserved.scope,
            dirty: reserved.dirty,
            opening: None,
            used: Instant::now(),
        };
        session.look(true, &self.workflows);
        self.sessions.push(session);
        self.next
    }

    /// Add a session that the caller has started itself, such as the first one, whose questions
    /// are asked on the command line.
    pub fn adopt(&mut self, reserved: Reserved, mut driver: Driver) -> SessionId {
        driver.set_places(self.places.clone());
        let id = self.add(reserved, State::Open(Box::new(driver)));
        if self.sessions.len() == 1 {
            self.current = 0;
        }
        id
    }

    /// Open `path` as one more session. It is started on a thread of its own, and its questions
    /// are asked by its [`State`].
    pub fn open(&mut self, path: &Path) -> SessionId {
        let (template, wanted) = (self.template.clone(), path.to_path_buf());
        self.open_with(path, move |waker, host| {
            Project::open(template.options(&wanted, waker))
                .and_then(|project| project.start(host))
                .map_err(|e| e.to_string())
        })
    }

    /// [`Hub::open`] for an interface that starts a project in its own way. `start` runs on a
    /// thread of the session, in its scope, with the waker for its options and the host that
    /// puts its questions into the session's [`State`].
    pub fn open_with(
        &mut self,
        path: &Path,
        start: impl FnOnce(Waker, &dyn Host) -> Result<Driver, String> + Send + 'static,
    ) -> SessionId {
        let reserved = self.reserve(path);
        let (tx, rx) = mpsc::channel();
        let (scope, waker) = (reserved.scope.clone(), reserved.waker.clone());
        let id = self.add(reserved, State::Opening);
        if let Some(session) = self.sessions.last_mut() {
            session.opening = Some(rx);
        }
        std::thread::spawn(move || {
            let _wake = WakeAtEnd(waker.clone());
            let tx = tx;
            scope.run(|| {
                let host = Asks { to: tx.clone(), waker: waker.clone() };
                let opened = start(waker, &host).map(Box::new);
                let _ = tx.send(FromOpening::Done(opened));
            });
        });
        id
    }

    /// The driver of the session at `at`, for an interface that changes it outside a tick. The
    /// session is looked at again in the next tick. The caller enters [`Hub::scope`] before it
    /// does what can start programs.
    /// Have the files of the project that is looked at watched, and those of no other: an
    /// analysis that nobody waits for would wake its engine or start one beyond the limit.
    pub fn look_after_saves(&mut self, rescan: crate::app::Rescan) {
        for (at, session) in self.sessions.iter_mut().enumerate() {
            let wanted = (at == self.current).then_some(rescan);
            if let State::Open(driver) = &mut session.state
                && driver.app.rescan() != wanted
            {
                driver.app.set_rescan(wanted);
                session.dirty.store(true, Ordering::SeqCst);
            }
        }
    }

    pub fn driver_mut(&mut self, at: usize) -> Option<&mut Driver> {
        let session = self.sessions.get_mut(at)?;
        session.dirty.store(true, Ordering::SeqCst);
        match &mut session.state {
            State::Open(driver) => Some(driver),
            _ => None,
        }
    }

    /// The scope of the programs of the session at `at`.
    pub fn scope(&self, at: usize) -> Option<&Scope> {
        self.sessions.get(at).map(|s| &s.scope)
    }

    /// Start the session at `at` once more, in its place, when its start failed. Where it failed because
    /// the atom was declined, that is made without the same question. Returns the new session.
    pub fn open_again(&mut self, at: usize) -> Option<SessionId> {
        let session = self.sessions.get(at)?;
        let State::Failed(why) = &session.state else { return None };
        let (template, wanted, make_atom) = (self.template.clone(), session.path.clone(), is_declined(why));
        let old = self.sessions.remove(at);
        let id = self.open_with(&old.path, move |waker, host| {
            Project::open(Options { make_atom, ..template.options(&wanted, waker) })
                .and_then(|project| project.start(host))
                .map_err(|e| e.to_string())
        });
        let new = self.sessions.pop()?;
        self.sessions.insert(at, new);
        // The workflows of the project go on in the session that takes its place.
        self.workflows.iter_mut().filter(|w| w.session == old.id).for_each(|w| w.session = id);
        self.closing.push(std::thread::spawn(move || {
            old.scope.end();
        }));
        Some(id)
    }

    /// Give up on a session that started and cannot be used, which ends its driver.
    pub fn fail(&mut self, at: usize, why: String) {
        let Some(session) = self.sessions.get_mut(at) else { return };
        session.opening = None;
        session.asleep = false;
        session.state = State::Failed(why);
        let seen = at == self.current;
        session.look(seen, &self.workflows);
    }

    /// Answer the question of the current session.
    pub fn answer(&mut self, yes: bool) {
        let Some(session) = self.sessions.get_mut(self.current) else { return };
        if !matches!(session.state, State::Asking(..)) {
            return;
        }
        if let State::Asking(_, reply) = std::mem::replace(&mut session.state, State::Opening) {
            let _ = reply.send(yes);
        }
        session.look(true, &self.workflows);
    }

    /// Do `work` with the driver of the current session, in its scope.
    pub fn with_current<T>(&mut self, work: impl FnOnce(&mut Driver) -> T) -> Option<T> {
        self.with(self.current, work)
    }

    fn with<T>(&mut self, at: usize, work: impl FnOnce(&mut Driver) -> T) -> Option<T> {
        let session = self.sessions.get_mut(at)?;
        let scope = session.scope.clone();
        let done = match &mut session.state {
            State::Open(driver) => Some(scope.run(|| work(driver))),
            _ => None,
        };
        // What was done can have started or ended something.
        session.dirty.store(true, Ordering::SeqCst);
        done
    }

    pub fn switch_to(&mut self, at: usize) {
        if at >= self.sessions.len() {
            return;
        }
        if at != self.current {
            self.before = self.current().map(|s| s.id);
        }
        self.current = at;
        let session = &mut self.sessions[at];
        session.used = Instant::now();
        session.row.unread = false;
        session.dirty.store(true, Ordering::SeqCst);
        // Also an engine that could not be opened again is tried once more.
        let failed_to_wake = session.driver().is_some_and(|d| {
            d.app.engine_slept && d.app.engine.is_none() && d.app.init_phase != InitPhase::Starting
        });
        if session.asleep || failed_to_wake {
            self.wake(at);
        }
    }

    pub fn switch_by(&mut self, step: isize) {
        let n = self.sessions.len();
        if n > 0 {
            self.switch_to((self.current as isize + step).rem_euclid(n as isize) as usize);
        }
    }

    /// Go to the session that was looked at before.
    pub fn switch_back(&mut self) {
        if let Some(at) = self.before.and_then(|id| self.index_of(id)) {
            self.switch_to(at);
        }
    }

    /// Close a session: what it runs is stopped, and its engine ends unless another session uses
    /// it. It does not wait for either.
    pub fn close(&mut self, at: usize) {
        if at >= self.sessions.len() {
            return;
        }
        let looked_at = self.current().map(|s| s.id);
        let mut session = self.sessions.remove(at);
        let mut workflows = self.take_workflows(session.id);
        if let State::Open(driver) = &mut session.state {
            driver.app.cancel_all();
            driver.app.cancel_flow();
        }
        let ending = std::thread::spawn(move || {
            workflows.iter_mut().for_each(Workflow::end_now);
            // Before the wait, since a workflow may wait for an analysis of the session.
            session.scope.end();
            workflows.iter_mut().for_each(Workflow::wait);
            drop(session);
        });
        self.closing.push(ending);
        // What waited for a workflow of the closed session has its turn.
        self.start_queued();
        match looked_at.and_then(|id| self.index_of(id)) {
            Some(still) => self.current = still,
            None => {
                self.current = at.min(self.sessions.len().saturating_sub(1));
                self.switch_to(self.current);
            }
        }
    }

    /// End the engine of a session that does nothing, and of the others that share it. It is
    /// opened again when one of them is looked at.
    pub fn sleep(&mut self, at: usize) -> bool {
        let Some(engine) = self.sessions.get(at).and_then(|s| s.driver()?.app.engine.clone()) else { return false };
        let users: Vec<usize> = (0..self.sessions.len()).filter(|&i| self.uses(i, &engine)).collect();
        // A thread that still asks the engine something holds it too.
        let held_elsewhere = Arc::strong_count(&engine) > users.len() + 1;
        if held_elsewhere || users.iter().any(|&i| i == self.current || self.sessions[i].working().is_some()) {
            return false;
        }
        for i in users {
            let session = &mut self.sessions[i];
            if let State::Open(driver) = &mut session.state {
                driver.app.engine = None;
                session.asleep = true;
                session.look(false, &self.workflows);
            }
        }
        // The engine takes a moment to end.
        std::thread::spawn(move || drop(engine));
        true
    }

    fn uses(&self, at: usize, engine: &Arc<Mutex<Engine>>) -> bool {
        let held = self.sessions[at].driver().and_then(|d| d.app.engine.as_ref());
        held.is_some_and(|e| Arc::ptr_eq(e, engine))
    }

    /// Open the engine of a sleeping session again, the way a start opens it.
    fn wake(&mut self, at: usize) {
        let command = Engine::resolve_command(self.template.engine.as_deref());
        let session = &mut self.sessions[at];
        let State::Open(driver) = &mut session.state else { return };
        session.asleep = false;
        let reports_dir = driver.reports_dir().to_string_lossy().into_owned();
        let app = &mut driver.app;
        app.engine_slept = true;
        // The code can have changed while the session slept.
        app.analysis.due = app.analysis.spec.is_some();
        if let Ok(mut tasks) = app.bg_progress.lock() {
            tasks.retain(|t| t.name != "engine");
        }
        app.init_phase = InitPhase::Starting;
        app.deferred_atom_path = Some(app.atom_path.clone());
        // The one that opened it before, where the start noted it.
        app.deferred_engine_cmd =
            app.deferred_engine_cmd.take().or_else(|| command.map(|c| c.to_string_lossy().into_owned()));
        app.deferred_reports_dir = Some(reports_dir);
        session.look(true, &self.workflows);
    }

    /// Put the sessions that were not used longest to sleep while there are too many engines or
    /// they hold too much memory together.
    fn keep_within_limits(&mut self) {
        let budget = crate::machine::memory().map(|m| m / 100 * self.limits.engine_memory_percent);
        loop {
            let mut engines: Vec<Arc<Mutex<Engine>>> = Vec::new();
            for engine in self.sessions.iter().filter_map(|s| s.driver()?.app.engine.as_ref()) {
                if !engines.iter().any(|e| Arc::ptr_eq(e, engine)) {
                    engines.push(engine.clone());
                }
            }
            let over_count = engines.len() > self.limits.engines;
            let over_memory = !over_count && engines.len() > 1 && budget.is_some_and(|budget| {
                // An engine that is busy answering is left out of the sum.
                let pids: Vec<u32> = engines.iter().filter_map(|e| Some(e.try_lock().ok()?.pid())).collect();
                crate::machine::resident(&pids).is_some_and(|held| held.iter().sum::<u64>() > budget)
            });
            drop(engines);
            if !over_count && !over_memory {
                return;
            }
            let mut idle: Vec<usize> = (0..self.sessions.len())
                .filter(|&i| i != self.current && self.sessions[i].working().is_none())
                .filter(|&i| self.sessions[i].driver().is_some_and(|d| d.app.engine.is_some()))
                .collect();
            idle.sort_by_key(|&i| self.sessions[i].used);
            if !idle.into_iter().any(|i| self.sleep(i)) {
                return;
            }
        }
    }

    /// Do what is due in every session. Returns whether something that is shown changed.
    pub fn tick(&mut self) -> bool {
        let mut changed = false;
        let mut opened = false;
        let now = Instant::now();
        for (at, session) in self.sessions.iter_mut().enumerate() {
            let seen = at == self.current;
            let woken = session.dirty.swap(false, Ordering::SeqCst);
            let due = session.driver().and_then(Driver::next_deadline).is_some_and(|d| d <= now);
            if !(seen || woken || due) {
                continue;
            }
            let mut news = woken;
            loop {
                let message = match session.opening.as_ref().map(mpsc::Receiver::try_recv) {
                    Some(Ok(message)) => message,
                    Some(Err(mpsc::TryRecvError::Disconnected)) => {
                        FromOpening::Done(Err("the project could not be opened".into()))
                    }
                    _ => break,
                };
                news = true;
                changed |= seen;
                match message {
                    FromOpening::Ask(question, reply) => session.state = State::Asking(question, reply),
                    FromOpening::Done(result) => {
                        session.opening = None;
                        session.dirty.store(true, Ordering::SeqCst);
                        session.state = match result {
                            Ok(mut driver) => {
                                driver.set_places(self.places.clone());
                                State::Open(driver)
                            }
                            Err(why) => State::Failed(crate::agent::markdown::visible(&why)),
                        };
                    }
                }
            }
            let scope = session.scope.clone();
            if let State::Open(driver) = &mut session.state {
                let was_starting = driver.app.init_phase == InitPhase::Starting;
                let ticked = scope.run(|| driver.tick());
                news |= ticked;
                changed |= ticked && seen;
                opened |= was_starting && driver.app.init_phase != InitPhase::Starting;
            }
            if news {
                changed |= session.look(seen, &self.workflows);
            }
        }
        changed |= self.take_requests();
        changed |= self.past_loaded.swap(false, Ordering::SeqCst);
        changed |= self.tick_workflows();
        if opened {
            self.keep_within_limits();
        }
        changed
    }

    /// The threads that still end what closed sessions ran, for an interface that waits for them
    /// itself. [`Hub::end`] does not wait for those that were taken.
    pub fn take_closing(&mut self) -> Vec<std::thread::JoinHandle<()>> {
        std::mem::take(&mut self.closing)
    }

    /// Close every session and start nothing more, for an interface that leaves without waiting
    /// on its own thread. The returned threads end what the sessions ran.
    pub fn close_all(&mut self) -> Vec<std::thread::JoinHandle<()>> {
        // First those that wait, so that none of them starts when a running one is closed.
        self.workflows.iter_mut().for_each(Workflow::end_now);
        while !self.sessions.is_empty() {
            self.close(self.sessions.len() - 1);
        }
        self.take_closing()
    }

    /// When [`Hub::tick`] is to be called although nothing woke the interface.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.sessions.iter().filter_map(|s| s.driver()?.next_deadline()).min()
    }

    /// Whether closing the session `id` would stop something that would be lost.
    pub fn loses_work(&self, id: SessionId) -> bool {
        let working = self.sessions.iter().find(|s| s.id == id).and_then(Session::working);
        working.is_some_and(|what| what != CHECKING && what != LOOKING)
            || self.workflows.iter().any(|w| w.session == id && !w.status.is_over())
    }

    /// The sessions that work on something, by name, for the question before leaving.
    pub fn at_work(&self) -> Vec<(String, &'static str)> {
        let working = self.sessions.iter().filter_map(|s| Some((s.name().to_string(), s.working()?)));
        // Looking at an analysis again loses nothing.
        let mut all: Vec<_> = working.filter(|(_, what)| *what != CHECKING && *what != LOOKING).collect();
        let going = self.workflows.iter().filter(|w| !w.status.is_over());
        all.extend(going.map(|w| (w.project.clone(), w.kind.name())));
        all
    }

    /// What the palette of the current session finds beyond that session: the other sessions and
    /// their findings.
    pub fn elsewhere(&self) -> Vec<(String, String, Request)> {
        let mut entries = vec![
            (
                "open a project".to_string(),
                "Open one more project beside this one (Ctrl+T o)".to_string(),
                Request::Open,
            ),
        ];
        if self.sessions.len() > 1 {
            entries.push(("sessions".into(), "The list of open sessions (Ctrl+T t)".into(), Request::List));
            entries.push(("close this session".into(), "Ctrl+T w".into(), Request::Close));
        }
        entries.push((
            "agent pane".into(),
            "Follow the transcript of the agent in a split (Ctrl+T v)".into(),
            Request::AgentPane,
        ));
        entries.extend(self.workflow_entries());
        entries.push((
            "compare runs".into(),
            "What a scan or audit found that the one before it did not (:compare, d in the workflows)".into(),
            Request::Compare(None),
        ));
        entries.push((
            "fuzz".into(),
            "Readers of input that are worth fuzzing, and the runs with what they found (:fuzz)".into(),
            Request::Fuzz,
        ));
        entries.push((
            "all projects".into(),
            "Every project that chennai knows, with its findings, as in :projects".into(),
            Request::Projects,
        ));
        entries.push(("Choose a theme".into(), "The colors of chennai, as in :theme".into(), Request::Theme(None)));
        for (at, session) in self.sessions.iter().enumerate() {
            if at == self.current {
                continue;
            }
            let path = session.path.display().to_string();
            entries.push((
                format!("session {}", session.name()),
                format!("{}, {path}", session.row.state),
                Request::Switch(session.id),
            ));
            let Some(driver) = session.driver() else { continue };
            for finding in &driver.app.findings.all {
                entries.push((
                    format!("{} {}", session.name(), crate::palette::place_of(finding)),
                    crate::palette::where_it_is(finding),
                    Request::Finding(session.id, finding.id.clone()),
                ));
            }
        }
        entries
    }

    /// Start what a session asked for while it was looked after, such as a command that waited
    /// for its analysis. What needs the interface stays for it.
    fn take_requests(&mut self) -> bool {
        let mut started = false;
        for at in 0..self.sessions.len() {
            let State::Open(driver) = &mut self.sessions[at].state else { continue };
            if !matches!(driver.app.requested, Some(Request::Start(_))) {
                continue;
            }
            let Some(Request::Start(what)) = driver.app.requested.take() else { continue };
            let said = self.start(at, what).unwrap_or_else(|why| why);
            self.with(at, |driver| driver.app.status = said);
            started = true;
        }
        started
    }

    /// Do what `request` asks of the sessions. What needs the interface is given back.
    pub fn act(&mut self, request: Request) -> Option<Request> {
        match request {
            Request::Switch(id) => {
                if let Some(at) = self.index_of(id) {
                    self.switch_to(at);
                }
            }
            Request::Finding(id, finding) => {
                if let Some(at) = self.index_of(id) {
                    self.switch_to(at);
                    self.with(at, |driver| driver.app.jump_to_finding(&finding));
                }
            }
            Request::Start(what) => {
                let said = match self.start(self.current, what) {
                    Ok(said) => said,
                    Err(why) => why,
                };
                self.with_current(|driver| driver.app.status = said);
            }
            other => return Some(other),
        }
        None
    }
}

/// Wakes when the thread that opens a project ends, also by a panic.
struct WakeAtEnd(Waker);

impl Drop for WakeAtEnd {
    fn drop(&mut self) {
        self.0.wake();
    }
}

#[cfg(test)]
mod tests;
