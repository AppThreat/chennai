//! What the window shows. The core's [`chennai::hub::Hub`] holds the open projects, each section
//! keeps its state in its own type, and [`projects`] changes places between the projects.
//!
//! A section changes the core through [`State::command`], which drives the session afterwards and
//! follows where the command led. Work that takes time goes to [`Jobs`].

pub mod agent;
pub mod components;
pub mod depscan;
pub mod dependencies;
pub mod diff;
pub mod explore;
pub mod export;
pub mod files;
pub mod findings;
pub mod fuzz;
pub mod graph;
pub mod comparison;
pub mod review;
pub mod jobs;
pub mod known;
pub mod notify;
pub mod overview;
pub mod palette;
pub mod picker;
pub mod rich;
pub mod projects;
pub mod scrolls;
mod commands;
pub mod preferences;
mod restore;
mod section;
pub mod tabs;
pub mod terminal;
pub mod triage;
pub mod settings;
pub mod source;
pub mod start;
pub mod workflows;

pub use jobs::Jobs;
pub use tabs::Tabbed;

use chennai::app::{App, InitPhase};
use chennai::findings::editor::EditorCommand;
use chennai::driver::Driver;
use chennai::hub::{SessionId, State as Session};
use chennai::wake::Waker;
use rune::Tx;
use rune_kit::PaneState;
use start::Phase;
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

pub use section::{Section, command_key, section_key};
use crate::args::Args;
use chennai::hub::recent;

/// A message that goes away by itself.
#[derive(Debug, Clone, PartialEq)]
pub struct Toast {
    /// A newer one of the same kind replaces it.
    kind: String,
    pub id: u64,
    pub text: String,
    until: f64,
    /// Whether it offers to show the file that was saved.
    pub file: bool,
    /// Whether it offers the settings of the model.
    pub model: bool,
}

/// How long a toast stays.
const TOAST_SECONDS: f64 = 5.0;

/// A place that back and forward come to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Visit {
    section: Section,
    finding: Option<String>,
}

/// A project whose driver was made outside the window, as tests do.
pub struct Project {
    pub driver: Driver,
    /// The name of the project's folder or file.
    pub name: String,
    /// What was opened.
    pub path: PathBuf,
}

/// The project that a section is told about.
pub struct Open<'a> {
    pub driver: &'a mut Driver,
}

impl Open<'_> {
    /// The folder with the source code, when it is known.
    pub fn root(&self) -> Option<PathBuf> {
        self.driver.source_root().map(PathBuf::from)
    }
}

/// What a section is told about the project. Every method can be left as it is.
pub trait SectionState: Default {
    /// A project was opened and is ready. The state is new at this point.
    fn opened(&mut self, _project: &mut Open, _jobs: &Jobs) {}

    /// Something in the core changed: a tick of the driver or a command.
    fn refresh(&mut self, _project: &mut Open, _jobs: &Jobs) {}

    /// The section is switched to.
    fn shown(&mut self, _project: &mut Open, _jobs: &Jobs) {}
}

/// The state of the whole window. The fields of a project are those of the one on screen, and
/// [`projects::Desk`] lists them.
pub struct State {
    pub args: Args,
    pub jobs: Jobs,
    /// Set while the login shell is asked for its `PATH`; a project is opened after that.
    pub shell: Option<crate::environment::Ready>,
    /// The open projects.
    pub hub: projects::Sessions,
    /// The session whose desk is on screen.
    pub shown: Option<SessionId>,
    /// The desks of the other sessions.
    desks: HashMap<SessionId, projects::Desk>,
    /// Ends the programs of the projects that were closed. The next start waits for it, because
    /// it may be about the same project.
    pub ending: Option<std::thread::JoinHandle<()>>,
    /// The file of the projects that the interfaces share.
    shared: Option<PathBuf>,
    /// The projects that were open when an interface was last left.
    pub last_open: Vec<PathBuf>,
    /// All projects that are known, for the start page.
    pub known: known::Known,
    /// The project that is to be closed once the question about it is answered.
    pub closing: Option<SessionId>,
    pub section: Section,
    /// The steps of a start, or why it failed. Over when the project is open.
    pub start: start::Start,
    pub overview: overview::OverviewState,
    pub findings: findings::FindingsState,
    pub files: files::FilesState,
    pub explore: explore::ExploreState,
    /// Whether the panel that explains a flow is open, once the user has opened or closed it.
    pub explaining: Option<bool>,
    pub components: components::ComponentsState,
    pub agent: agent::AgentState,
    pub workflows: workflows::WorkflowsState,
    pub export: export::ExportState,
    /// Whether the ticked findings are shown beside each other.
    pub compare: bool,
    /// The findings whose patches are asked about, and how many of them the list does not show.
    pub patching: Option<(Vec<String>, usize)>,
    /// Where the pages of the project were scrolled to.
    pub scrolls: scrolls::Scrolls,
    /// Whether the tabs of the last time were brought back, or none were kept. Until then they
    /// are not written over.
    tabs_restored: bool,
    pub sidebar: PaneState,
    /// Called by the threads of the core, set at the start of the app.
    pub waker: Waker,
    pub palette: palette::PaletteState,
    pub settings: settings::Settings,
    /// The chosen colour theme and its picker.
    pub themes: picker::ThemesState,
    /// What the window is drawn with, kept until the theme changes.
    pub look: crate::views::look::Cache,
    /// Where the settings are written. Without one nothing is remembered, as in tests.
    pub settings_file: Option<PathBuf>,
    /// The settings page, while it is open.
    pub preferences: Option<preferences::Preferences>,
    writes: preferences::Writes,
    /// Why the settings were not written, until it has been said in the window.
    unsaved: Option<String>,
    pub toasts: Vec<Toast>,
    /// The entries of the menu bar, and which of them is open in the one of the window.
    pub menu: Vec<rune::MenuItem<State>>,
    pub menubar: rune_kit::MenubarState,
    next_toast: u64,
    /// The size of the window as it was last drawn.
    pub window: Cell<(f32, f32)>,
    /// Whether blur, fades and short motion are wanted, as the window was last drawn: the system
    /// asks for neither reduced motion nor reduced transparency, and it draws with a graphics
    /// processor that can blur.
    pub effects: Cell<bool>,
    /// Whether the keys of the window are listed.
    pub keys_shown: bool,
    /// A web address of an answer that was clicked, to be asked about.
    pub link: Option<String>,
    visits: Vec<Visit>,
    visit: usize,
    /// The next time the driver wants to be asked, on the clock of the window.
    deadline: Option<f64>,
    /// Shows a folder in the file manager.
    pub opener: fn(&Path) -> Result<(), String>,
    /// What Ghostty and Rex are asked through.
    pub terminals: Arc<dyn terminal::Terminals>,
    /// What notifications are sent through.
    pub notifier: Arc<dyn notify::Notifier>,
    pub notices: notify::Notices,
    /// Whether the window is the one in front, as far as Rune has said.
    pub in_front: bool,
    /// What GitHub is asked through.
    pub github: review::GitHub,
    /// The folders of the reviews whose remarks are being posted.
    pub posting: BTreeSet<PathBuf>,
}

impl Default for State {
    fn default() -> Self {
        State {
            args: Args::default(),
            jobs: Jobs::default(),
            shell: None,
            hub: Default::default(),
            shown: None,
            desks: HashMap::new(),
            ending: None,
            shared: None,
            last_open: Vec::new(),
            known: Default::default(),
            closing: None,
            section: Section::default(),
            start: Default::default(),
            overview: Default::default(),
            findings: Default::default(),
            files: Default::default(),
            explore: Default::default(),
            explaining: None,
            components: Default::default(),
            agent: Default::default(),
            workflows: Default::default(),
            export: Default::default(),
            compare: false,
            patching: None,
            scrolls: Default::default(),
            tabs_restored: false,
            sidebar: PaneState::default(),
            waker: Waker::default(),
            palette: Default::default(),
            settings: Default::default(),
            themes: Default::default(),
            look: Default::default(),
            settings_file: None,
            preferences: None,
            writes: Default::default(),
            unsaved: None,
            toasts: Vec::new(),
            menu: Vec::new(),
            menubar: Default::default(),
            next_toast: 0,
            window: Cell::default(),
            effects: Cell::default(),
            keys_shown: false,
            link: None,
            visits: Vec::new(),
            visit: 0,
            deadline: None,
            opener: workflows::open_folder,
            terminals: Arc::new(terminal::System),
            notifier: Arc::new(notify::Quiet),
            notices: Default::default(),
            in_front: true,
            github: Default::default(),
            posting: BTreeSet::new(),
        }
    }
}

impl State {
    pub fn new(args: Args) -> Self {
        State { args, ..Default::default() }
    }

    /// Read what was remembered, and remember from now on.
    pub fn remember_in(&mut self, file: PathBuf) {
        self.settings = settings::Settings::load(&file);
        // The projects are listed in the file that the terminal interface writes too.
        let shared = file.with_file_name("sessions.json");
        let known = recent::load_from(&shared);
        self.last_open = known.open;
        let own = std::mem::take(&mut self.settings.recent);
        for path in known.recent.iter().chain(&own).rev().filter(|p| p.exists()) {
            self.settings.opened(path);
        }
        self.shared = Some(shared);
        self.settings_file = Some(file);
        self.load_theme();
    }

    pub fn save_settings(&mut self) {
        let (width, height) = self.window.get();
        if width > 0.0 {
            (self.settings.width, self.settings.height) = (width, height);
        }
        if self.ready() {
            self.settings.section = self.section.title().to_string();
        }
        if let Some(file) = &self.settings_file {
            let mut settings = self.settings.clone();
            // The list of projects is in the shared file.
            if self.shared.is_some() {
                settings.recent.clear();
            }
            self.unsaved = settings.save(file).err();
            if let Some(why) = &self.unsaved {
                eprintln!("chennai-gui: {why}");
            }
        }
    }

    /// The session of the project on screen, when it has its driver.
    pub fn driver(&self) -> Option<&Driver> {
        self.hub.driver_of(self.shown)
    }

    /// The session of the project on screen.
    pub fn session(&self) -> Option<&chennai::hub::Session> {
        self.hub.sessions().get(self.index()?)
    }

    /// The core's state of the project on screen.
    pub fn app(&self) -> Option<&App> {
        self.driver().map(|d| &d.app)
    }

    pub fn app_mut(&mut self) -> Option<&mut App> {
        self.hub.project(self.shown).map(|p| &mut p.driver.app)
    }

    /// Close the project on screen without a question.
    pub fn close(&mut self) {
        if let Some(id) = self.shown {
            self.end_project(id);
        }
    }

    /// Write down which projects are open, for this and the terminal interface to offer.
    pub fn remember_projects(&self) {
        if let Some(file) = &self.shared {
            recent::save_to(file, &self.hub.paths());
        }
    }

    /// Show the recent projects in the menu bar.
    fn list_recent(&mut self) {
        let items = crate::menu::items(&self.settings.recent);
        if let Some(handle) = self.jobs.handle() {
            // A desktop without a menu bar is given the one that the window draws.
            let _ = handle.set_menu(items.clone());
        }
        self.menu = items;
    }

    /// Close the project on screen, after a question when something runs in it.
    pub fn shut(&mut self, tx: &mut Tx) {
        match self.shown {
            Some(id) => self.close_project(id, tx),
            None => {
                self.start = Default::default();
                self.read_projects();
            }
        }
    }

    /// Add a project whose driver was made outside, and show it.
    pub fn opened(&mut self, project: Project, tx: &mut Tx) {
        let Project { mut driver, path, .. } = project;
        let reserved = self.hub.reserve(&path);
        driver.app.waker = reserved.waker.clone();
        let id = self.hub.adopt(reserved, driver);
        if let Some(at) = self.hub.index_of(id) {
            self.hub.switch_to(at);
        }
        let keys = self.scrolls.keys();
        self.bring(Some(id));
        self.scrolls.restore(keys, tx);
        self.start.begin(path);
        self.tick(tx);
        self.arrive(tx);
    }

    /// Leave the steps of the start for the project, once its analysis is there.
    fn arrive(&mut self, tx: &mut Tx) {
        if self.start.phase != Phase::Starting {
            return;
        }
        let Some(at) = self.index() else { return };
        if let Session::Failed(why) = &self.hub.sessions()[at].state {
            let why = why.clone();
            self.start.failed(why);
            return;
        }
        let Some(driver) = self.hub.driver_of(self.shown) else { return };
        let app = &driver.app;
        self.start.tasks(&app.bg_progress.lock().map(|t| t.clone()).unwrap_or_default());
        if app.init_phase != InitPhase::Ready {
            return;
        }
        if app.engine.is_none() && app.backend.is_none() && !app.non_atom {
            // The terminal names its key for the reason, which is given here.
            let why = app.start_problem().unwrap_or_else(|| app.status.trim_end_matches("; f shows why").to_string());
            let why = chennai::agent::markdown::visible(&why);
            self.hub.fail(at, why.clone());
            self.start.failed(why);
            return;
        }
        self.start.done();
        let path = self.hub.sessions()[at].path.clone();
        self.settings.opened(&path);
        self.list_recent();
        self.remember_projects();
        self.each_section(|section, project, jobs| section.opened(project, jobs));
        let wanted = Section::ALL.into_iter().find(|s| s.title() == self.settings.section);
        self.section = wanted.unwrap_or_default();
        self.save_settings();
        self.go(self.section);
        self.tick(tx);
        self.restore_tabs();
    }

    /// Take the news of the starts, also of those of projects that are not on screen.
    fn follow_starts(&mut self, tx: &mut Tx) {
        let ids: Vec<SessionId> = self.hub.sessions().iter().map(|s| s.id).collect();
        for id in ids {
            let starting = match self.shown == Some(id) {
                true => self.start.phase == Phase::Starting,
                false => self.desks.get(&id).is_some_and(|desk| desk.starting()),
            };
            if starting {
                self.at_desk(id, |s| s.arrive(tx));
            }
        }
    }

    fn each_section(&mut self, mut f: impl FnMut(&mut dyn AnySection, &mut Open, &Jobs)) {
        let Some(mut project) = self.hub.project(self.shown) else { return };
        let sections: [&mut dyn AnySection; 7] = [
            &mut self.overview,
            &mut self.findings,
            &mut self.files,
            &mut self.explore,
            &mut self.components,
            &mut self.agent,
            &mut self.workflows,
        ];
        for section in sections {
            f(section, &mut project, &self.jobs);
        }
    }

    /// Say once that the settings could not be written.
    pub fn say_unsaved(&mut self, tx: &mut Tx) {
        if let Some(why) = self.unsaved.take() {
            self.toast(why, tx);
        }
    }

    /// Have the core do what is due, and tell the sections when something changed.
    pub fn tick(&mut self, tx: &mut Tx) {
        self.say_unsaved(tx);
        let changed = self.hub.tick();
        let deadline = self.hub.next_deadline();
        self.deadline = deadline.map(|d| tx.clock() + d.saturating_duration_since(Instant::now()).as_secs_f64());
        if let Some(at) = self.deadline {
            tx.wake_at(at);
        }
        self.follow_starts(tx);
        self.take_past();
        self.follow_compare(tx);
        self.follow_fuzz();
        if changed {
            self.refresh();
        }
        self.renew_flows(tx);
        self.tick_times(tx);
        self.look_since();
        self.editor(tx);
        self.watch(tx);
    }

    /// Start the editor that the core asks for. One that draws in a terminal is given one.
    fn editor(&mut self, tx: &mut Tx) {
        let Some(project) = self.hub.project(self.shown) else { return };
        let Some(editor) = project.driver.app.editor_request.take() else { return };
        if editor.in_terminal {
            let folder = project.root();
            self.editor_in_terminal(editor, folder);
            return;
        }
        self.run_editor(editor, tx);
    }

    fn run_editor(&mut self, editor: EditorCommand, tx: &mut Tx) {
        let said = editor.run().map_or_else(|why| why, |()| "Opened in the editor".into());
        self.toast(said, tx);
    }

    /// Show a short message. It takes the place of the one that the same line of the program, or
    /// another copy, said before, so that messages do not pile up.
    #[track_caller]
    pub fn toast(&mut self, text: impl Into<String>, tx: &mut Tx) {
        let from = std::panic::Location::caller();
        let text = chennai::agent::markdown::visible(&text.into());
        self.next_toast += 1;
        let until = tx.clock() + TOAST_SECONDS;
        let kind = match text.starts_with("Copied") {
            true => "copied".to_string(),
            false => format!("{}:{}", from.file(), from.line()),
        };
        self.toasts.retain(|t| t.text != text && t.kind != kind);
        self.toasts.push(Toast { id: self.next_toast, kind, text, until, file: false, model: false });
        self.toasts.drain(..self.toasts.len().saturating_sub(2));
        tx.wake_at(until);
    }

    /// A message about a saved file, which stays longer and offers to show it.
    pub fn toast_file(&mut self, text: String, tx: &mut Tx) {
        self.toast(text, tx);
        if let Some(toast) = self.toasts.last_mut() {
            toast.file = true;
            toast.until += TOAST_SECONDS;
            tx.wake_at(toast.until);
        }
    }

    /// A message about the agent without a model, which stays longer and offers its settings.
    pub fn toast_model(&mut self, text: String, tx: &mut Tx) {
        self.toast(text, tx);
        if let Some(toast) = self.toasts.last_mut() {
            toast.model = true;
            toast.until += TOAST_SECONDS;
            tx.wake_at(toast.until);
        }
    }

    /// A time that was asked for has come. Returns whether something changed.
    pub fn deadline_passed(&mut self, now: f64, tx: &mut Tx) -> bool {
        let shown = self.toasts.len();
        self.toasts.retain(|t| t.until > now);
        let mut changed = shown != self.toasts.len();
        if self.notices.due(now) {
            self.send_notices();
        }
        changed |= self.centre_code(now, tx);
        changed |= self.centre_explore(now, tx);
        changed |= self.centre_file(now, tx);
        if self.workflows.ticking.is_some_and(|at| now >= at) {
            self.workflows.ticking = None;
            self.tick_times(tx);
            changed = true;
        }
        if self.deadline.is_some_and(|at| now >= at) {
            self.deadline = None;
            self.tick(tx);
            changed = true;
        }
        changed
    }

    /// Tell the sections that the core changed.
    pub fn refresh(&mut self) {
        self.each_section(|section, project, jobs| section.refresh(project, jobs));
        self.follow_explained();
    }

    /// Remember where the user is, for back and forward.
    pub fn visited(&mut self) {
        let finding = self.app().and_then(|a| a.selected_finding()).map(|f| f.id.clone());
        let visit = Visit { section: self.section, finding };
        if self.visits.get(self.visit) == Some(&visit) {
            return;
        }
        self.visits.truncate(if self.visits.is_empty() { 0 } else { self.visit + 1 });
        self.visits.push(visit);
        if self.visits.len() > 100 {
            self.visits.remove(0);
        }
        self.visit = self.visits.len() - 1;
    }

    pub fn can_go(&self, forward: bool) -> bool {
        if forward { self.visit + 1 < self.visits.len() } else { self.visit > 0 }
    }

    /// Go back or forward to where the user was.
    pub fn travel(&mut self, forward: bool, tx: &mut Tx) {
        if !self.can_go(forward) {
            return;
        }
        self.visit = if forward { self.visit + 1 } else { self.visit - 1 };
        let visit = self.visits[self.visit].clone();
        if let (Section::Findings, Some(project)) = (visit.section, self.hub.project(self.shown))
            && let Some(id) = &visit.finding
        {
            project.driver.app.findings.pick(id);
        }
        self.switch(visit.section);
        self.refresh();
        self.findings.doc.center(tx);
    }

    /// [`State::go`] from a key or a button. The field of the section before is gone then, and
    /// without this Rune would give its focus to a button of the sidebar.
    pub fn visit(&mut self, section: Section, tx: &mut Tx) {
        if section != self.section {
            tx.blur();
        }
        self.go(section);
    }

    /// Switch to `section`.
    pub fn go(&mut self, section: Section) {
        self.switch(section);
        self.visited();
    }

    fn switch(&mut self, section: Section) {
        self.section = section;
        if section == Section::Workflows {
            self.list_past();
            self.look_since();
        }
        let Some(mut project) = self.hub.project(self.shown) else { return };
        let (project, jobs) = (&mut project, &self.jobs);
        match section {
            Section::Overview => self.overview.shown(project, jobs),
            Section::Findings => self.findings.shown(project, jobs),
            Section::Files => self.files.shown(project, jobs),
            Section::Explore => self.explore.shown(project, jobs),
            Section::Components => self.components.shown(project, jobs),
            Section::Workflows => self.workflows.shown(project, jobs),
            Section::Agent => self.agent.shown(project, jobs),
        }
    }

    /// Show a file of the project at a line in the Files section.
    pub fn open_code(&mut self, file: &str, line: Option<u32>) {
        self.files.show(file, line);
        self.go(Section::Files);
    }

    /// Show a finding in the findings list.
    pub fn show_finding(&mut self, id: &str, tx: &mut Tx) {
        let id = id.to_string();
        // A round of triage goes through the list. One finding was asked for, so it ends.
        self.command(tx, |app| {
            app.end_triage();
            app.jump_to_finding(&id);
        });
        self.go(Section::Findings);
        self.findings.doc.center(tx);
    }

    pub fn focus_filter(&mut self, tx: &mut Tx) {
        self.findings.filter.focused = true;
        tx.focus("filter", false);
    }

    /// Ask why the ticked findings, or the chosen one, are dismissed.
    pub fn ask_reason(&mut self, tx: &mut Tx) {
        // During a round of triage it is about the finding of the round.
        let about = self.app().map_or_else(Vec::new, |a| match a.round.as_ref() {
            Some(round) => round.current().map(String::from).into_iter().collect(),
            None => self.findings.subjects(a),
        });
        if about.is_empty() {
            return;
        }
        let code = self.app().map_or_else(Vec::new, |a| {
            let of = |id: &String| a.findings.all.iter().find(|f| f.id == *id).and_then(|f| f.code_digest.clone());
            about.iter().map(of).collect()
        });
        let mut reason = findings::Reason { about, code, ..Default::default() };
        reason.text.focused = true;
        self.findings.reason = Some(reason);
        tx.focus("reason", false);
    }

    /// Submit a line as the console of the terminal takes it, and follow it.
    pub fn run_line(&mut self, line: &str, tx: &mut Tx) {
        let line = line.to_string();
        self.command(tx, |app| app.execute(&line));
    }

    /// Whether the project on screen is open. Before that its start is shown. An engine that is
    /// opened again after it slept leaves the project open.
    pub fn ready(&self) -> bool {
        self.start.phase == Phase::Open && self.driver().is_some()
    }
}

/// [`SectionState`] without its constructor, for a list of all sections.
trait AnySection {
    fn opened(&mut self, project: &mut Open, jobs: &Jobs);
    fn refresh(&mut self, project: &mut Open, jobs: &Jobs);
}

impl<T: SectionState> AnySection for T {
    fn opened(&mut self, project: &mut Open, jobs: &Jobs) {
        SectionState::opened(self, project, jobs);
    }

    fn refresh(&mut self, project: &mut Open, jobs: &Jobs) {
        SectionState::refresh(self, project, jobs);
    }
}

impl SectionState for workflows::WorkflowsState {}
