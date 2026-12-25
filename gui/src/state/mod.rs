//! What the window shows. Each section keeps its state in its own type, and the core's state is
//! in [`Project::driver`].
//!
//! A section changes the core through [`State::command`], which drives the session afterwards and
//! follows where the command led. Work that takes time goes to [`Jobs`].

pub mod agent;
pub mod components;
pub mod explore;
pub mod files;
pub mod findings;
pub mod jobs;
pub mod overview;
pub mod palette;
pub mod settings;
pub mod source;
pub mod start;

pub use jobs::Jobs;

use chennai::app::{App, InitPhase};
use chennai::findings::editor::EditorCommand;
use chennai::driver::Driver;
use chennai::wake::Waker;
use chennai::shared::run::Scope;
use rune::Tx;
use rune_kit::PaneState;
use start::Phase;
use std::cell::Cell;
use std::path::PathBuf;
use std::time::Instant;

use crate::args::Args;

/// The pages that the sidebar lists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Section {
    Overview,
    #[default]
    Findings,
    Files,
    Explore,
    Components,
    Agent,
}

impl Section {
    pub const ALL: [Section; 6] =
        [Section::Overview, Section::Findings, Section::Files, Section::Explore, Section::Components, Section::Agent];

    pub fn title(self) -> &'static str {
        match self {
            Section::Overview => "Overview",
            Section::Findings => "Findings",
            Section::Files => "Files",
            Section::Explore => "Explore",
            Section::Components => "Components",
            Section::Agent => "Agent",
        }
    }
}

/// How a chord with the command key is written on this system.
pub fn command_key(key: &str) -> String {
    if cfg!(target_os = "macos") { format!("\u{2318}{key}") } else { format!("Ctrl+{key}") }
}

/// A message that goes away by itself.
#[derive(Debug, Clone, PartialEq)]
pub struct Toast {
    pub id: u64,
    pub text: String,
    until: f64,
}

/// How long a toast stays.
const TOAST_SECONDS: f64 = 5.0;

/// A place that back and forward come to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Visit {
    section: Section,
    finding: Option<String>,
}

/// The open project.
pub struct Project {
    pub driver: Driver,
    /// The name of the project's folder or file.
    pub name: String,
    /// What was opened.
    pub path: PathBuf,
}

impl Project {
    /// The folder with the source code, when it is known.
    pub fn root(&self) -> Option<PathBuf> {
        self.driver.source_root().map(PathBuf::from)
    }
}

/// What a section is told about the project. Every method can be left as it is.
pub trait SectionState: Default {
    /// A project was opened and is ready. The state is new at this point.
    fn opened(&mut self, _project: &mut Project, _jobs: &Jobs) {}

    /// Something in the core changed: a tick of the driver or a command.
    fn refresh(&mut self, _project: &mut Project, _jobs: &Jobs) {}

    /// The section is switched to.
    fn shown(&mut self, _project: &mut Project, _jobs: &Jobs) {}
}

/// The state of the whole window.
#[derive(Default)]
pub struct State {
    pub args: Args,
    pub jobs: Jobs,
    /// Set while the login shell is asked for its `PATH`; a project is opened after that.
    pub shell: Option<crate::environment::Ready>,
    /// The programs of the project that is open or opening.
    pub scope: Scope,
    /// Ends the programs of the projects that were closed. The next start waits for it, because
    /// it may be about the same project.
    pub ending: Option<std::thread::JoinHandle<()>>,
    pub section: Section,
    /// Welcome, the steps of a start, or why it failed. Over when a project is open.
    pub start: start::Start,
    pub project: Option<Project>,
    pub overview: overview::OverviewState,
    pub findings: findings::FindingsState,
    pub files: files::FilesState,
    pub explore: explore::ExploreState,
    pub components: components::ComponentsState,
    pub agent: agent::AgentState,
    pub sidebar: PaneState,
    /// Called by the threads of the core, set at the start of the app.
    pub waker: Waker,
    pub palette: palette::PaletteState,
    pub settings: settings::Settings,
    /// Where the settings are written. Without one nothing is remembered, as in tests.
    pub settings_file: Option<PathBuf>,
    /// Why the settings were not written, until it has been said in the window.
    unsaved: Option<String>,
    pub toasts: Vec<Toast>,
    /// The entries of the menu bar, and which of them is open in the one of the window.
    pub menu: Vec<rune::MenuItem<State>>,
    pub menubar: rune_kit::MenubarState,
    next_toast: u64,
    /// The size of the window as it was last drawn.
    pub window: Cell<(f32, f32)>,
    /// Whether the keys of the window are listed.
    pub keys_shown: bool,
    /// A web address of an answer that was clicked, to be asked about.
    pub link: Option<String>,
    visits: Vec<Visit>,
    visit: usize,
    /// The next time the driver wants to be asked, on the clock of the window.
    deadline: Option<f64>,
}

impl State {
    pub fn new(args: Args) -> Self {
        State { args, ..Default::default() }
    }

    /// Read what was remembered, and remember from now on.
    pub fn remember_in(&mut self, file: PathBuf) {
        self.settings = settings::Settings::load(&file);
        self.settings_file = Some(file);
    }

    pub fn save_settings(&mut self) {
        let (width, height) = self.window.get();
        if width > 0.0 {
            (self.settings.width, self.settings.height) = (width, height);
        }
        if self.project.is_some() {
            self.settings.section = self.section.title().to_string();
        }
        if let Some(file) = &self.settings_file {
            self.unsaved = self.settings.save(file).err();
            if let Some(why) = &self.unsaved {
                eprintln!("chennai-gui: {why}");
            }
        }
    }

    /// The core's state, when a project is open.
    pub fn app(&self) -> Option<&App> {
        self.project.as_ref().map(|p| &p.driver.app)
    }

    /// Let go of the open project, with all that was shown of it.
    pub fn close(&mut self) {
        if let Some(project) = &mut self.project {
            project.driver.app.cancel_agent();
            project.driver.app.cancel_flow();
        }
        // The analyzers, the engine and the tools of the project end with it. They may take a few
        // seconds, which the window does not wait for.
        let (scope, project) = (std::mem::take(&mut self.scope), self.project.take());
        self.scope.enter();
        let before = self.ending.take();
        self.ending = Some(std::thread::spawn(move || {
            if let Some(before) = before {
                before.join().ok();
            }
            scope.end();
            drop(project);
        }));
        self.reset();
    }

    /// Forget what is shown of a project.
    fn reset(&mut self) {
        // What still runs for the project that was shown is not answered.
        self.jobs.next_project();
        self.project = None;
        self.overview = Default::default();
        self.findings = Default::default();
        self.files = Default::default();
        self.explore = Default::default();
        self.components = Default::default();
        self.agent = Default::default();
        self.palette = Default::default();
        self.visits.clear();
        self.visit = 0;
        self.deadline = None;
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

    /// Close the project and go back to the welcome page.
    pub fn shut(&mut self) {
        self.close();
        self.start.shut();
    }

    /// A session was made for a project. It may still be making its analysis, and is shown when
    /// that is done.
    pub fn opened(&mut self, project: Project, tx: &mut Tx) {
        self.reset();
        self.start.phase = Phase::Starting;
        self.project = Some(project);
        self.tick(tx);
        self.arrive(tx);
    }

    /// Leave the steps of the start for the project, once its analysis is there.
    fn arrive(&mut self, tx: &mut Tx) {
        if self.start.phase != Phase::Starting {
            return;
        }
        let Some(project) = &self.project else { return };
        let app = &project.driver.app;
        self.start.tasks(&app.bg_progress.lock().map(|t| t.clone()).unwrap_or_default());
        if app.init_phase != InitPhase::Ready {
            return;
        }
        if app.engine.is_none() && app.backend.is_none() && !app.non_atom {
            let why = chennai::agent::markdown::visible(&app.status);
            self.project = None;
            self.start.failed(why);
            return;
        }
        self.start.done();
        let path = project.path.clone();
        self.settings.opened(&path);
        self.list_recent();
        self.each_section(|section, project, jobs| section.opened(project, jobs));
        let wanted = Section::ALL.into_iter().find(|s| s.title() == self.settings.section);
        self.section = wanted.unwrap_or_default();
        self.save_settings();
        self.go(self.section);
        self.tick(tx);
    }

    fn each_section(&mut self, mut f: impl FnMut(&mut dyn AnySection, &mut Project, &Jobs)) {
        let Some(project) = &mut self.project else { return };
        let sections: [&mut dyn AnySection; 6] = [
            &mut self.overview,
            &mut self.findings,
            &mut self.files,
            &mut self.explore,
            &mut self.components,
            &mut self.agent,
        ];
        for section in sections {
            f(section, project, &self.jobs);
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
        let Some(project) = &mut self.project else { return };
        let changed = project.driver.tick();
        let deadline = project.driver.next_deadline();
        self.deadline = deadline.map(|d| tx.clock() + d.saturating_duration_since(Instant::now()).as_secs_f64());
        if let Some(at) = self.deadline {
            tx.wake_at(at);
        }
        if changed {
            self.refresh();
            self.arrive(tx);
        }
        self.editor(tx);
    }

    /// Start the editor that the core asks for. One that draws in a terminal has none here.
    fn editor(&mut self, tx: &mut Tx) {
        let Some(project) = &mut self.project else { return };
        let Some(editor) = project.driver.app.editor_request.take() else { return };
        if editor.in_terminal {
            let name = editor.program.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let why = format!("{name} draws in a terminal. Set VISUAL to an editor with a window, such as code.");
            self.toast(why, tx);
            return;
        }
        self.run_editor(editor, tx);
    }

    fn run_editor(&mut self, editor: EditorCommand, tx: &mut Tx) {
        let said = editor.run().map_or_else(|why| why, |()| "Opened in the editor".into());
        self.toast(said, tx);
    }

    pub fn next_theme(&mut self, tx: &mut Tx) {
        self.settings.theme = self.settings.theme.next();
        self.save_settings();
        self.toast(format!("Theme: {}", self.settings.theme.words()), tx);
        self.say_unsaved(tx);
    }

    /// Show a short message.
    pub fn toast(&mut self, text: impl Into<String>, tx: &mut Tx) {
        let text = chennai::agent::markdown::visible(&text.into());
        self.next_toast += 1;
        let until = tx.clock() + TOAST_SECONDS;
        self.toasts.retain(|t| t.text != text);
        self.toasts.push(Toast { id: self.next_toast, text, until });
        self.toasts.drain(..self.toasts.len().saturating_sub(3));
        tx.wake_at(until);
    }

    /// A time that was asked for has come. Returns whether something changed.
    pub fn deadline_passed(&mut self, now: f64, tx: &mut Tx) -> bool {
        let shown = self.toasts.len();
        self.toasts.retain(|t| t.until > now);
        let mut changed = shown != self.toasts.len();
        changed |= self.centre_code(now, tx);
        changed |= self.centre_explore(now, tx);
        changed |= self.centre_file(now, tx);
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
        if let (Section::Findings, Some(project)) = (visit.section, &mut self.project)
            && let Some(id) = &visit.finding
        {
            project.driver.app.findings.pick(id);
        }
        self.switch(visit.section);
        self.refresh();
        self.findings.doc.center(tx);
    }

    /// Switch to `section`.
    pub fn go(&mut self, section: Section) {
        self.switch(section);
        self.visited();
    }

    fn switch(&mut self, section: Section) {
        self.section = section;
        let Some(project) = &mut self.project else { return };
        let jobs = &self.jobs;
        match section {
            Section::Overview => self.overview.shown(project, jobs),
            Section::Findings => self.findings.shown(project, jobs),
            Section::Files => self.files.shown(project, jobs),
            Section::Explore => self.explore.shown(project, jobs),
            Section::Components => self.components.shown(project, jobs),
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
        self.command(tx, |app| app.jump_to_finding(&id));
        self.go(Section::Findings);
        self.findings.doc.center(tx);
    }

    /// Change the core's state, such as by submitting a command or a question, then drive the
    /// session and switch to the section that shows what came of it.
    pub fn command(&mut self, tx: &mut Tx, change: impl FnOnce(&mut App)) {
        let Some(project) = &mut self.project else { return };
        let app = &mut project.driver.app;
        let before = (app.agent_active, app.output.is_some(), app.flows.is_some(), app.pending.is_some());
        let said = app.status.clone();
        change(app);
        let led_to = if app.agent_active && !before.0 {
            Some(Section::Agent)
        } else if (app.output.is_some() && !before.1)
            || (app.flows.is_some() && !before.2)
            || (app.pending.is_some() && !before.3)
        {
            Some(Section::Explore)
        } else {
            None
        };
        let quit = std::mem::take(&mut app.should_quit);
        // What the core says about a command is shown once.
        let says = (app.status != said).then(|| app.status.clone());
        if std::mem::take(&mut app.help).is_some() {
            self.keys_shown = true;
        }
        let filtering = std::mem::take(&mut app.findings.filtering);
        let asking = app.findings.asking.take().is_some();
        if quit {
            self.save_settings();
            tx.quit();
        }
        self.tick(tx);
        self.refresh();
        if let Some(says) = says {
            self.toast(says, tx);
        }
        if let Some(section) = led_to {
            self.go(section);
        }
        if filtering {
            self.go(Section::Findings);
            self.focus_filter(tx);
        }
        if asking {
            self.ask_reason(tx);
        }
    }

    pub fn focus_filter(&mut self, tx: &mut Tx) {
        self.findings.filter.focused = true;
        tx.focus("filter", false);
    }

    /// Ask why the ticked findings, or the chosen one, are dismissed.
    pub fn ask_reason(&mut self, tx: &mut Tx) {
        let about = self.app().map(|a| self.findings.subjects(a)).unwrap_or_default();
        if about.is_empty() {
            return;
        }
        let mut reason = findings::Reason { about, ..Default::default() };
        reason.text.focused = true;
        self.findings.reason = Some(reason);
        tx.focus("reason", false);
    }

    /// Submit a line as the console of the terminal takes it, and follow it.
    pub fn run_line(&mut self, line: &str, tx: &mut Tx) {
        let line = line.to_string();
        self.command(tx, |app| app.execute(&line));
    }

    /// Whether the analysis is open. Before that the start is shown.
    pub fn ready(&self) -> bool {
        self.app().is_some_and(|app| app.init_phase == InitPhase::Ready)
    }
}

/// [`SectionState`] without its constructor, for a list of all sections.
trait AnySection {
    fn opened(&mut self, project: &mut Project, jobs: &Jobs);
    fn refresh(&mut self, project: &mut Project, jobs: &Jobs);
}

impl<T: SectionState> AnySection for T {
    fn opened(&mut self, project: &mut Project, jobs: &Jobs) {
        SectionState::opened(self, project, jobs);
    }

    fn refresh(&mut self, project: &mut Project, jobs: &Jobs) {
        SectionState::refresh(self, project, jobs);
    }
}
