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
pub mod start;

pub use jobs::Jobs;

use chennai::app::{App, InitPhase};
use chennai::driver::Driver;
use chennai::wake::Waker;
use rune::Tx;
use rune_kit::PaneState;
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
    /// The next time the driver wants to be asked, on the clock of the window.
    deadline: Option<f64>,
}

impl State {
    pub fn new(args: Args) -> Self {
        State { args, ..Default::default() }
    }

    /// The core's state, when a project is open.
    pub fn app(&self) -> Option<&App> {
        self.project.as_ref().map(|p| &p.driver.app)
    }

    /// A project is ready: every section starts anew on it.
    pub fn opened(&mut self, project: Project, tx: &mut Tx) {
        self.overview = Default::default();
        self.findings = Default::default();
        self.files = Default::default();
        self.explore = Default::default();
        self.components = Default::default();
        self.agent = Default::default();
        self.project = Some(project);
        self.section = Section::Findings;
        self.start.done();
        self.each_section(|section, project, jobs| section.opened(project, jobs));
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

    /// Have the core do what is due, and tell the sections when something changed.
    pub fn tick(&mut self, tx: &mut Tx) {
        if self.project.is_none() {
            return;
        }
        let Some(project) = &mut self.project else { return };
        let changed = project.driver.tick();
        let deadline = project.driver.next_deadline();
        self.deadline = deadline.map(|d| tx.clock() + d.saturating_duration_since(Instant::now()).as_secs_f64());
        if let Some(at) = self.deadline {
            tx.wake_at(at);
        }
        if changed {
            self.refresh();
        }
    }

    /// The time the driver asked for has come.
    pub fn deadline_passed(&mut self, now: f64, tx: &mut Tx) -> bool {
        if self.deadline.is_some_and(|at| now >= at) {
            self.deadline = None;
            self.tick(tx);
            return true;
        }
        false
    }

    /// Tell the sections that the core changed.
    pub fn refresh(&mut self) {
        self.each_section(|section, project, jobs| section.refresh(project, jobs));
    }

    /// Switch to `section`.
    pub fn go(&mut self, section: Section) {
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
    }

    /// Change the core's state, such as by submitting a command or a question, then drive the
    /// session and switch to the section that shows what came of it.
    pub fn command(&mut self, tx: &mut Tx, change: impl FnOnce(&mut App)) {
        let Some(project) = &mut self.project else { return };
        let app = &mut project.driver.app;
        let before = (app.agent_active, app.output.is_some(), app.flows.is_some(), app.pending.is_some());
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
        if app.should_quit {
            tx.quit();
        }
        self.tick(tx);
        self.refresh();
        if let Some(section) = led_to {
            self.go(section);
        }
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
