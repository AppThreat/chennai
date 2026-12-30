//! Starting an interactive session: finding the project, opening or making its analysis, and
//! handing both to a [`Driver`].
//!
//! Nothing here touches the terminal. What has to be asked or told on the way goes through a
//! [`Host`].

mod agent;
pub mod asking;
mod atom;
mod deferred;
mod project;
mod reading;
mod without_atom;

pub(crate) use agent::debug_logger;
pub(crate) use deferred::{finish_start, open_in_background, Opened};
pub(crate) use reading::{take_report, Read, ReadJob};
pub(crate) use project::{agent_only_prompt, locked_or, section_of};
pub use project::{
    default_reports_dir, existing_bom, fetch_atom_tags, find_atom_file, gather_evidence, load_or_generate_bom,
    memory_index, memory_section, non_atom_prompt, open_atom_engine, project_of_own_atom, project_root,
    say_about_memory, top_components, OpenAtom,
};

use crate::agent::report::{ExportFormat, MinSeverity, ReportSettings};
use crate::config::Config;
use crate::analysis::current::{self, Spec};
use crate::driver::Driver;
use crate::shared::context::ProjectContext;
use crate::shared::places;
use crate::shared::programs::RealPath;
use crate::wake::Waker;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// What to open, and how.
pub struct Options {
    /// A project folder, an atom or a binary. Without one it is the current folder.
    pub path: Option<PathBuf>,
    /// The folder with the source code of an atom or a binary.
    pub source: Option<String>,
    /// The engine binary to use instead of the one that is found.
    pub engine: Option<String>,
    /// Where reports are written (default: `.chen/chennai-reports` in the project).
    pub reports_dir: Option<PathBuf>,
    /// A file with a system prompt that replaces the built-in one.
    pub system_prompt: Option<PathBuf>,
    /// The model and its settings, from [`Config::load_with_base_url`].
    pub config: Config,
    /// Findings below this are left out of the Markdown reports and the exports.
    pub min_severity: Option<MinSeverity>,
    pub export: Vec<ExportFormat>,
    /// The user has asked for the atom of a project that has none, so [`Host::confirm`] is not asked whether
    /// to make it.
    pub make_atom: bool,
    /// Called by every background thread of the session.
    pub waker: Waker,
}

impl Options {
    /// The current folder with the settings of `config`.
    pub fn new(config: Config) -> Self {
        Options {
            path: None,
            source: None,
            engine: None,
            reports_dir: None,
            system_prompt: None,
            config,
            min_severity: None,
            export: Vec::new(),
            make_atom: false,
            waker: Waker::default(),
        }
    }
}

/// Something that the start has to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// The analysis tools are being installed with npm, which takes a while.
    Installing,
    Installed,
    /// How to do by hand what was not done. An error follows.
    Tip(String),
}

/// Whoever starts a session. [`start`] can take minutes, so an interface with a window calls it
/// on a thread of its own.
pub trait Host {
    /// Ask a question that is answered with yes or no, such as whether to make the atom. The
    /// question has several lines.
    fn confirm(&self, question: &str) -> bool;

    fn notice(&self, notice: Notice);
}

/// Why no session was started.
#[derive(Debug)]
pub enum StartError {
    /// The settings of this run cannot be used, such as a broken rule file or a sandbox that was
    /// asked for and is not there. The command line leaves with status 2.
    Unreadable(String),
    Failed(Box<dyn std::error::Error + Send + Sync>),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StartError::Unreadable(why) => f.write_str(why),
            StartError::Failed(why) => why.fmt(f),
        }
    }
}

impl std::error::Error for StartError {}

impl From<Box<dyn std::error::Error + Send + Sync>> for StartError {
    fn from(error: Box<dyn std::error::Error + Send + Sync>) -> Self {
        StartError::Failed(error)
    }
}

impl From<String> for StartError {
    fn from(error: String) -> Self {
        StartError::Failed(error.into())
    }
}

impl From<&str> for StartError {
    fn from(error: &str) -> Self {
        StartError::Failed(error.into())
    }
}

/// What a program that uses this library holds until it ends.
pub struct ProcessGuard {
    // The order is the one in which they are dropped.
    _waiting: crate::shared::sandbox::PrintWaiting,
    _at_end: crate::shared::run::AtEnd,
}

/// Set up what every run needs: programs that are ended with chennai, however it ends, and the
/// sandbox. `restore` is called when a signal ends the run. Call this once, early in `main`.
pub fn prepare_process(
    sandbox: Option<crate::shared::sandbox::Mode>,
    restore: fn(),
) -> Result<ProcessGuard, String> {
    crate::shared::programs::keep_out_of_the_current_folder();
    crate::shared::context::ProjectContext::user().enter();
    let at_end = crate::shared::run::AtEnd;
    crate::shared::run::handle_signals(restore);
    crate::shared::sandbox::configure(sandbox)?;
    Ok(ProcessGuard { _waiting: crate::shared::sandbox::PrintWaiting, _at_end: at_end })
}

/// A command that analyzes begins: name its project, and remove what runs that are over left.
pub fn begin_analysis(path: &Path) -> Result<(), String> {
    crate::shared::places::open(path)?;
    crate::shared::run::about(path);
    crate::shared::run::sweep();
    crate::shared::sandbox::ready()
}

/// Add the user's own rule file and `files` to the built-in rules.
pub fn use_rules(files: &[PathBuf]) -> Result<(), String> {
    let files: Vec<PathBuf> =
        crate::scan::own::user_file().into_iter().chain(files.iter().cloned()).collect();
    let set = crate::scan::own::RuleSet::with(&files)?;
    crate::scan::own::activate(set);
    Ok(())
}

/// Tell the report writer what was asked for.
pub fn configure_reports(path: &Path, min_severity: Option<MinSeverity>, exports: &[ExportFormat]) {
    crate::agent::report::configure(ReportSettings {
        path: Some(path.to_string_lossy().into_owned()),
        min_severity: min_severity.map(Into::into),
        exports: exports.to_vec(),
    });
}

/// A project that has been looked at, before its analysis is opened.
pub struct Project {
    pub options: Options,
    /// What is analyzed, as an absolute path when it exists.
    pub path: PathBuf,
    /// The source folder: `--source`, or else the path.
    pub source_dir: PathBuf,
    /// The language, when atom does not cover it.
    pub language: Option<String>,
    /// The text of the file of [`Options::system_prompt`].
    pub custom_system_prompt: Option<String>,
    pub(crate) recording: crate::session::Recording,
    /// The project as the sandbox and the reports know it. The session keeps it.
    pub(crate) context: Arc<ProjectContext>,
}

impl Project {
    /// Look at what `options` names and record that a run writes into it.
    pub fn open(options: Options) -> Result<Project, StartError> {
        use_rules(&[]).map_err(StartError::Unreadable)?;

        let custom_system_prompt = match &options.system_prompt {
            Some(p) => {
                let content = std::fs::read_to_string(p)
                    .map_err(|e| format!("failed to read system prompt file '{}': {e}", p.display()))?;
                crate::debug_eprintln!(options.config.debug, "Using custom system prompt from: {}", p.display());
                Some(content)
            }
            None => None,
        };

        // Default to the current working directory (as an absolute path) when no path is given.
        let path = match options.path.clone() {
            Some(p) => p,
            None => std::env::current_dir()
                .map_err(|e| format!("could not determine the current directory: {e}"))?,
        };
        // Prefer an absolute path over a relative one like "."; fall back to the raw path if
        // canonicalization fails (e.g. the path does not exist yet).
        let path = path.real_path().unwrap_or(path);
        begin_analysis(options.source.as_deref().map_or(path.as_path(), Path::new))
            .map_err(StartError::Unreadable)?;

        configure_reports(&path, options.min_severity, &options.export);

        let source_dir = options.source.as_ref().map(PathBuf::from).unwrap_or_else(|| path.clone());
        let written_to = options.reports_dir.clone().unwrap_or_else(|| places::reports_of(&path, &source_dir));
        let recording = crate::session::Recording::start(&source_dir, &written_to);
        let language = crate::analysis::language_without_atom(&path, &source_dir);
        if language.is_some() {
            // Without an atom the document names the source directory.
            configure_reports(&source_dir, options.min_severity, &options.export);
        }
        let context = crate::shared::context::current_or_user();
        Ok(Project { options, path, source_dir, language, custom_system_prompt, recording, context })
    }

    /// The atom that is there already, if any. It does not wait and makes nothing.
    pub fn atom(&self) -> Option<PathBuf> {
        current::existing_atom(&self.path, &self.reports_dir())
    }

    fn reports_dir(&self) -> PathBuf {
        self.options.reports_dir.clone().unwrap_or_else(|| places::reports_of(&self.path, &self.source_dir))
    }

    /// Where the analysis of this project is, for comparing it with the code. `atom` is the one that
    /// is open or to be made, for a project without another analyzer.
    pub fn analysis(&self, atom: Option<&Path>) -> Spec {
        Spec::of(
            &self.path,
            self.options.source.as_deref().map(Path::new),
            self.options.reports_dir.as_deref(),
            self.language.as_deref(),
            atom,
            self.options.engine.as_deref(),
        )
    }

    /// For a command that runs to its end: analyze again what is older than the code, or say why
    /// it stays. `--since` of an audit has a rule of its own.
    pub fn bring_up_to_date(&self) {
        let atom = self.language.is_none().then(|| self.atom()).flatten();
        if self.language.as_deref() != Some("binary")
            && let Some(note) = current::bring_up_to_date(&self.analysis(atom.as_deref()))
        {
            eprintln!("{note}");
        }
    }

    /// Open the analysis, or start to make it, for an interactive session.
    pub fn start(self, host: &dyn Host) -> Result<Driver, StartError> {
        self.context.clone().run(|| self.start_here(host))
    }

    fn start_here(self, host: &dyn Host) -> Result<Driver, StartError> {
        if self.language.is_some() {
            without_atom::open(self)
        } else if let Some(atom) = self.atom() {
            atom::with_atom(self, atom)
        } else if crate::analysis::is_package(&self.path) {
            if !self.options.make_atom && !host.confirm(&asking::make_atom_of_package(&self.path)) {
                return Err(asking::DECLINED.into());
            }
            let atom = current::atom_of_package(&self.analysis(None))?;
            atom::with_atom(self, atom)
        } else {
            atom::make_atom(self, host)
        }
    }
}

/// Open a project and give a session that is ready to be driven.
///
/// An atom that is there is opened before this returns. An atom that has to be made, after
/// [`Host::confirm`], and the reports of another analyzer are made by background threads: the
/// session is then [starting](crate::app::InitPhase), and [`Driver::tick`] completes it.
pub fn start(options: Options, host: &dyn Host) -> Result<Driver, StartError> {
    Project::open(options)?.start(host)
}
