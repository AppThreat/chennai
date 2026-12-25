//! The project that work is done for: its folder, the sandbox mode that it asks for, the sandbox engine
//! found for it, what the sandbox refused and how its reports are written.
//!
//! A command of the command line makes one at its start and enters it. A session of an interface
//! keeps its own (`App::context`) and runs its threads and its commands in it, so that opening
//! another project changes nothing for it. Code that starts programs asks for the context of its
//! thread. It gets there only by [`ProjectContext::enter`], [`ProjectContext::run`],
//! [`ProjectContext::spawn`] or [`crate::shared::run::scoped`]. A thread that was started in another
//! way works on no project: nothing is found on `PATH` for it and no program is started, so that it
//! can never use the sandbox of the wrong project.

use crate::agent::report::ReportSettings;
use crate::shared::programs::RealPath;
use crate::shared::sandbox::{self, Mode, Refusal, SaferExec};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

pub struct ProjectContext {
    /// `None` for work that is about no project, such as listing the tools of the user.
    root: Option<PathBuf>,
    /// The sandbox mode that the settings of the project ask for.
    asked: Option<String>,
    safer: OnceLock<Arc<Result<SaferExec, String>>>,
    refusals: Mutex<BTreeSet<Refusal>>,
    reports: Mutex<ReportSettings>,
}

impl std::fmt::Debug for ProjectContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectContext").field("root", &self.root).field("asked", &self.asked).finish()
    }
}

/// The contexts that are alive, for the folders of which no program is taken.
static OPEN: Mutex<Vec<Weak<ProjectContext>>> = Mutex::new(Vec::new());

thread_local! {
    static CURRENT: RefCell<Option<Arc<ProjectContext>>> = const { RefCell::new(None) };
}

fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ProjectContext {
    fn new(root: Option<PathBuf>, asked: Option<String>) -> Arc<Self> {
        Arc::new(ProjectContext {
            root,
            asked,
            safer: OnceLock::new(),
            refusals: Mutex::default(),
            reports: Mutex::default(),
        })
    }

    /// The context of the project at `path`. An atom or a binary stands for the folder that it is
    /// in, and what lies in `.chen` for the project around that.
    pub fn open(path: &Path) -> Arc<Self> {
        // Without links, as the session command names a project.
        let real = path.real_path().or_else(|_| std::path::absolute(path)).unwrap_or_else(|_| path.to_path_buf());
        let root = crate::session::layout::project_around(&real);
        let asked = sandbox::asked_by(&root);
        let context = ProjectContext::new(Some(root), asked);
        let mut open = held(&OPEN);
        open.retain(|c| c.strong_count() > 0);
        open.push(Arc::downgrade(&context));
        context
    }

    /// A context that is about no project.
    pub fn user() -> Arc<Self> {
        static USER: OnceLock<Arc<ProjectContext>> = OnceLock::new();
        USER.get_or_init(|| ProjectContext::new(None, None)).clone()
    }

    pub fn root(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    /// The mode of the user, or the stricter one that the project asks for.
    pub fn mode(&self) -> Mode {
        sandbox::with_project(sandbox::mode_of_user(), self.asked.as_deref())
    }

    /// The sandbox engine and what it can do, asked once. The error says why it cannot be used.
    pub(crate) fn safer_exec(self: &Arc<Self>) -> Arc<Result<SaferExec, String>> {
        self.safer.get_or_init(|| self.run(|| Arc::new(sandbox::find_safer(self.root())))).clone()
    }

    pub(crate) fn refused(&self, refusal: Refusal) {
        held(&self.refusals).insert(refusal);
    }

    pub(crate) fn refusals(&self) -> Vec<Refusal> {
        held(&self.refusals).iter().cloned().collect()
    }

    pub(crate) fn forget_refusals(&self) {
        held(&self.refusals).clear();
    }

    pub(crate) fn report_settings(&self) -> ReportSettings {
        held(&self.reports).clone()
    }

    pub(crate) fn set_report_settings(&self, settings: ReportSettings) {
        *held(&self.reports) = settings;
    }

    /// Work on this project on this thread from here on.
    pub fn enter(self: &Arc<Self>) {
        CURRENT.set(Some(self.clone()));
    }

    /// Do `work` for this project, and be where the thread was before after it.
    pub fn run<T>(self: &Arc<Self>, work: impl FnOnce() -> T) -> T {
        struct Back(Option<Arc<ProjectContext>>);
        impl Drop for Back {
            fn drop(&mut self) {
                CURRENT.set(self.0.take());
            }
        }
        let _back = Back(CURRENT.replace(Some(self.clone())));
        work()
    }

    /// A thread that works on this project, in the [`Scope`](crate::shared::run::Scope) of the
    /// thread that asks.
    pub fn spawn<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> std::thread::JoinHandle<T> {
        self.run(|| std::thread::spawn(crate::shared::run::scoped(work)))
    }
}

/// The context of this thread.
pub fn current() -> Option<Arc<ProjectContext>> {
    let entered = CURRENT.with_borrow(Clone::clone);
    // The threads of the tests have a name and enter nothing. Those that the code starts have none,
    // so one that was started without its context still fails a test.
    #[cfg(test)]
    let entered = entered.or_else(|| std::thread::current().name().map(|_| ProjectContext::user()));
    entered
}

/// The context of this thread, or else the one that is about no project, for a structure that is
/// made to keep one.
pub(crate) fn current_or_user() -> Arc<ProjectContext> {
    current().unwrap_or_else(ProjectContext::user)
}

/// The folders of all projects that are open. A program that lies in one of them was put there by
/// that project and is taken for no other either.
pub(crate) fn open_roots() -> Vec<PathBuf> {
    held(&OPEN).iter().filter_map(Weak::upgrade).filter_map(|c| c.root.clone()).collect()
}
