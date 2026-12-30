//! Between the core's threads and the window: opening a project in the hub, and waking the
//! window when the core has something.

use crate::state::jobs::panic_words;
use crate::state::{Jobs, State, projects};
use chennai::driver::Driver;
use chennai::hub::{SessionId, State as Session};
use chennai::startup::{Host, Notice, Options, Project as Looked};
use chennai::wake::Waker;
use rune::AppHandle;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};

/// A waker that asks the window to drive the session. Wakes that come before it has done so are
/// merged, so a burst costs one update.
pub fn waker(jobs: Jobs) -> Waker {
    let waiting = Arc::new(AtomicBool::new(false));
    Waker::new(move || {
        let Some(handle) = jobs.handle() else { return };
        if !waiting.swap(true, Ordering::SeqCst) {
            let waiting = waiting.clone();
            handle.update(move |s: &mut State, tx| {
                waiting.store(false, Ordering::SeqCst);
                s.tick(tx);
            });
        }
    })
}

/// Tells the window what a start does. Its questions go to the hub, which keeps each at its
/// project.
struct Window<'a> {
    handle: AppHandle<State>,
    session: SessionId,
    asks: &'a dyn Host,
}

impl Window<'_> {
    /// Change what is shown of this start, unless its project was closed.
    fn tell(&self, change: impl FnOnce(&mut State) + Send + 'static) {
        let session = self.session;
        self.handle.update(move |s, _| {
            s.at_desk(session, change);
        });
    }
}

impl Host for Window<'_> {
    fn confirm(&self, question: &str) -> bool {
        self.asks.confirm(question)
    }

    fn notice(&self, notice: Notice) {
        self.tell(move |s| match notice {
            Notice::Installing => s.start.step("Install the analysis tools with npm"),
            Notice::Installed => s.start.step("Open the analysis"),
            Notice::Tip(tip) => s.start.tips.push(tip),
        });
    }
}

fn start(options: Options, window: &Window) -> Result<Driver, String> {
    let project = Looked::open(options).map_err(|e| e.to_string())?;
    let next = if project.language.is_some() || project.atom().is_some() {
        "Open the analysis"
    } else {
        "Prepare the analysis"
    };
    window.tell(move |s| s.start.step(next));
    project.start(window).map_err(|e| e.to_string())
}

/// Open the projects of the last time, and show the first of them.
pub fn open_all(s: &mut State, paths: Vec<PathBuf>) {
    let Some(handle) = s.jobs.handle() else { return };
    let first = s.hub.sessions().len();
    for path in paths {
        open(s, path);
    }
    handle.update(move |s, tx| {
        if first < s.hub.sessions().len() {
            s.switch_project(first, tx);
        }
    });
}

/// The most projects that one drop on the icon opens.
const GIVEN: usize = 16;

/// Open what the system handed to the window. It comes from outside, so only what is there is
/// taken, and not without end.
pub fn open_given(s: &mut State, paths: &[PathBuf]) {
    let there: Vec<PathBuf> = paths.iter().filter(|p| p.is_absolute() && p.exists()).take(GIVEN).cloned().collect();
    if !there.is_empty() {
        open_all(s, there);
    }
}

/// Open `path` beside the projects that are open, or show it when it is one of them.
pub fn open(s: &mut State, path: PathBuf) {
    open_with(s, path, false);
}

/// Open `path`, and make its atom without asking when it has none.
pub fn open_and_analyze(s: &mut State, path: PathBuf) {
    open_with(s, path, true);
}

fn open_with(s: &mut State, path: PathBuf, make_atom: bool) {
    let Some(handle) = s.jobs.handle() else { return };
    let path = crate::args::absolute(&path);
    if let Some(at) = s.session_of(&path) {
        let failed = matches!(s.hub.sessions()[at].state, Session::Failed(_));
        let id = s.hub.sessions()[at].id;
        // One whose start failed is opened afresh.
        if !failed {
            s.hub.switch_to(at);
            handle.update(|s, tx| s.show_current(tx));
            return;
        }
        s.end_project(id);
    }
    let (args, shell) = (s.args.clone(), s.shell.clone());
    let wanted = path.clone();
    let ending = s.ending.take();
    let (named, session) = mpsc::channel();
    let answers = handle.clone();
    let id = s.hub.open_with(&path, move |waker, asks| {
        let session = session.recv().map_err(|_| "the window is gone".to_string())?;
        if let Some(ending) = ending {
            ending.join().ok();
        }
        // The settings of the model and the programs depend on what the shell says.
        if let Some(shell) = shell {
            shell.wait();
        }
        let template = projects::template(&args);
        let chennai = projects::find_chennai();
        answers.update(move |s, _| {
            s.hub.set_template(template);
            if let Some(chennai) = chennai {
                s.hub.set_program(chennai);
            }
        });
        let options = Options { make_atom, ..args.options(wanted, waker) };
        let window = Window { handle: answers, session, asks };
        // A fault in the core ends this start and not the window.
        catch_unwind(AssertUnwindSafe(|| start(options, &window)))
            .unwrap_or_else(|panic| Err(format!("chennai-gui stopped while it opened the project: {}", panic_words(&*panic))))
    });
    named.send(id).ok();
    if let Some(at) = s.hub.index_of(id) {
        s.hub.switch_to(at);
    }
    let keys = s.scrolls.keys();
    s.bring(Some(id));
    s.start.begin(path);
    s.start.step("Look at the project");
    let scrolls = s.scrolls.clone();
    handle.update(move |s, tx| {
        scrolls.restore(keys, tx);
        s.tick(tx);
    });
}
