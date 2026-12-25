//! Between the core's threads and the window: opening a project on a worker, and waking the
//! window when the core has something.

use crate::state::jobs::panic_words;
use crate::state::{Jobs, Project, State};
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

/// Asks the questions of a start in the window and tells it what happens.
struct Window {
    handle: AppHandle<State>,
    generation: u64,
}

impl Window {
    /// Change the state of this start, unless another one has begun.
    fn tell(&self, change: impl FnOnce(&mut State) + Send + 'static) {
        let generation = self.generation;
        self.handle.update(move |s, _| {
            if s.start.generation == generation {
                change(s);
            }
        });
    }
}

impl Host for Window {
    fn confirm(&self, question: &str) -> bool {
        let (tx, rx) = mpsc::channel();
        let question = question.to_string();
        self.tell(move |s| s.start.ask(question, tx));
        // Closing the window or beginning another start drops the sender, which says no.
        rx.recv().unwrap_or(false)
    }

    fn notice(&self, notice: Notice) {
        self.tell(move |s| match notice {
            Notice::Installing => s.start.step("Install the analysis tools with npm"),
            Notice::Installed => s.start.step("Open the analysis"),
            Notice::Tip(tip) => s.start.tips.push(tip),
        });
    }
}

fn start(options: Options, window: &Window) -> Result<chennai::driver::Driver, String> {
    let project = Looked::open(options).map_err(|e| e.to_string())?;
    let next = if project.language.is_some() || project.atom().is_some() {
        "Open the analysis"
    } else {
        "Prepare the analysis"
    };
    window.tell(move |s| s.start.step(next));
    project.start(window).map_err(|e| e.to_string())
}

/// Open `path` on a worker.
pub fn open(s: &mut State, path: PathBuf) {
    let Some(handle) = s.jobs.handle() else { return };
    // The driver of the project that was open goes with it.
    s.close();
    let generation = s.start.begin(path.clone());
    s.start.step("Look at the project");
    let (args, waker, shell) = (s.args.clone(), s.waker.clone(), s.shell.clone());
    let wanted = path.clone();
    let window = Window { handle, generation };
    let ending = s.ending.take();
    s.jobs.run(
        move || {
            if let Some(ending) = ending {
                ending.join().ok();
            }
            // The settings of the model and the programs depend on what the shell says.
            if let Some(shell) = shell {
                shell.wait();
            }
            let options = args.options(wanted, waker);
            // A fault in the core ends this start and not the window.
            catch_unwind(AssertUnwindSafe(|| start(options, &window)))
                .unwrap_or_else(|panic| Err(format!("chennai-gui stopped while it opened the project: {}", panic_words(&*panic))))
        },
        move |s, started, tx| {
            if s.start.generation != generation {
                return;
            }
            match started {
                Ok(driver) => {
                    let name = path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned());
                    s.opened(Project { driver, name, path }, tx);
                }
                Err(why) => s.start.failed(why),
            }
        },
    );
}
