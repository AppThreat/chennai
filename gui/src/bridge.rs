//! Between the core's threads and the window: opening a project on a worker, and waking the
//! window when the core has something.

use crate::state::start::Phase;
use crate::state::{Jobs, Project, State};
use chennai::startup::{self, Host, Notice};
use chennai::wake::Waker;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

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

/// Answers the questions of a start. There is no dialog yet, so the answer is no.
struct Unasked;

impl Host for Unasked {
    fn confirm(&self, _question: &str) -> bool {
        false
    }

    fn notice(&self, _notice: Notice) {}
}

/// Open `path` on a worker.
pub fn open(s: &mut State, path: PathBuf) {
    s.start.phase = Phase::Starting;
    let options = s.args.options(path.clone(), s.waker.clone());
    s.jobs.run(
        move || startup::start(options, &Unasked).map_err(|e| e.to_string()),
        move |s, started, tx| match started {
            Ok(driver) => {
                let name = path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned());
                s.opened(Project { driver, name, path }, tx);
            }
            Err(why) => s.start.phase = Phase::Failed(why),
        },
    );
}
