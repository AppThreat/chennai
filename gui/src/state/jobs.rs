//! Work off the UI thread. A job runs on a thread of its own and hands its answer back to the
//! state on the UI thread, which draws again.

use super::State;
use rune::{AppHandle, Tx};
use std::any::Any;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

/// What a panic said.
pub fn panic_words(panic: &(dyn Any + Send)) -> &str {
    panic.downcast_ref::<&str>().copied().or_else(|| panic.downcast_ref::<String>().map(String::as_str)).unwrap_or("no reason was given")
}

#[derive(Default)]
struct Shared {
    handle: OnceLock<AppHandle<State>>,
    /// Counts the projects, so that a job knows which one it was started for.
    project: AtomicU64,
}

/// Starts jobs. Clones share the handle of the one app.
#[derive(Clone, Default)]
pub struct Jobs(Arc<Shared>);

impl Jobs {
    /// Give the jobs the app that their answers go to.
    pub fn connect(&self, handle: AppHandle<State>) {
        // There is one app, so a second handle is the same one.
        let _ = self.0.handle.set(handle);
    }

    pub fn handle(&self) -> Option<AppHandle<State>> {
        self.0.handle.get().cloned()
    }

    /// The open project is another one from here on, so the jobs that run are not answered.
    pub fn next_project(&self) {
        self.0.project.fetch_add(1, Ordering::SeqCst);
    }

    fn project(&self) -> u64 {
        self.0.project.load(Ordering::SeqCst)
    }

    /// Run `work` on a thread, then `then` with its answer on the UI thread. An answer that comes
    /// after another project was opened, or this one closed, is dropped here. A job that answers
    /// late within a project has to check that its question is still the one that is asked.
    pub fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
        then: impl FnOnce(&mut State, T, &mut Tx) + Send + 'static,
    ) {
        let Some(handle) = self.handle() else { return };
        let (jobs, asked) = (self.clone(), self.project());
        let job = chennai::shared::run::scoped(move || {
            let answer = std::panic::catch_unwind(AssertUnwindSafe(work));
            handle.update(move |s, tx| {
                if jobs.project() != asked {
                    return;
                }
                match answer {
                    Ok(answer) => then(s, answer, tx),
                    Err(panic) => {
                        let why = format!("a part of chennai-gui stopped unexpectedly: {}", panic_words(&*panic));
                        s.toast(why, tx);
                    }
                }
            });
        });
        let spawned = std::thread::Builder::new().name("chennai-job".into()).spawn(job);
        if let Err(e) = spawned {
            eprintln!("chennai-gui: no thread could be started: {e}");
        }
    }
}
