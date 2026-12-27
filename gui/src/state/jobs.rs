//! Work off the UI thread. A job runs on a thread of its own and hands its answer back to the
//! state on the UI thread, which draws again.

use super::State;
use chennai::hub::SessionId;
use rune::{AppHandle, Tx};
use std::any::Any;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};

/// What a panic said.
pub fn panic_words(panic: &(dyn Any + Send)) -> &str {
    panic.downcast_ref::<&str>().copied().or_else(|| panic.downcast_ref::<String>().map(String::as_str)).unwrap_or("no reason was given")
}

#[derive(Default)]
struct Shared {
    handle: OnceLock<AppHandle<State>>,
    /// The session on screen, so that a job knows which project it was started for.
    project: AtomicU32,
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

    /// The project on screen is `id` from here on, or none with zero. Jobs are stamped with it.
    pub fn set_project(&self, id: SessionId) {
        self.0.project.store(id, Ordering::SeqCst);
    }

    fn project(&self) -> SessionId {
        self.0.project.load(Ordering::SeqCst)
    }

    /// Run `work` on a thread, then `then` with its answer on the UI thread, with the project
    /// that it was started for in place of the one on screen. An answer for a project that was
    /// closed meanwhile is dropped. A job that answers late has to check that its question is
    /// still the one that is asked.
    pub fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
        then: impl FnOnce(&mut State, T, &mut Tx) + Send + 'static,
    ) {
        self.run_for(self.project(), work, then);
    }

    /// [`Jobs::run`] for what is of the window and of no project.
    pub fn run_for_window<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
        then: impl FnOnce(&mut State, T, &mut Tx) + Send + 'static,
    ) {
        self.run_for(0, work, then);
    }

    fn run_for<T: Send + 'static>(
        &self,
        asked: SessionId,
        work: impl FnOnce() -> T + Send + 'static,
        then: impl FnOnce(&mut State, T, &mut Tx) + Send + 'static,
    ) {
        let Some(handle) = self.handle() else { return };
        let job = chennai::shared::run::scoped(move || {
            let answer = std::panic::catch_unwind(AssertUnwindSafe(work));
            handle.update(move |s, tx| {
                let answered = move |s: &mut State| match answer {
                    Ok(answer) => then(s, answer, tx),
                    Err(panic) => {
                        let why = format!("a part of chennai-gui stopped unexpectedly: {}", panic_words(&*panic));
                        s.toast(why, tx);
                    }
                };
                match asked {
                    0 => answered(s),
                    id => drop(s.at_desk(id, answered)),
                }
            });
        });
        let spawned = std::thread::Builder::new().name("chennai-job".into()).spawn(job);
        if let Err(e) = spawned {
            eprintln!("chennai-gui: no thread could be started: {e}");
        }
    }
}
