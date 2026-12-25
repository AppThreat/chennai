//! Work off the UI thread. A job runs on a thread of its own and hands its answer back to the
//! state on the UI thread, which draws again.

use super::State;
use rune::{AppHandle, Tx};
use std::any::Any;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, OnceLock};

/// What a panic said.
pub fn panic_words(panic: &(dyn Any + Send)) -> &str {
    panic.downcast_ref::<&str>().copied().or_else(|| panic.downcast_ref::<String>().map(String::as_str)).unwrap_or("no reason was given")
}

/// Starts jobs. Clones share the handle of the one app.
#[derive(Clone, Default)]
pub struct Jobs(Arc<OnceLock<AppHandle<State>>>);

impl Jobs {
    /// Give the jobs the app that their answers go to.
    pub fn connect(&self, handle: AppHandle<State>) {
        // There is one app, so a second handle is the same one.
        let _ = self.0.set(handle);
    }

    pub fn handle(&self) -> Option<AppHandle<State>> {
        self.0.get().cloned()
    }

    /// Run `work` on a thread, then `then` with its answer on the UI thread. A job that answers
    /// late has to check that its question is still the one that is asked.
    pub fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
        then: impl FnOnce(&mut State, T, &mut Tx) + Send + 'static,
    ) {
        let Some(handle) = self.handle() else { return };
        let job = chennai::shared::run::scoped(move || {
            match std::panic::catch_unwind(AssertUnwindSafe(work)) {
                Ok(answer) => handle.update(move |s, tx| then(s, answer, tx)),
                Err(panic) => {
                    let why = format!("a part of chennai-gui stopped unexpectedly: {}", panic_words(&*panic));
                    handle.update(move |s, tx| s.toast(why, tx));
                }
            }
        });
        let spawned = std::thread::Builder::new().name("chennai-job".into()).spawn(job);
        if let Err(e) = spawned {
            eprintln!("chennai-gui: no thread could be started: {e}");
        }
    }
}
