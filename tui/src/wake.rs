//! How an interface waits for background work without asking for it again and again.
//!
//! A thread that works for the interface calls the [`Waker`] after it has sent what it has, and
//! the interface then calls [`crate::driver::Driver::tick`]. The terminal polls its keys anyway and
//! keeps the default, which does nothing.

use std::sync::Arc;

/// Called from background threads. It should only tell the interface to look, for example by
/// sending on the channel of its event loop, and must not block.
#[derive(Clone)]
pub struct Waker(Arc<dyn Fn() + Send + Sync>);

impl Waker {
    pub fn new(wake: impl Fn() + Send + Sync + 'static) -> Self {
        Waker(Arc::new(wake))
    }

    pub fn wake(&self) {
        (self.0)()
    }

    /// Wake when the returned value is dropped, which also happens when the thread panics. A
    /// sender has to be declared after it, so that it is gone by the time the interface looks.
    pub(crate) fn on_drop(&self) -> WakeOnDrop {
        WakeOnDrop(self.clone())
    }
}

impl Default for Waker {
    fn default() -> Self {
        Waker::new(|| {})
    }
}

pub(crate) struct WakeOnDrop(Waker);

impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        self.0.wake();
    }
}
