//! Whose turn it is: how many conversations are answered at once, over all sessions that share a
//! [`Places`]. The others wait in the order in which they were asked.
//!
//! A conversation holds a place for one run of the agent. It never takes a second one, and a run
//! holds a place of the model ([`crate::shared::slots`]) only for one call, so neither limit can
//! keep the other from becoming free.

use crate::wake::Waker;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Conversations that are answered at once where nothing else was said.
pub const CONVERSATIONS_AT_ONCE: usize = 4;

struct Line {
    most: usize,
    held: usize,
    /// Those that wait, by the number of their question, with what wakes their session.
    waiting: BTreeMap<u64, Waker>,
}

#[derive(Clone)]
pub struct Places(Arc<Mutex<Line>>);

impl Default for Places {
    fn default() -> Self {
        Places::new(CONVERSATIONS_AT_ONCE)
    }
}

impl Places {
    pub fn new(most: usize) -> Self {
        Places(Arc::new(Mutex::new(Line { most: most.max(1), held: 0, waiting: BTreeMap::new() })))
    }

    fn line(&self) -> MutexGuard<'_, Line> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Another limit, which holds from now on. Runs that go on are not stopped by a lower one.
    pub fn set_most(&self, most: usize) {
        self.line().most = most.max(1);
        self.wake_waiting();
    }

    /// Stand in the line with the question number `asked`.
    pub(crate) fn enter(&self, asked: u64, waker: Waker) -> Ticket {
        self.line().waiting.insert(asked, waker);
        Ticket { places: self.clone(), asked, held: false }
    }

    fn wake_waiting(&self) {
        // Not under the lock, since a waker may look at the line.
        let waiting: Vec<Waker> = self.line().waiting.values().cloned().collect();
        waiting.iter().for_each(Waker::wake);
    }
}

/// A place in the line, or one of the places. It is given up when this is dropped.
pub(crate) struct Ticket {
    places: Places,
    asked: u64,
    held: bool,
}

impl Ticket {
    /// Take a place if one is free and this one is among those that are first in line for them.
    pub(crate) fn go(&mut self) -> bool {
        if !self.held {
            let mut line = self.places.line();
            let free = line.most.saturating_sub(line.held);
            if line.waiting.keys().take(free).any(|n| *n == self.asked) {
                line.waiting.remove(&self.asked);
                line.held += 1;
                self.held = true;
            }
        }
        self.held
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        {
            let mut line = self.places.line();
            if self.held {
                line.held -= 1;
            } else {
                line.waiting.remove(&self.asked);
            }
        }
        self.places.wake_waiting();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_go_to_those_who_asked_first() {
        let places = Places::new(2);
        let mut tickets: Vec<Ticket> = (1..=4).map(|n| places.enter(n, Waker::default())).collect();
        assert!(!tickets[2].go() && !tickets[3].go());
        assert!(tickets[1].go() && tickets[0].go());
        assert!(!tickets[2].go());
        // One that waits can leave, and the one behind it moves up.
        tickets.remove(2);
        assert!(!tickets[2].go());
        tickets.remove(0);
        assert!(tickets[1].go());
        places.set_most(1);
        let mut late = places.enter(5, Waker::default());
        assert!(!late.go());
    }
}
