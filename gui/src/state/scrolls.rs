//! Where the lists and pages of a project were scrolled to. Elements of the same key are shown
//! for each project, so their places are noted and set again when the project comes back.

use rune::{El, ScrollPos, Tx};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

/// [`Scrolls::watch`] in the chain that builds an element.
pub trait Watched {
    fn watched(self, scrolls: &Scrolls, key: &str) -> Self;
}

impl Watched for El {
    fn watched(self, scrolls: &Scrolls, key: &str) -> El {
        scrolls.watch(self, key)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Scrolls(Arc<Mutex<BTreeMap<String, (f32, f32)>>>);

impl Scrolls {
    /// Note where `el`, which scrolls and has the key `key`, is scrolled to.
    pub fn watch(&self, el: El, key: &str) -> El {
        let (places, key) = (self.0.clone(), key.to_string());
        el.on_scroll_offset(move |at: ScrollPos| {
            let mut places = places.lock().unwrap_or_else(PoisonError::into_inner);
            places.insert(key.clone(), (at.offset[0], at.offset[1]));
        })
    }

    /// The keys that were scrolled.
    pub fn keys(&self) -> Vec<String> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).keys().cloned().collect()
    }

    pub fn get(&self, key: &str) -> Option<(f32, f32)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).get(key).copied()
    }

    /// Scroll `key` to a place that was noted before.
    pub fn put(&self, key: &str, at: (f32, f32), tx: &mut Tx) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).insert(key.to_string(), at);
        tx.scroll_to_instant(key.to_string(), at.0, at.1);
    }

    /// Scroll to the places of this project, and to the start where another one had scrolled.
    pub fn restore(&self, others: Vec<String>, tx: &mut Tx) {
        let places = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for key in others.iter().chain(places.keys()) {
            match places.get(key) {
                Some(&(x, y)) => tx.scroll_to_instant(key.clone(), x, y),
                // A conversation that was never scrolled is at its end.
                None if key == "transcript" => tx.scroll_to_bottom_instant(key.clone()),
                None => tx.scroll_to_instant(key.clone(), 0.0, 0.0),
            }
        }
    }
}
