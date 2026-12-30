//! Where the lists and pages of a project were scrolled to. Elements of the same key are shown
//! for each project, so their places are noted and set again when the project comes back.

use rune::{El, ScrollPos, Tx};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// How far the content of a scrolling area fades where more of it is hidden.
const FADE: f32 = 18.0;

/// [`Scrolls::watch`] in the chain that builds an element.
pub trait Watched {
    fn watched(self, scrolls: &Scrolls, key: &str) -> Self;
    /// [`Scrolls::fade`] in the chain, for an area whose place is not kept.
    fn faded(self, scrolls: &Scrolls) -> Self;
}

impl Watched for El {
    fn watched(self, scrolls: &Scrolls, key: &str) -> El {
        scrolls.watch(self, key)
    }

    fn faded(self, scrolls: &Scrolls) -> El {
        scrolls.fade(self)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Scrolls {
    places: Arc<Mutex<BTreeMap<String, (f32, f32)>>>,
    /// Set while the edges do not fade, as the system asks for less motion or transparency.
    plain: Arc<AtomicBool>,
}

impl Scrolls {
    /// Note where `el`, which scrolls and has the key `key`, is scrolled to.
    pub fn watch(&self, el: El, key: &str) -> El {
        let (places, key) = (self.places.clone(), key.to_string());
        self.fade(el).on_scroll_offset(move |at: ScrollPos| {
            let mut places = places.lock().unwrap_or_else(PoisonError::into_inner);
            places.insert(key.clone(), (at.offset[0], at.offset[1]));
        })
    }

    /// Fade the edges of `el`, which scrolls, where content goes on beyond them. A row that is
    /// scrolled to stops clear of the faded part.
    pub fn fade(&self, el: El) -> El {
        match self.plain.load(Ordering::Relaxed) {
            true => el,
            false => el.scroll_edge_fade(FADE).scroll_margin(FADE),
        }
    }

    pub fn set_fading(&self, on: bool) {
        self.plain.store(!on, Ordering::Relaxed);
    }

    /// The keys that were scrolled.
    pub fn keys(&self) -> Vec<String> {
        self.places.lock().unwrap_or_else(PoisonError::into_inner).keys().cloned().collect()
    }

    pub fn get(&self, key: &str) -> Option<(f32, f32)> {
        self.places.lock().unwrap_or_else(PoisonError::into_inner).get(key).copied()
    }

    /// Scroll `key` to a place that was noted before.
    pub fn put(&self, key: &str, at: (f32, f32), tx: &mut Tx) {
        self.places.lock().unwrap_or_else(PoisonError::into_inner).insert(key.to_string(), at);
        tx.scroll_to_instant(key.to_string(), at.0, at.1);
    }

    /// Scroll to the places of this project, and to the start where another one had scrolled.
    pub fn restore(&self, others: Vec<String>, tx: &mut Tx) {
        let places = self.places.lock().unwrap_or_else(PoisonError::into_inner);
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
