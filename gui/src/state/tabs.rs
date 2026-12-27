//! Several conversations, results and files beside each other in a project. The tab on screen
//! lives in the fields of its section, as the project on screen does in [`State`], and the
//! others wait with what they had.

use super::{Section, State};
use rune::Tx;
use rune_kit::shell::TabDragState;

/// One tab. `kept` is what it had when it was left, and nothing for the one on screen.
#[derive(Default)]
pub struct Tab<K> {
    pub id: u64,
    pub kept: K,
}

/// The tabs of a section, of which there is always one.
pub struct Tabs<K> {
    pub list: Vec<Tab<K>>,
    /// The one on screen.
    pub at: usize,
    last: u64,
    pub drag: TabDragState,
}

impl<K: Default> Default for Tabs<K> {
    fn default() -> Self {
        Tabs { list: vec![Tab { id: 1, kept: K::default() }], at: 0, last: 1, drag: TabDragState::new() }
    }
}

impl<K: Default> Tabs<K> {
    /// The number of the tab on screen.
    pub fn current(&self) -> u64 {
        self.list[self.at].id
    }

    pub fn index_of(&self, id: u64) -> Option<usize> {
        self.list.iter().position(|t| t.id == id)
    }

    /// What the tabs that are not on screen have.
    pub fn waiting_mut(&mut self) -> impl Iterator<Item = &mut K> {
        let at = self.at;
        self.list.iter_mut().enumerate().filter(move |(i, _)| *i != at).map(|(_, t)| &mut t.kept)
    }
}

/// A section that has tabs.
pub trait Tabbed {
    type Kept: Default;

    fn tabs(&self) -> &Tabs<Self::Kept>;

    fn tabs_mut(&mut self) -> &mut Tabs<Self::Kept>;

    /// Change places between what the section shows and `kept`.
    fn trade(&mut self, kept: &mut Self::Kept);

    fn swap_at(&mut self, at: usize) {
        let mut kept = std::mem::take(&mut self.tabs_mut().list[at].kept);
        self.trade(&mut kept);
        self.tabs_mut().list[at].kept = kept;
    }

    /// Put the tab at `at` on screen. Returns whether another one was there.
    fn select(&mut self, at: usize) -> bool {
        let from = self.tabs().at;
        if at == from || at >= self.tabs().list.len() {
            return false;
        }
        self.swap_at(from);
        self.tabs_mut().at = at;
        self.swap_at(at);
        true
    }

    /// Add an empty tab at the end and show it.
    fn add_tab(&mut self) {
        let tabs = self.tabs_mut();
        tabs.last += 1;
        tabs.list.push(Tab { id: tabs.last, kept: Default::default() });
        let at = tabs.list.len() - 1;
        self.select(at);
    }

    /// Take the tab at `at` away, and give back what it had. The only tab is emptied instead.
    fn remove_tab(&mut self, at: usize) -> Option<Self::Kept> {
        let count = self.tabs().list.len();
        if at >= count {
            return None;
        }
        if count == 1 {
            let mut kept = Self::Kept::default();
            self.trade(&mut kept);
            let tabs = self.tabs_mut();
            tabs.last += 1;
            tabs.list[0].id = tabs.last;
            return Some(kept);
        }
        if at == self.tabs().at {
            self.select(if at + 1 < count { at + 1 } else { at - 1 });
        }
        let tabs = self.tabs_mut();
        let gone = tabs.list.remove(at);
        if tabs.at > at {
            tabs.at -= 1;
        }
        Some(gone.kept)
    }

    /// Put the tab at `from` at `to`.
    fn move_tab(&mut self, from: usize, to: usize) {
        let tabs = self.tabs_mut();
        if from >= tabs.list.len() {
            return;
        }
        let shown = tabs.current();
        let moved = tabs.list.remove(from);
        tabs.list.insert(to.min(tabs.list.len()), moved);
        tabs.at = tabs.index_of(shown).unwrap_or(0);
    }
}

/// Where the elements of a tab were scrolled to when it was left, by their keys.
pub type Places = Vec<(String, (f32, f32))>;

impl State {
    /// Whether the section on screen has tabs that can be worked with.
    pub fn has_tabs(&self) -> bool {
        match self.section {
            Section::Agent => self.app().is_some_and(|a| a.agent_enabled),
            Section::Explore | Section::Files => true,
            _ => false,
        }
    }

    pub fn tab_count(&self) -> usize {
        match self.section {
            Section::Agent => self.agent.tabs.list.len(),
            Section::Explore => self.explore.tabs.list.len(),
            Section::Files => self.files.tabs.list.len(),
            _ => 0,
        }
    }

    pub fn tab_at(&self) -> usize {
        match self.section {
            Section::Explore => self.explore.tabs.at,
            Section::Files => self.files.tabs.at,
            _ => self.agent.tabs.at,
        }
    }

    /// The place of the tab with the number `id` in the strip on screen.
    pub fn tab_index(&self, id: &str) -> Option<usize> {
        let id = id.parse().ok()?;
        match self.section {
            Section::Agent => self.agent.tabs.index_of(id),
            Section::Explore => self.explore.tabs.index_of(id),
            Section::Files => self.files.tabs.index_of(id),
            _ => None,
        }
    }

    pub fn tab_drag(&mut self) -> &mut TabDragState {
        match self.section {
            Section::Explore => &mut self.explore.tabs.drag,
            Section::Files => &mut self.files.tabs.drag,
            _ => &mut self.agent.tabs.drag,
        }
    }

    /// The elements of the section on screen that scroll with its tab. Those of the first kind
    /// have the same key in every tab.
    fn place_keys(&self) -> (&'static [&'static str], Vec<String>) {
        match self.section {
            Section::Agent => (&["transcript"], Vec::new()),
            Section::Explore => (&["explore-flows", "explore-steps", crate::views::explore::CODE], self.explore.table_key()),
            Section::Files => (&[crate::state::files::CODE, "here"], Vec::new()),
            _ => (&[], Vec::new()),
        }
    }

    /// Note where the tab on screen is scrolled to, before it is left.
    fn keep_places(&mut self) {
        let (shared, own) = self.place_keys();
        let keys = shared.iter().map(|k| k.to_string()).chain(own);
        let places: Places = keys.filter_map(|k| self.scrolls.get(&k).map(|at| (k, at))).collect();
        match self.section {
            Section::Agent => self.agent.meta.places = places,
            Section::Explore => self.explore.places = places,
            Section::Files => self.files.places = places,
            _ => {}
        }
    }

    /// Scroll the strip to the tab on screen.
    pub(crate) fn reveal_tab(&self, tx: &mut Tx) {
        let (strip, id) = match self.section {
            Section::Explore => ("tabs-results", self.explore.tabs.current()),
            Section::Files => ("tabs-files", self.files.tabs.current()),
            _ => ("tabs-conversations", self.agent.tabs.current()),
        };
        tx.scroll_into_view_in(format!("{strip}-scroll"), format!("t-{id}"));
    }

    /// Do what a tab that has just come on screen needs.
    fn tab_shown(&mut self, tx: &mut Tx) {
        self.reveal_tab(tx);
        match self.section {
            Section::Agent => self.agent_tab_shown(tx),
            Section::Explore => self.explore_tab_shown(tx),
            Section::Files => self.files_tab_shown(tx),
            _ => return,
        }
        let places = match self.section {
            Section::Agent => self.agent.meta.places.clone(),
            Section::Explore => self.explore.places.clone(),
            _ => self.files.places.clone(),
        };
        let (shared, own) = self.place_keys();
        for key in shared {
            // A conversation that is followed stays at its end.
            if *key == "transcript" && !self.agent.away {
                tx.scroll_to_bottom_instant(*key);
                continue;
            }
            let at = places.iter().find(|p| p.0 == *key).map_or((0.0, 0.0), |p| p.1);
            self.scrolls.put(key, at, tx);
        }
        for key in own {
            if let Some((_, at)) = places.iter().find(|p| p.0 == key) {
                self.scrolls.put(&key, *at, tx);
            }
        }
    }

    pub fn select_tab(&mut self, at: usize, tx: &mut Tx) {
        if !self.has_tabs() || at >= self.tab_count() || at == self.tab_at() {
            return;
        }
        if self.section == Section::Agent {
            self.finish_rename();
        }
        self.keep_places();
        match self.section {
            Section::Agent => self.agent.select(at),
            Section::Explore => self.explore.select(at),
            Section::Files => self.files.select(at),
            _ => false,
        };
        self.tab_shown(tx);
    }

    /// The tab after or before the one on screen, around the ends.
    pub fn step_tab(&mut self, by: isize, tx: &mut Tx) {
        let count = self.tab_count() as isize;
        if count > 1 {
            let at = (self.tab_at() as isize + by).rem_euclid(count);
            self.select_tab(at as usize, tx);
        }
    }

    pub fn new_tab(&mut self, tx: &mut Tx) {
        if !self.has_tabs() {
            return;
        }
        self.keep_places();
        match self.section {
            Section::Agent => return self.new_conversation(tx),
            Section::Explore => self.explore.add_tab(),
            Section::Files => self.files.add_tab(),
            _ => return,
        }
        self.tab_shown(tx);
    }

    /// Whether there is a tab that closing would change: more than one, or one with something in
    /// it.
    pub fn can_close_tab(&self) -> bool {
        if !self.has_tabs() {
            return false;
        }
        self.tab_count() > 1
            || match self.section {
                Section::Agent => !self.agent.is_fresh(),
                Section::Explore => !self.explore.results.is_empty() || !self.explore.line.text.is_empty(),
                Section::Files => self.files.file.is_some(),
                _ => false,
            }
    }

    pub fn close_tab(&mut self, at: usize, tx: &mut Tx) {
        if !self.has_tabs() || at >= self.tab_count() {
            return;
        }
        match self.section {
            Section::Agent => self.close_conversation(at, tx),
            Section::Explore | Section::Files => {
                let shown = at == self.tab_at();
                if shown {
                    self.keep_places();
                }
                if self.section == Section::Explore {
                    self.explore.remove_tab(at);
                } else {
                    self.files.remove_tab(at);
                }
                if shown {
                    self.tab_shown(tx);
                }
            }
            _ => {}
        }
    }

    /// Close the tab on screen, or, when there is none to close, do what the chord of closing
    /// does without tabs, which only macOS has: it closes the window. Returns whether the chord
    /// was used.
    pub fn close_tab_or_window(&mut self, tx: &mut Tx) -> bool {
        if self.ready() && self.can_close_tab() {
            self.close_tab(self.tab_at(), tx);
            true
        } else if cfg!(target_os = "macos") {
            tx.close_window();
            true
        } else {
            false
        }
    }

    pub fn reorder_tab(&mut self, id: &str, to: usize) {
        let Some(from) = self.tab_index(id) else { return };
        match self.section {
            Section::Agent => self.agent.move_tab(from, to),
            Section::Explore => self.explore.move_tab(from, to),
            Section::Files => self.files.move_tab(from, to),
            _ => {}
        }
    }
}
