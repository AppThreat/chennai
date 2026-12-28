//! A round of triage in the window: the undecided findings of the list, one at a time. The round
//! itself is the core's ([`chennai::findings::Round`]); this drives it from keys and buttons.

use super::State;
use chennai::app::App;
use rune::Tx;

impl State {
    /// Whether the project on screen has a round of triage going.
    pub fn in_triage(&self) -> bool {
        self.app().is_some_and(|a| a.round.is_some())
    }

    /// Go through the undecided findings of the list, starting at the chosen one.
    pub fn start_triage(&mut self, tx: &mut Tx) {
        self.command(tx, App::start_triage);
    }

    /// Do a step of the round.
    pub fn triage(&mut self, tx: &mut Tx, step: impl FnOnce(&mut App)) {
        self.command(tx, |app| {
            // What was run in Explore meanwhile has the screen of the core.
            if !app.showing_findings() {
                app.show_findings();
            }
            app.triage_return();
            step(app);
        });
        self.findings.doc.center(tx);
    }

    /// Scroll what is said about the finding of the round by `pages`.
    pub fn scroll_triage_words(&mut self, pages: i32, tx: &mut Tx) {
        let Some(id) = self.app().and_then(|a| a.round.as_ref()?.current()) else { return };
        tx.scroll_page(words_key(id), pages);
    }

    pub fn toggle_triage_words(&mut self) {
        if let Some(app) = self.app_mut() {
            app.toggle_triage_words();
        }
    }
}

/// The key of the box with the words, one for each finding, so that each starts at its top.
pub fn words_key(id: &str) -> String {
    format!("triage-words-{id}")
}
