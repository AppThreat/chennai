//! The command line of Explore: what it completes, what it recalls and what runs.

use super::super::State;
use chennai::app::{App, Completing, completion_words};
use chennai::commands::COMMANDS;
use chennai::views::View;
use rune::{TextEdit, Tx};

/// What can be put in the place of the end of the line.
#[derive(Debug, Clone)]
pub struct Suggestions {
    pub items: Vec<String>,
    pub at: usize,
    /// The first character that an item takes the place of.
    pub start: usize,
}

/// The words that the command line takes by themselves, those of an atom only for an atom.
fn words(app: &App) -> Vec<String> {
    let mut words: Vec<String> = View::ALL.iter().skip(1).map(|v| v.command().to_string()).collect();
    words.extend(["findings", "reachables", "bom", "bom tree", "help", ":memory", ":session", "/clear"].map(String::from));
    if app.engine.is_some() {
        words.extend(COMMANDS.iter().map(|c| c.repl.to_string()));
    }
    words.sort();
    words.dedup();
    words
}

fn edit(text: &str) -> TextEdit {
    let mut edit = TextEdit::new(text);
    edit.focused = true;
    edit
}

impl State {
    /// The line was typed into.
    pub fn line_changed(&mut self) {
        let text = self.explore.line.text.clone();
        let Some(app) = self.app() else { return };
        let typed = text.trim_start();
        let items: Vec<String> = match typed.is_empty() || typed.starts_with(':') {
            true => Vec::new(),
            false => words(app).into_iter().filter(|w| w.starts_with(typed) && w != typed).take(8).collect(),
        };
        let start = text.chars().count() - typed.chars().count();
        self.explore.suggestions = (!items.is_empty()).then_some(Suggestions { items, at: 0, start });
    }

    /// Ask the core what can follow. For an atom the engine is asked, beside the window, and its
    /// answer is dropped when the line has changed meanwhile.
    pub fn complete_line(&mut self, tx: &mut Tx) {
        let Some(app) = self.app() else { return };
        let line = self.explore.line.text.clone();
        match app.completing(&line, line.chars().count()) {
            Err(why) => self.toast(why, tx),
            Ok((start, Completing::Known(items))) => self.suggest(start, items, tx),
            Ok((start, Completing::Ask(question))) => self.jobs.run(
                move || question.ask(),
                move |s, answer, tx| match answer {
                    _ if s.explore.line.text != line => {}
                    Ok(items) => s.suggest(start, items, tx),
                    Err(why) => s.toast(why, tx),
                },
            ),
        }
    }

    fn suggest(&mut self, start: usize, items: Vec<String>, tx: &mut Tx) {
        if items.is_empty() {
            self.toast(completion_words(0), tx);
            return;
        }
        let items = items.into_iter().take(40).collect();
        self.explore.suggestions = Some(Suggestions { items, at: 0, start });
        tx.scroll_to_instant("explore-suggestions", 0.0, 0.0);
    }

    pub fn accept_suggestion(&mut self, at: usize) {
        let Some(open) = self.explore.suggestions.take() else { return };
        let Some(item) = open.items.get(at) else { return };
        let front: String = self.explore.line.text.chars().take(open.start).collect();
        self.explore.line = edit(&format!("{front}{item}"));
    }

    pub fn pick_suggestion(&mut self, at: usize, tx: &mut Tx) {
        if let Some(open) = &mut self.explore.suggestions {
            open.at = at;
            tx.scroll_into_view_in("explore-suggestions", format!("suggestion-{at}"));
        }
    }

    /// Bring back a line that was run, the one before with `back`.
    pub fn recall_line(&mut self, back: bool) {
        let Some(project) = self.hub.project(self.shown) else { return };
        let repl = &mut project.driver.app.repl;
        match back {
            true => repl.recall_prev(),
            false => repl.recall_next(),
        }
        let text = repl.text();
        self.explore.line = edit(&text);
        self.explore.suggestions = None;
    }

    /// Run what is typed, as the console of the terminal does.
    pub fn submit_line(&mut self, tx: &mut Tx) {
        let line = self.explore.line.text.trim().to_string();
        if line.is_empty() {
            return;
        }
        self.explore.suggestions = None;
        self.explore.line = edit("");
        if let Some(project) = self.hub.project(self.shown) {
            project.driver.app.repl.clear();
        }
        self.explore_command(tx, |app| app.execute(&line));
    }

    /// Open one of the views that every analysis has.
    pub fn quick_view(&mut self, view: View, tx: &mut Tx) {
        self.explore.suggestions = None;
        self.explore_command(tx, |app| app.show_view(view));
    }
}
