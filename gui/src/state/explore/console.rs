//! The command line of Explore: what it completes, what it recalls and what runs.

use super::super::State;
use chennai::app::App;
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
    words.extend(["findings", "reachables", "bom", "help", ":memory", ":session", "/clear"].map(String::from));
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

    /// Ask the core what can follow, which for an atom asks the engine.
    pub fn complete_line(&mut self, tx: &mut Tx) {
        let Some(project) = &mut self.project else { return };
        let app = &mut project.driver.app;
        app.repl.set_text(&self.explore.line.text);
        app.request_completions();
        let said = app.status.clone();
        let found = app.repl.completion.take();
        app.repl.clear();
        match found {
            Some(found) => {
                self.explore.suggestions =
                    Some(Suggestions { items: found.items.into_iter().take(40).collect(), at: 0, start: found.start });
                tx.scroll_to_instant("explore-suggestions", 0.0, 0.0);
            }
            None => self.toast(said, tx),
        }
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
        let Some(project) = &mut self.project else { return };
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
        if let Some(project) = &mut self.project {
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
