//! The store that the settings of the user choose for the facts about a project.
//!
//! With `memory_store = "files"`, the default, it is [`FactStore`] and nothing here has an effect.

use super::notes::NoteStore;
use super::show;
use crate::agent::markdown::visible;
use crate::agent::memory::FactStore;
use crate::config::{Config, MemoryStore};
use std::path::Path;

pub enum Store {
    Files(FactStore),
    Notes(Box<NoteStore>),
}

/// The store of a project, and why it is not the one that was chosen, for the user to read. The words
/// can hold what the project chose, such as a path, so a model does not get them.
pub struct Opened {
    pub store: Store,
    pub notice: Option<String>,
}

/// Open the store of the project at `source_root`. The files take the place of git notes that cannot
/// be used. `None` without a project, or when no folder can be made for the files.
pub fn open(source_root: Option<&str>) -> Option<Opened> {
    let root = Path::new(source_root?);
    let (chosen, problem) = Config::memory_store();
    let notice = match chosen {
        MemoryStore::Files => problem,
        MemoryStore::GitNotes => match NoteStore::open(root) {
            Ok(store) => return Some(Opened { store: Store::Notes(Box::new(store)), notice: None }),
            Err(why) => Some(format!("the facts about this project are kept in files and not in git notes: {}", visible(&why))),
        },
    };
    Some(Opened { store: Store::Files(FactStore::open(source_root)?), notice })
}

/// The list of facts for a system prompt.
pub fn index(source_root: Option<&str>) -> Option<String> {
    Some(match open(source_root)?.store {
        Store::Files(files) => files.index_markdown(),
        // Why it cannot be read is said by `notices`, and not to the model.
        Store::Notes(notes) => show::index(&notes).unwrap_or_else(|_| "none yet".into()),
    })
}

/// What the user has to know about the store before an agent works with it. Nothing is started for the
/// store of files.
pub fn notices(source_root: Option<&str>) -> Vec<String> {
    let (chosen, problem) = Config::memory_store();
    if chosen == MemoryStore::Files {
        return problem.into_iter().collect();
    }
    match open(source_root) {
        Some(Opened { store: Store::Notes(notes), .. }) => of_notes(&notes),
        Some(opened) => opened.notice.into_iter().collect(),
        None => Vec::new(),
    }
}

/// What the user has to know about the facts in git notes.
pub fn of_notes(notes: &NoteStore) -> Vec<String> {
    let failed = notes.view().err().map(|why| why.to_string());
    notes.problems().into_iter().chain(failed).map(|problem| visible(&problem)).collect()
}
