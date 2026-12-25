//! The command palette: the core's entries, the files of the project and what the window does
//! itself.

use super::{Section, State};
use chennai::keys::Action;
use chennai::palette::{Entry, Palette};
use rune::TextEdit;
use std::sync::Arc;

/// The most files that a search lists.
const FILES: usize = 20;

/// Something that only the window does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Own {
    OpenFolder,
    Theme,
    Keys,
    Sidebar,
    Go(Section),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Does {
    Own(Own),
    /// The entry of the core at this place of its shown entries.
    Core(usize),
    File(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub name: String,
    pub what: String,
    pub does: Does,
}

pub struct Open {
    pub query: TextEdit,
    core: Option<Palette>,
    pub items: Arc<Vec<Item>>,
    pub at: usize,
}

#[derive(Default)]
pub struct PaletteState {
    pub open: Option<Open>,
    /// The files of the project, listed once for each project.
    pub files: Arc<Vec<String>>,
    pub listed: bool,
}

fn own_items() -> Vec<(Own, String, &'static str)> {
    let mut items: Vec<(Own, String, &'static str)> = Section::ALL
        .iter()
        .enumerate()
        .map(|(i, s)| (Own::Go(*s), format!("Go to {} ({})", s.title(), super::command_key(&(i + 1).to_string())), "Show this section"))
        .collect();
    items.extend([
        (Own::OpenFolder, format!("Open folder ({})", super::command_key("O")), "Open another project"),
        (Own::Theme, "Change the theme".to_string(), "Light, dark or as the system"),
        (Own::Sidebar, format!("Show or hide the sidebar ({})", super::command_key("B")), "More room for the page"),
        (Own::Keys, "Keys of the window (?)".to_string(), "Every action has a key"),
    ]);
    items
}

/// The name of an entry of the core as the window lists it, or nothing for one that the window
/// does not have. A key that is shown is one of the window.
fn name_in_window(entry: &Entry) -> Option<String> {
    let key = match entry.action() {
        // The window has its own keys, menu and way to leave.
        Some(Action::Help | Action::Quit | Action::NextView | Action::PreviousView) => return None,
        Some(Action::Accept) => "a",
        Some(Action::Dismiss) => "x",
        Some(Action::Postpone) => "z",
        Some(Action::Undo) => "u",
        Some(Action::Editor) => "e",
        Some(Action::Group) => "g",
        Some(Action::Filter) => "/",
        Some(_) => return Some(entry.title().to_string()),
        None => return Some(entry.name.clone()),
    };
    Some(format!("{} ({key})", entry.title()))
}

impl Open {
    pub fn new(core: Option<Palette>, files: &[String]) -> Self {
        let mut open = Open { query: TextEdit::default(), core, items: Arc::default(), at: 0 };
        open.query.focused = true;
        open.search(files);
        open
    }

    /// List what fits the query.
    pub fn search(&mut self, files: &[String]) {
        let query = self.query.text.clone();
        let words: Vec<String> = query.to_lowercase().split_whitespace().map(String::from).collect();
        let fits = |text: &str| {
            let text = text.to_lowercase();
            words.iter().all(|w| text.contains(w))
        };
        let mut items: Vec<Item> = own_items()
            .into_iter()
            .filter(|(_, name, what)| !words.is_empty() && fits(&format!("{name} {what}")))
            .map(|(own, name, what)| Item { name, what: what.into(), does: Does::Own(own) })
            .collect();
        if let Some(core) = &mut self.core {
            core.set_search(&query);
            let entries = core.shown();
            items.extend(entries.iter().enumerate().filter_map(|(i, e)| {
                Some(Item { name: name_in_window(e)?, what: e.what.clone(), does: Does::Core(i) })
            }));
        }
        if words.is_empty() {
            items.extend(own_items().into_iter().map(|(own, name, what)| Item { name, what: what.into(), does: Does::Own(own) }));
        } else {
            items.extend(files.iter().filter(|f| fits(f)).take(FILES).map(|file| Item {
                name: chennai::agent::markdown::visible(file),
                what: "Show the file".into(),
                does: Does::File(file.clone()),
            }));
        }
        self.items = Arc::new(items);
        self.at = 0;
    }

    /// The core's entry at `index` of its shown entries.
    pub fn entry(self, index: usize) -> Option<Entry> {
        let mut core = self.core?;
        core.choose(index);
        core.chosen()
    }
}

impl State {
    pub fn open_palette(&mut self) {
        let core = self.app().map(Palette::new);
        self.palette.open = Some(Open::new(core, &self.palette.files));
        self.list_files();
    }

    /// List the files of the project on a thread, once.
    fn list_files(&mut self) {
        if self.palette.listed {
            return;
        }
        let Some(project) = &self.project else { return };
        let (Some(root), reports) = (project.root(), project.driver.reports_dir().to_path_buf()) else { return };
        self.palette.listed = true;
        self.jobs.run(
            move || chennai::scan::own_files(&root, &reports).unwrap_or_default(),
            |s, files, _| {
                s.palette.files = Arc::new(files);
                if let Some(open) = &mut s.palette.open {
                    open.search(&s.palette.files);
                }
            },
        );
    }
}
