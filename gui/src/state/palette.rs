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
    Close,
    Theme,
    CodeSize(i8),
    Wrap,
    Keys,
    Sidebar,
    Export,
    ShowExport,
    Preferences,
    Go(Section),
    NewTab,
    CloseTab,
    NextTab,
    PreviousTab,
    RenameTab,
    PinResult,
    ResultInTab,
    FileInTab,
    Earlier,
    Graph,
    FlowScope,
    FlowDismiss,
    FlowInvestigate,
    FlowRestore,
    FlowAside,
    Fit,
    Find,
    Tree,
    Code,
    Explain,
    TerminalInterface,
    Compare,
    Review,
    Fuzz,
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
    /// Whether the files that fit the query are still being looked for.
    pub searching: bool,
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
        .map(|(i, s)| (Own::Go(*s), format!("Go to {} ({})", s.title(), super::section_key(i + 1)), "Show this section"))
        .collect();
    items.extend([
        (Own::OpenFolder, format!("Open folder ({})", super::command_key("O")), "Open one more project"),
        (Own::Close, "Close project".to_string(), "Close the project on screen"),
        (Own::TerminalInterface, "Open in the terminal interface".to_string(), "This project with chennai in another terminal"),
        (Own::Compare, "Compare runs (d)".to_string(), "What a scan or an audit found that another one did not"),
        (Own::Review, "Review a change (e)".to_string(), "A few remarks on a pull request, a commit or your changes"),
        (Own::Fuzz, "Fuzz (f)".to_string(), "Readers of input that are worth fuzzing, and the runs with what they found"),
        (Own::Theme, "Change the theme".to_string(), "Light, dark, or a theme of Ghostty"),
        (Own::CodeSize(1), format!("Larger code text ({})", super::command_key("+")), "Code and patches"),
        (Own::CodeSize(-1), format!("Smaller code text ({})", super::command_key("-")), "Code and patches"),
        (Own::CodeSize(0), format!("Usual code text ({})", super::command_key("0")), "Code and patches"),
        (Own::Wrap, "Wrap long lines of code (w)".to_string(), "Or scroll them sideways"),
        (Own::Sidebar, format!("Show or hide the sidebar ({})", super::command_key("B")), "More room for the page"),
        (Own::Keys, "Keys of the window (?)".to_string(), "Every action has a key"),
        (Own::Export, format!("Export to a file ({})", super::command_key("E")), "Save what is shown"),
        (Own::ShowExport, "Show the last export in the file manager".to_string(), "Open its folder"),
        (Own::Preferences, format!("Settings ({})", super::command_key(",")), "Limits, conversations, model and theme"),
        (Own::NewTab, format!("New tab ({})", super::command_key("T")), "A conversation, a result or a file beside this one"),
        (Own::CloseTab, format!("Close tab ({})", super::command_key("W")), "The conversation, result or file on screen"),
        (Own::NextTab, format!("Next tab ({})", super::command_key("Shift+]")), "Of Agent, Explore or Files"),
        (Own::PreviousTab, format!("Previous tab ({})", super::command_key("Shift+[")), "Of Agent, Explore or Files"),
        (Own::RenameTab, "Rename conversation (F2)".to_string(), "Give the tab of the agent a name"),
        (Own::PinResult, "Pin or unpin result (p)".to_string(), "New results come in another tab"),
        (Own::ResultInTab, "Open result in a new tab (o)".to_string(), "Keep it beside the next one"),
        (Own::Earlier, "Open an earlier conversation (h)".to_string(), "Those that are kept for this project"),
        (Own::FileInTab, "Open file in a new tab (t)".to_string(), "Keep it beside the next one"),
        (Own::Graph, "Graph or list of the result (g)".to_string(), "Show the nodes and edges of a result"),
        (Own::FlowScope, "Graph of this flow or of all flows (a)".to_string(), "Which of the data flows the graph shows"),
        (Own::FlowDismiss, "Dismiss data flows (x)".to_string(), "The ticked flows or the chosen one, for a reason"),
        (Own::FlowInvestigate, "Investigate data flows (i)".to_string(), "Give the ticked flows or the chosen one to the agent as one task"),
        (Own::FlowRestore, "Open data flows again (u)".to_string(), "Those that are set aside, or undo the last decision about flows"),
        (Own::FlowAside, "Data flows that are set aside (H)".to_string(), "List them too, or hide them"),
        (Own::Fit, "Fit the graph (0)".to_string(), "Show the whole graph"),
        (Own::Find, "Find a node in the graph (f)".to_string(), "Go to a node by its label or file"),
        (Own::Tree, "Call tree as a graph (t)".to_string(), "The calls below the chosen method"),
        (Own::Code, "Show or hide the code of the graph (v)".to_string(), "Room for the graph or its code"),
        (Own::Explain, "Explain the flow or the node (E)".to_string(), "What happens in words, and related flows"),
    ]);
    items
}

/// The name of an entry of the core as the window lists it, or nothing for one that the window
/// does not have. A key that is shown is one of the window.
fn name_in_window(entry: &Entry) -> Option<String> {
    // The flows of the window are not those that the core shows.
    if entry.of_flows() {
        return None;
    }
    let key = match entry.action() {
        // The window has its own keys, menu and way to leave.
        Some(Action::Help | Action::Quit | Action::NextView | Action::PreviousView) => return None,
        // The window shows patches with its workflows.
        Some(Action::Fix) => return None,
        Some(Action::Triage) => "T",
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

fn words_of(query: &str) -> Vec<String> {
    query.to_lowercase().split_whitespace().map(String::from).collect()
}

/// Whether `text` has all of the `words`.
fn fits(text: &str, words: &[String]) -> bool {
    let text = text.to_lowercase();
    words.iter().all(|w| text.contains(w))
}

/// The entries of the first files that fit `query`.
fn matching(files: &[String], query: &str) -> Vec<Item> {
    let words = words_of(query);
    let found = files.iter().filter(|f| fits(f, &words)).take(FILES);
    found
        .map(|file| Item {
            name: chennai::agent::markdown::visible(file),
            what: "Show the file".into(),
            does: Does::File(file.clone()),
        })
        .collect()
}

impl Open {
    pub fn new(core: Option<Palette>) -> Self {
        let mut open = Open { query: TextEdit::default(), core, items: Arc::default(), at: 0, searching: false };
        open.query.focused = true;
        open.search();
        open
    }

    /// List what fits the query, without the files, which [`State::search_palette`] looks for.
    fn search(&mut self) {
        let query = self.query.text.clone();
        let words = words_of(&query);
        let mut items: Vec<Item> = own_items()
            .into_iter()
            .filter(|(_, name, what)| !words.is_empty() && fits(&format!("{name} {what}"), &words))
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
        self.palette.open = Some(Open::new(core));
        self.list_files();
    }

    /// List what fits the query of the palette. The files are searched beside the window, and
    /// added when the query is still the same.
    pub fn search_palette(&mut self) {
        let Some(open) = &mut self.palette.open else { return };
        open.search();
        let query = open.query.text.clone();
        open.searching = !words_of(&query).is_empty() && !self.palette.files.is_empty();
        if !open.searching {
            return;
        }
        let (files, asked) = (self.palette.files.clone(), query.clone());
        self.jobs.run(
            move || matching(&files, &asked),
            move |s, found, _| {
                if let Some(open) = &mut s.palette.open
                    && open.query.text == query
                    // The same words may have been searched for twice.
                    && std::mem::take(&mut open.searching)
                {
                    Arc::make_mut(&mut open.items).extend(found);
                }
            },
        );
    }

    /// List the files of the project on a thread, once.
    fn list_files(&mut self) {
        if self.palette.listed {
            return;
        }
        let Some(project) = self.hub.project(self.shown) else { return };
        let (Some(root), reports) = (project.root(), project.driver.reports_dir().to_path_buf()) else { return };
        self.palette.listed = true;
        self.jobs.run(
            move || chennai::scan::own_files(&root, &reports).unwrap_or_default(),
            |s, files, _| {
                s.palette.files = Arc::new(files);
                s.search_palette();
            },
        );
    }
}
