//! The palette: one searchable list of the actions, views, commands and tools that there are for
//! the open analysis, each with a description in plain words.

use crate::app::{App, Panel, Screen};
use crate::commands::COMMANDS;
use crate::findings::{severity_name, short_title};
use crate::agent::finding::Finding;
use crate::hub::Request;
use crate::keys::{self, Action, BINDINGS, Context};
use crate::shared::backend::backend_command;
use crate::views::{View, one_line};
use crossterm::event::KeyCode;
use std::path::Path;

/// What an entry does when it is chosen.
#[derive(Debug, Clone, PartialEq)]
enum Does {
    Act(Context, Action),
    Show(View),
    /// Go to the finding with this id.
    Finding(String),
    /// Run a line as if it was typed in the REPL.
    Run(String),
    /// Put the beginning of a line into the REPL, because something has to be added to it.
    Type(String),
    /// Something that the whole interface does, such as going to another session.
    Ask(Request),
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub what: String,
    does: Does,
}

impl Entry {
    fn new(name: impl Into<String>, what: impl AsRef<str>, does: Does) -> Self {
        Entry { name: name.into(), what: one_line(what.as_ref()), does }
    }

    /// The id of the finding that the entry goes to.
    pub fn finding(&self) -> Option<&str> {
        match &self.does {
            Does::Finding(id) => Some(id),
            _ => None,
        }
    }

    /// The action of the keys that the entry stands for, so that another interface can name its
    /// own key and leave out what it does not have.
    pub fn action(&self) -> Option<Action> {
        match &self.does {
            Does::Act(_, action) => Some(*action),
            _ => None,
        }
    }

    /// Whether it is about the data flows that the terminal interface shows.
    pub fn of_flows(&self) -> bool {
        matches!(&self.does, Does::Act(Context::Flows, _))
    }

    /// The name without the key of the terminal.
    pub fn title(&self) -> &str {
        match self.action() {
            Some(action) => action_name(action),
            None => &self.name,
        }
    }

    pub fn run(self, app: &mut App, reports_dir: &Path) {
        match self.does {
            Does::Act(context, action) => keys::apply(app, context, action, KeyCode::Null, reports_dir),
            Does::Show(view) => app.show_view(view),
            Does::Finding(id) => app.jump_to_finding(&id),
            Does::Ask(request) => app.requested = Some(request),
            Does::Run(line) => {
                app.execute(&line);
                // The result is what the user asked for, wherever the focus was.
                if let Some(pending) = &mut app.pending {
                    pending.focus = true;
                } else if app.output.is_some() || app.chat.active {
                    app.focus = Panel::Output;
                }
            }
            Does::Type(line) => {
                app.repl.set_text(&line);
                app.focus = Panel::Repl;
                app.status = "complete the line and press Enter; Ctrl+Space lists the arguments".into();
            }
        }
    }
}

pub struct Palette {
    entries: Vec<Entry>,
    search: String,
    /// Indexes `entries`, the best match first.
    found: Vec<usize>,
    selected: usize,
}

impl Palette {
    /// Add what the interface can do beyond this session, after what there is.
    pub fn add(&mut self, entries: Vec<(String, String, Request)>) {
        let entries = entries.into_iter().map(|(name, what, request)| Entry::new(one_line(&name), what, Does::Ask(request)));
        self.entries.extend(entries);
        self.filter();
    }

    pub fn new(app: &App) -> Self {
        let mut palette = Palette { entries: entries(app), search: String::new(), found: Vec::new(), selected: 0 };
        palette.filter();
        palette
    }

    /// Search for `text`, as if it had been typed.
    pub fn set_search(&mut self, text: &str) {
        if self.search != text {
            self.search = text.to_string();
            self.filter();
        }
    }

    /// Choose the entry at `at` of [`Palette::shown`].
    pub fn choose(&mut self, at: usize) {
        self.selected = at.min(self.found.len().saturating_sub(1));
    }

    pub fn type_char(&mut self, c: char) {
        self.search.push(c);
        self.filter();
    }

    pub fn act(&mut self, action: Action, page: usize) {
        let last = self.found.len().saturating_sub(1);
        match action {
            Action::Up => self.selected = self.selected.saturating_sub(1),
            Action::Down => self.selected = (self.selected + 1).min(last),
            Action::PageUp => self.selected = self.selected.saturating_sub(page),
            Action::PageDown => self.selected = (self.selected + page).min(last),
            Action::Erase => {
                self.search.pop();
                self.filter();
            }
            _ => {}
        }
    }

    pub fn chosen(self) -> Option<Entry> {
        let index = *self.found.get(self.selected)?;
        self.entries.into_iter().nth(index)
    }

    /// What has been typed.
    pub fn search(&self) -> &str {
        &self.search
    }

    /// The place of the chosen entry in [`Palette::shown`].
    pub fn selected(&self) -> usize {
        self.selected
    }

    /// How many entries there are before the search.
    pub fn total(&self) -> usize {
        self.entries.len()
    }

    /// The entries that fit the search, the best first.
    pub fn shown(&self) -> Vec<&Entry> {
        self.found.iter().map(|i| &self.entries[*i]).collect()
    }

    fn filter(&mut self) {
        let words: Vec<String> = self.search.to_lowercase().split_whitespace().map(String::from).collect();
        let mut found: Vec<(usize, usize)> = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, entry)| Some((rank(entry, &words)?, i)))
            .collect();
        found.sort();
        self.found = found.into_iter().map(|(_, i)| i).collect();
        self.selected = 0;
    }
}

/// How well an entry fits, the lower the better. Every word has to be in it, and when a word is
/// not, its letters have to be in the name in that order.
fn rank(entry: &Entry, words: &[String]) -> Option<usize> {
    let (name, what) = (entry.name.to_lowercase(), entry.what.to_lowercase());
    words.iter().try_fold(0, |sum, word| {
        Some(sum + match name.find(word.as_str()) {
            Some(0) => 0,
            Some(_) => 1,
            None if what.contains(word.as_str()) => 2,
            None if in_order(&name, word) => 3,
            None => return None,
        })
    })
}

fn in_order(name: &str, word: &str) -> bool {
    let mut letters = name.chars();
    word.chars().all(|c| letters.any(|l| l == c))
}

/// Everything that can be done with what is open.
fn entries(app: &App) -> Vec<Entry> {
    let mut entries = Vec::new();
    let opened = app.engine.is_some() || app.backend.is_some();
    if opened {
        for view in View::ALL {
            entries.push(Entry::new(view.title(), view.what(), Does::Show(view)));
        }
    }
    for binding in BINDINGS.iter().filter(|b| b.in_palette) {
        // A decision is about the finding that is on the screen.
        // Triage can be started from any view. During a round, a decision is made in it.
        let decides = binding.context == Context::Findings && binding.action != Action::Triage;
        if decides && (!app.showing_findings() || app.round.is_some()) {
            continue;
        }
        if binding.context == Context::Flows && app.screen() != Screen::Flows {
            continue;
        }
        if binding.action == Action::Triage && (app.findings.all.is_empty() || app.round.is_some()) {
            continue;
        }
        let name = format!("{} ({})", name_of(binding.context, binding.action), binding.shown());
        entries.push(Entry::new(name, binding.what, Does::Act(binding.context, binding.action)));
    }
    if app.engine.is_some() {
        for command in COMMANDS {
            let what = format!("List them from the atom, with {}", command.repl);
            entries.push(Entry::new(command.label, what, Does::Run(command.repl.into())));
        }
    }
    if app.bom_store.as_ref().is_some_and(|s| s.loaded) {
        let what = "The components of the software bill of materials";
        entries.push(Entry::new("Bill of materials", what, Does::Run("bom".into())));
        let what = "Which component depends on which, and what brings one in";
        entries.push(Entry::new("Dependency tree", what, Does::Run("bom tree".into())));
    }
    for (name, what, line) in [
        ("dep-scan: results", "Vulnerabilities, memory safety and post-quantum transition", ":depscan"),
        ("dep-scan: scan the project", crate::depscan::NETWORK_SHORT, ":depscan scan"),
        ("dep-scan: scan without the network", "With the vulnerability database that is there", ":depscan offline"),
        ("dep-scan: scan with a fresh SBOM", "Made with cdxgen first, in place of one that came with the project", ":depscan fresh"),
        ("dep-scan: stop", "End the scan and keep the results from before", ":depscan stop"),
    ] {
        // Starting and stopping are offered in turn.
        let fits = line == ":depscan" || (line == ":depscan stop") == app.depscan.is_running();
        if fits {
            entries.push(Entry::new(name, what, Does::Run(line.into())));
        }
    }
    entries.push(Entry::new("Project memory", "Facts that were noted about the project", Does::Run(":memory list".into())));
    entries.push(Entry::new("Settings", "The theme, the provider, the model and the file that they are in", Does::Run(":settings".into())));
    entries.push(Entry::new("Session files", "What chennai keeps in the project, and what can be removed", Does::Run(":session".into())));
    entries.push(Entry::new("Clear the session", "Remove the answers and the commands so far", Does::Run("/clear".into())));
    if !app.agent_enabled {
        entries.push(Entry::new("Agent: no model is set", "Show what is missing and where it is set", Does::Run(":settings".into())));
    } else {
        for question in &app.starter_questions {
            entries.push(Entry::new(format!("Ask: {}", question.label), &question.command, Does::Run(question.command.clone())));
        }
        for (command, what) in [
            ("/security-review", "Let the agent look for weaknesses"),
            ("/code-review", "Let the agent look for bugs"),
            ("/explain", "Let the agent explain how the code works"),
            ("/trace", "Let the agent follow a value through the code"),
            ("/audit", "Let several agents audit the project, which takes longer"),
        ] {
            entries.push(Entry::new(format!("Agent: {command}"), what, Does::Run(command.into())));
        }
    }
    for tool in app.active_tool_defs() {
        let Some(name) = tool["name"].as_str() else { continue };
        let Some(what) = tool_words(name) else { continue };
        let line = format!(":{name}");
        let required = tool["input_schema"]["required"].as_array().is_some_and(|r| !r.is_empty());
        let does = if required { Does::Type(format!("{line} ")) } else { Does::Run(line) };
        entries.push(Entry::new(format!("Tool: {name}"), what, does));
    }
    // Last, so that the list opens with what can be done.
    for finding in &app.findings.all {
        let name = one_line(&place_of(finding));
        entries.push(Entry::new(name, where_it_is(finding), Does::Finding(finding.id.clone())));
    }
    entries
}

/// The name that the palette has for a finding: the file and the line of its sink.
pub(crate) fn place_of(finding: &Finding) -> String {
    let file = finding.sink.file.rsplit(['/', '\\']).next().unwrap_or_default();
    let line = finding.sink.line.map(|l| format!(":{l}")).unwrap_or_default();
    format!("{file}{line}")
}

/// What the palette says about a finding beside its name.
pub(crate) fn where_it_is(finding: &Finding) -> String {
    let title = short_title(&finding.title);
    format!("{} \u{b7} {title} \u{b7} {}", severity_name(&finding.severity), finding.sink.file)
}

/// What a tool does, in plain words. The descriptions that the tools have themselves are written
/// for a model. None for the tools that only make sense for an agent.
fn tool_words(name: &str) -> Option<&'static str> {
    let command = match backend_command(name) {
        Some(command) => command,
        None => name.strip_prefix("atom_").unwrap_or(name),
    };
    Some(match command {
        "summary" => "Counts and facts about the analysis",
        "query" => "List one kind of thing, such as imports or calls",
        "detail" => "All about one function or type",
        "callgraph" => "Who calls a function, and what it calls",
        "flows" => "Paths from an input to a dangerous call",
        "flows_through" => "Data flows that pass a certain function",
        "trace" => "Follow the data flows step by step",
        "sources" => "Where input comes in",
        "sinks" => "Dangerous calls that input can reach",
        "endpoints" => "Routes and who may call them",
        "crypto" => "Cryptographic algorithms and libraries",
        "strings" => "Texts inside the binary",
        "symbols" => "Functions the binary imports and exports",
        "components" => "Libraries that are part of the binary",
        "findings" => "Missing protections of the binary",
        "capabilities" => "What the binary is able to do, such as running programs",
        "behaviours" => "What an Android or iOS app is able to do",
        "disassembly" => "The machine code of a function",
        "traversal_docs" => "How to write a query to the atom",
        "dsl_eval" => "Run any query to the atom",
        "callsites" => "Where a function is called, with the arguments",
        "controlflow" => "Which checks are around a call",
        "reaches" => "Whether untrusted input reaches a function",
        "trace_back" => "Every check on the paths to a dangerous call",
        "access_map" => "Routes, their protections and where they differ",
        "algorithms" => "Graph algorithms, such as the most central functions",
        "package_uses" => "Where the project uses a package",
        "bom_query" => "Search the software bill of materials",
        "evidence_query" => "Search the evidence that the bill of materials has",
        "ripgrep" => "Search the text of the source files",
        "read_file" => "Show the lines of a source file",
        "git_diff" => "What changed in the working copy or since a commit",
        "git_log" => "The latest commits",
        "git_show" => "One commit with its changes",
        "project_memory" => "Read and write facts about the project",
        _ => return None,
    })
}

fn name_of(context: Context, action: Action) -> &'static str {
    match (context, action) {
        (Context::Flows, Action::Dismiss) => "Dismiss the flows",
        (Context::Flows, Action::Undo) => "Open flows again, or undo",
        _ => action_name(action),
    }
}

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Help => "Keys",
        Action::Save => "Save a report",
        Action::Findings => "Findings",
        Action::NextView => "Next view",
        Action::PreviousView => "Previous view",
        Action::Reachable => "Data flows with packages",
        Action::SubFlows => "Parts of longer flows",
        Action::Mitigated => "Flows with a check",
        Action::Explain => "Explain the finding",
        Action::Accept => "Accept the finding",
        Action::Dismiss => "Dismiss the finding",
        Action::Tick => "Tick the flow",
        Action::TickAll => "Tick all listed flows",
        Action::Investigate => "Investigate the flows",
        Action::SetAside => "Flows that are set aside",
        Action::Postpone => "Postpone the finding",
        Action::Undo => "Undo a decision",
        Action::Filter => "Search the findings",
        Action::Group => "Group the findings",
        Action::Editor => "Open in the editor",
        Action::Triage => "Triage the findings",
        Action::Fix => "Show the fixes",
        Action::ScanAgain => "Scan again",
        Action::HistoryBack => "Back",
        Action::HistoryForward => "Forward",
        Action::Cancel => "Stop",
        Action::Quit => "Quit",
        _ => "Other",
    }
}

#[cfg(test)]
mod tests;
