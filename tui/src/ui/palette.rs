//! The palette: one searchable list of the actions, views, commands and tools that there are for
//! the open analysis, each with a description in plain words.

use super::{panel_block, theme::Theme, truncate};
use crate::app::{App, Panel};
use crate::commands::COMMANDS;
use crate::keys::{self, Action, BINDINGS, Context};
use crate::shared::backend::backend_command;
use crate::views::{View, one_line};
use crossterm::event::KeyCode;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};
use std::path::Path;

/// What an entry does when it is chosen.
#[derive(Debug, Clone, PartialEq)]
enum Does {
    Act(Context, Action),
    Show(View),
    /// Run a line as if it was typed in the REPL.
    Run(String),
    /// Put the beginning of a line into the REPL, because something has to be added to it.
    Type(String),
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

    pub fn run(self, app: &mut App, reports_dir: &Path) {
        match self.does {
            Does::Act(context, action) => keys::apply(app, context, action, KeyCode::Null, reports_dir),
            Does::Show(view) => app.show_view(view),
            Does::Run(line) => {
                app.execute(&line);
                // The result is what the user asked for, wherever the focus was.
                if let Some(pending) = &mut app.pending {
                    pending.focus = true;
                } else if app.output.is_some() || app.agent_active {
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
    pub fn new(app: &App) -> Self {
        let mut palette = Palette { entries: entries(app), search: String::new(), found: Vec::new(), selected: 0 };
        palette.filter();
        palette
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

    #[cfg(test)]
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
        if binding.context == Context::Findings && !app.showing_findings() {
            continue;
        }
        let name = format!("{} ({})", action_name(binding.action), binding.shown());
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
    }
    entries.push(Entry::new("Project memory", "Facts that were noted about the project", Does::Run(":memory list".into())));
    entries.push(Entry::new("Session files", "Facts that were noted about the project", Does::Run(":session".into())));
    entries.push(Entry::new("Clear the session", "Remove the answers and the commands so far", Does::Run("/clear".into())));
    if app.agent_enabled {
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
    entries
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
        Action::Postpone => "Postpone the finding",
        Action::Reopen => "Take the decision back",
        Action::Cancel => "Stop",
        Action::Quit => "Quit",
        _ => "Other",
    }
}

pub fn render(frame: &mut Frame, app: &App, theme: &Theme) {
    let Some(palette) = &app.palette else { return };
    let screen = frame.area();
    let (width, height) = (screen.width.min(100), screen.height.saturating_sub(2).min(24));
    let area = Rect { x: (screen.width - width) / 2, y: (screen.height - height) / 2, width, height };
    let block = panel_block(
        format!(" Go to or run ({} of {}) ", palette.found.len(), palette.entries.len()),
        true,
        theme,
    );
    let inner = block.inner(area);
    frame.render_widget(Clear, area);
    frame.render_widget(block, area);
    let [search, list] = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(inner);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("Search: ", Style::default().fg(theme.muted)),
            Span::styled(format!("{}_", one_line(&palette.search)), Style::default().fg(theme.fg)),
        ])),
        search,
    );
    if palette.found.is_empty() {
        let none = Span::styled("Nothing fits. Backspace removes letters.", Style::default().fg(theme.muted));
        frame.render_widget(Paragraph::new(Line::from(none)), list);
        return;
    }
    let rows = list.height as usize;
    let top = palette.selected.saturating_sub(rows.saturating_sub(1));
    let name_width = (list.width as usize * 2 / 5).min(34);
    let what_width = (list.width as usize).saturating_sub(name_width + 1);
    let lines: Vec<Line> = palette
        .found
        .iter()
        .enumerate()
        .skip(top)
        .take(rows)
        .map(|(i, index)| {
            let entry = &palette.entries[*index];
            let style = super::row_style(i == palette.selected, true, theme);
            let name = format!("{:name_width$} ", truncate(&entry.name, name_width));
            Line::from(vec![
                Span::styled(name, Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
                Span::raw(format!("{:what_width$}", truncate(&entry.what, what_width))),
            ])
            .style(style)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), list);
}

#[cfg(test)]
mod tests;
