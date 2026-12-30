//! The settings of chennai that the file `config.toml` holds, as the settings page shows and
//! changes them. The file is the truth: it is read when the page is opened and after each change,
//! and a change keeps its comments, its order and the keys that are not shown here.

use super::{State, projects};
use super::terminal::{Detected, Terminals, detect};
use chennai::config::file::{Change, text_of, write};
use chennai::config::{Config, Limits, MemoryStore, ProviderKind};
use chennai::findings::editor::{EditorCommand, window_editor};
use chennai::shared::environment;
use chennai::terminals::Choice;
use rune::TextEdit;
use std::path::{Path, PathBuf};
use toml_edit::{DocumentMut, Item, Value};

pub const EFFORTS: [&str; 5] = ["low", "medium", "high", "xhigh", "max"];
pub const CHOICES: [Choice; 5] = [Choice::Auto, Choice::Ghostty, Choice::Rex, Choice::Tmux, Choice::Off];
pub const PROVIDERS: [(&str, ProviderKind); 2] = [("anthropic", ProviderKind::Anthropic), ("openai", ProviderKind::OpenAI)];
/// The most that the page sets for something that happens at once. The file may say more.
const MOST: usize = 32;

/// How much of something happens at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtOnce {
    Conversations,
    Workflows,
    ModelCalls,
    Analyzers,
}

impl AtOnce {
    fn key(self) -> &'static str {
        match self {
            AtOnce::Conversations => "conversations_at_once",
            AtOnce::Workflows => "workflows",
            AtOnce::ModelCalls => "model_calls",
            AtOnce::Analyzers => "analyzers",
        }
    }

    pub fn of(self, limits: &mut Limits) -> &mut usize {
        match self {
            AtOnce::Conversations => &mut limits.conversations,
            AtOnce::Workflows => &mut limits.workflows,
            AtOnce::ModelCalls => &mut limits.model_calls,
            AtOnce::Analyzers => &mut limits.analyzers,
        }
    }
}

/// What the command line of this run says, which wins over the file.
#[derive(Clone, Default)]
struct Given {
    provider: Option<String>,
    model: Option<String>,
    effort: Option<String>,
    key: bool,
    terminal: Option<Choice>,
}

/// What the file says, and what else decides.
pub struct Read {
    /// Why the file is not changed here.
    pub broken: Option<String>,
    pub limits: Limits,
    pub keep: bool,
    /// The provider that is used, which may not be the one of the file.
    pub provider: ProviderKind,
    /// The model of the file, empty without one.
    pub model: String,
    pub effort: String,
    /// What wins over the file, for the provider, the model and the effort.
    pub wins: [Option<&'static str>; 3],
    /// Where the key of the provider comes from, and whether it is there. Never the key.
    pub key: String,
    /// The terminal that the file names, which is `auto` without one or with an unknown word.
    pub terminal: Choice,
    /// Where facts are kept, `files` with an unknown word, and whether a variable wins over the file.
    pub memory: MemoryStore,
    pub memory_wins: Option<&'static str>,
    /// What is on the machine, and which setting counts.
    pub detected: Detected,
}

#[derive(Default)]
pub struct Preferences {
    pub read: Option<Read>,
    /// The model as it is typed.
    pub model: TextEdit,
}

/// The changes that are not in the file yet. One thread writes at a time, in their order.
#[derive(Default)]
pub struct Writes {
    waiting: Vec<Change>,
    busy: bool,
}

fn set_variable(name: &str) -> bool {
    environment::var(name).is_some_and(|value| !value.is_empty())
}

fn read(file: &Path, given: &Given, terminals: &dyn Terminals) -> Read {
    let text = text_of(file);
    let broken = match &text {
        Ok(text) => Config::problem(text),
        Err(why) => Some(why.clone()),
    };
    let text = text.unwrap_or_default();
    let detected = detect(terminals, given.terminal, &text);
    let doc = text.parse::<DocumentMut>().unwrap_or_default();
    let word = |key: &str| doc.get(key).and_then(Item::as_str).map(str::to_string);
    // The order in which chennai asks: the command line, the environment, the file.
    let anthropic = ["ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"].into_iter().find(|v| set_variable(v));
    let (provider, provider_wins) = if let Some(given) = &given.provider {
        (Some(given.clone()), Some("--provider"))
    } else if let Some(set) = environment::var("CHENNAI_PROVIDER").filter(|v| !v.is_empty()) {
        (Some(set), Some("CHENNAI_PROVIDER"))
    } else if let Some(name) = anthropic {
        (Some("anthropic".to_string()), Some(name))
    } else {
        (word("provider"), None)
    };
    let provider: ProviderKind = provider.and_then(|p| p.parse().ok()).unwrap_or(ProviderKind::Anthropic);
    let model_wins = match &given.model {
        Some(_) => Some("--model"),
        None => set_variable("CHENNAI_MODEL").then_some("CHENNAI_MODEL"),
    };
    let variables = provider.key_variables();
    let key = match variables.iter().find(|v| set_variable(v)) {
        _ if given.key => "The key was passed with --api-key.".to_string(),
        Some(name) => format!("The key comes from the variable {name}, which is set."),
        None => format!("No key: the variable {} is not set.", variables.join(" or ")),
    };
    Read {
        broken,
        limits: Limits::from_text(&text),
        keep: doc.get("conversations").and_then(Item::as_bool).unwrap_or(true),
        provider,
        model: word("model").unwrap_or_default(),
        effort: word("effort").unwrap_or_else(|| "medium".to_string()),
        wins: [provider_wins, model_wins, given.effort.is_some().then_some("--effort")],
        key,
        terminal: word("terminal").and_then(|w| CHOICES.into_iter().find(|c| c.word().eq_ignore_ascii_case(w.trim()))).unwrap_or_default(),
        memory: word("memory_store").and_then(|w| MemoryStore::read(&w)).unwrap_or_default(),
        memory_wins: set_variable("CHENNAI_MEMORY_STORE").then_some("CHENNAI_MEMORY_STORE"),
        detected,
    }
}

/// What opens the file: the editor of the user when it has a window, else what the system opens
/// a text file with.
fn opener(file: &Path) -> EditorCommand {
    window_editor(file).unwrap_or_else(|| {
        let (program, flag) = match () {
            () if cfg!(target_os = "macos") => ("/usr/bin/open", Some("-t")),
            () if cfg!(windows) => ("notepad.exe", None),
            () => ("xdg-open", None),
        };
        let args = flag.map(Into::into).into_iter().chain([file.into()]).collect();
        EditorCommand { program: program.into(), args, in_terminal: false }
    })
}

impl State {
    /// The file of the settings of chennai. Without one there is no page to change it, as in
    /// tests that remember nothing.
    pub fn config_file(&self) -> Option<PathBuf> {
        Some(self.settings_file.as_ref()?.with_file_name("config.toml"))
    }

    /// Open the settings page, or close it.
    pub fn show_preferences(&mut self) {
        if self.preferences.take().is_some() {
            return;
        }
        self.palette.open = None;
        self.preferences = Some(Preferences::default());
        self.read_preferences();
    }

    /// Show the settings page, where the model is configured.
    pub fn open_model_settings(&mut self) {
        if self.preferences.is_none() {
            self.show_preferences();
        }
    }

    fn given(&self) -> Given {
        let args = &self.args;
        Given { provider: args.provider.clone(), model: args.model.clone(), effort: args.effort.clone(), key: args.api_key.is_some(), terminal: args.terminal }
    }

    fn read_preferences(&mut self) {
        let Some(file) = self.config_file() else { return };
        let (given, shell, terminals) = (self.given(), self.shell.clone(), self.terminals.clone());
        self.jobs.run_for_window(
            move || {
                // The variables of the login shell are part of what is said.
                if let Some(shell) = shell {
                    shell.wait();
                }
                read(&file, &given, &*terminals)
            },
            |s, new, _| s.take_preferences(new),
        );
    }

    fn take_preferences(&mut self, new: Read) {
        let Some(shown) = &mut self.preferences else { return };
        // What is being typed stays.
        if shown.read.as_ref().is_none_or(|old| old.model == shown.model.text) {
            shown.model = TextEdit::new(new.model.clone());
        }
        shown.read = Some(new);
    }

    fn change(&mut self, limit: bool, key: &'static str, value: Option<Value>) {
        self.writes.waiting.push(Change { limit, key, value });
        self.write_changes();
    }

    fn write_changes(&mut self) {
        let Some(file) = self.config_file() else { return };
        if self.writes.busy || self.writes.waiting.is_empty() {
            return;
        }
        self.writes.busy = true;
        let changes = std::mem::take(&mut self.writes.waiting);
        let limits = changes.iter().any(|c| c.limit);
        let keep = changes.iter().any(|c| c.key == "conversations");
        let model = changes.iter().any(|c| ["provider", "model", "effort"].contains(&c.key));
        let (given, args, terminals) = (self.given(), self.args.clone(), self.terminals.clone());
        self.jobs.run_for_window(
            move || {
                let written = write(&file, &changes);
                let template = (model && written.is_ok()).then(|| projects::template(&args));
                (written, read(&file, &given, &*terminals), template)
            },
            move |s, (written, new, template), tx| {
                s.writes.busy = false;
                match written {
                    // Model calls and analyzers keep the limits that the process began with.
                    Ok(()) if limits => s.hub.set_limits(new.limits),
                    Ok(()) if keep => s.keep_conversations(new.keep),
                    Ok(()) => {}
                    Err(why) => s.toast(why, tx),
                }
                if let Some(template) = template {
                    s.hub.set_template(template);
                }
                s.take_preferences(new);
                s.write_changes();
            },
        );
    }

    fn keep_conversations(&mut self, keep: bool) {
        let ids: Vec<_> = self.hub.sessions().iter().map(|s| s.id).collect();
        for id in ids {
            if let Some(project) = self.hub.project(Some(id)) {
                project.driver.app.set_keeps_conversations(keep);
            }
        }
    }

    fn shown_read(&mut self) -> Option<&mut Read> {
        self.preferences.as_mut()?.read.as_mut().filter(|r| r.broken.is_none())
    }

    /// One more of `what` at once, or one fewer.
    pub fn set_at_once(&mut self, what: AtOnce, more: bool) {
        let Some(read) = self.shown_read() else { return };
        let number = what.of(&mut read.limits);
        let new = match more {
            true => (*number + 1).min(MOST.max(*number)),
            false => number.saturating_sub(1).max(1),
        };
        if new == *number {
            return;
        }
        *number = new;
        self.change(true, what.key(), Some(Value::from(new as i64)));
    }

    pub fn set_terminal(&mut self, at: usize) {
        let Some(&choice) = CHOICES.get(at) else { return };
        let Some(read) = self.shown_read() else { return };
        read.terminal = choice;
        self.change(false, "terminal", Some(Value::from(choice.word())));
    }

    pub fn set_memory(&mut self, at: usize) {
        let Some(&store) = MemoryStore::ALL.get(at) else { return };
        let Some(read) = self.shown_read() else { return };
        read.memory = store;
        self.change(false, "memory_store", Some(Value::from(store.word())));
    }

    pub fn toggle_keep(&mut self) {
        let Some(read) = self.shown_read() else { return };
        let keep = !read.keep;
        read.keep = keep;
        self.change(false, "conversations", Some(Value::from(keep)));
    }

    pub fn set_provider(&mut self, at: usize) {
        let Some((word, provider)) = PROVIDERS.into_iter().nth(at) else { return };
        let Some(read) = self.shown_read() else { return };
        read.provider = provider;
        self.change(false, "provider", Some(Value::from(word)));
    }

    pub fn set_effort(&mut self, at: usize) {
        let Some(&effort) = EFFORTS.get(at) else { return };
        let Some(read) = self.shown_read() else { return };
        read.effort = effort.to_string();
        self.change(false, "effort", Some(Value::from(effort)));
    }

    /// Put the typed model into the file, or take the key out for the default.
    pub fn save_model(&mut self) {
        let Some(typed) = self.preferences.as_ref().map(|p| p.model.text.trim().to_string()) else { return };
        let Some(read) = self.shown_read() else { return };
        if read.model == typed {
            return;
        }
        read.model = typed.clone();
        if let Some(shown) = &mut self.preferences {
            shown.model = TextEdit::new(typed.clone());
        }
        self.change(false, "model", (!typed.is_empty()).then(|| Value::from(typed)));
    }

    /// Open the file in an editor, and make it first when there is none.
    pub fn open_config_file(&mut self) {
        let Some(file) = self.config_file() else { return };
        self.jobs.run_for_window(
            move || {
                if let Some(folder) = file.parent() {
                    std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
                }
                std::fs::OpenOptions::new().append(true).create(true).open(&file).map_err(|e| e.to_string())?;
                opener(&file).run()
            },
            |s, opened, tx| {
                if let Err(why) = opened {
                    s.toast(why, tx);
                }
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(limit: bool, key: &'static str, value: impl Into<Value>) -> Change {
        Change { limit, key, value: Some(value.into()) }
    }

    #[test]
    fn a_file_that_chennai_cannot_read_is_left_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        for bad in ["model = \n", "model = 3\n", "limits = 4\n"] {
            std::fs::write(&file, bad).unwrap();
            assert!(write(&file, &[set(true, "workflows", 2)]).is_err(), "{bad}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), bad);
            assert!(read(&file, &Given::default(), &super::super::terminal::System).broken.is_some());
        }
    }
}
