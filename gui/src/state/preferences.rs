//! The settings of chennai that the file `config.toml` holds, as the settings page shows and
//! changes them. The file is the truth: it is read when the page is opened and after each change,
//! and a change keeps its comments, its order and the keys that are not shown here.

use super::{State, projects};
use chennai::config::{Config, Limits, ProviderKind};
use chennai::findings::editor::{EditorCommand, window_editor};
use chennai::shared::environment;
use rune::{TextEdit, Tx};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use toml_edit::{DocumentMut, Item, Table, Value};

pub const EFFORTS: [&str; 5] = ["low", "medium", "high", "xhigh", "max"];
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

/// One key of the file that is to be set, or taken out so that the default counts.
pub struct Change {
    /// Whether the key is in the `[limits]` table.
    limit: bool,
    key: &'static str,
    value: Option<Value>,
}

/// What the command line of this run says, which wins over the file.
#[derive(Clone, Default)]
struct Given {
    provider: Option<String>,
    model: Option<String>,
    effort: Option<String>,
    key: bool,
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

/// The text of the file, empty when there is none.
fn text_of(file: &Path) -> Result<String, String> {
    match std::fs::read_to_string(file) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e.to_string()),
    }
}

fn set_variable(name: &str) -> bool {
    environment::var(name).is_some_and(|value| !value.is_empty())
}

fn read(file: &Path, given: &Given) -> Read {
    let text = text_of(file);
    let broken = match &text {
        Ok(text) => Config::problem(text),
        Err(why) => Some(why.clone()),
    };
    let text = text.unwrap_or_default();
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
    }
}

/// `text` with `changes`.
fn changed(text: &str, changes: &[Change]) -> Result<String, String> {
    if let Some(why) = Config::problem(text) {
        return Err(why);
    }
    let mut doc = text.parse::<DocumentMut>().map_err(|e| e.to_string())?;
    for change in changes {
        let table = match change.limit {
            true => doc.entry("limits").or_insert_with(|| Item::Table(Table::new())).as_table_like_mut().ok_or("limits is not a table")?,
            false => doc.as_table_mut(),
        };
        match (&change.value, table.get_mut(change.key).and_then(Item::as_value_mut)) {
            (Some(new), Some(old)) => {
                let decor = old.decor().clone();
                *old = new.clone();
                *old.decor_mut() = decor;
            }
            (Some(new), None) => {
                table.insert(change.key, Item::Value(new.clone()));
            }
            (None, _) => {
                table.remove(change.key);
            }
        }
    }
    let new = doc.to_string();
    Ok(match text.contains("\r\n") {
        true => new.replace("\r\n", "\n").replace('\n', "\r\n"),
        false => new,
    })
}

/// Change the file through another one that takes its place. A link stays a link.
fn write(file: &Path, changes: &[Change]) -> Result<(), String> {
    let failed = |why: String| format!("{} was not changed: {why}", file.display());
    let new = changed(&text_of(file).map_err(failed)?, changes).map_err(failed)?;
    let write = || -> std::io::Result<()> {
        let target = std::fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
        if let Some(folder) = target.parent() {
            std::fs::create_dir_all(folder)?;
        }
        let permissions = std::fs::metadata(&target).ok().map(|m| m.permissions());
        if permissions.as_ref().is_some_and(std::fs::Permissions::readonly) {
            return Err(std::io::Error::other("the file is read only"));
        }
        let beside = target.with_extension("toml.new");
        std::fs::write(&beside, &new)?;
        if let Some(permissions) = permissions {
            std::fs::set_permissions(&beside, permissions)?;
        }
        std::fs::rename(&beside, &target)
    };
    write().map_err(|e| failed(e.to_string()))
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

    fn given(&self) -> Given {
        let args = &self.args;
        Given { provider: args.provider.clone(), model: args.model.clone(), effort: args.effort.clone(), key: args.api_key.is_some() }
    }

    fn read_preferences(&mut self) {
        let Some(file) = self.config_file() else { return };
        let given = self.given();
        self.jobs.run_for_window(move || read(&file, &given), |s, new, _| s.take_preferences(new));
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
        let (given, args) = (self.given(), self.args.clone());
        self.jobs.run_for_window(
            move || {
                let written = write(&file, &changes);
                let template = (model && written.is_ok()).then(|| projects::template(&args));
                (written, read(&file, &given), template)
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

    /// Choose the theme, from the settings page.
    pub fn set_theme(&mut self, theme: super::settings::Theme, tx: &mut Tx) {
        self.settings.theme = theme;
        self.save_settings();
        self.say_unsaved(tx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(limit: bool, key: &'static str, value: impl Into<Value>) -> Change {
        Change { limit, key, value: Some(value.into()) }
    }

    #[test]
    fn a_change_keeps_comments_order_and_what_is_not_shown() {
        let before = "# mine\nsandbox = \"auto\" # keep\nmodel = \"a\"  # the model\n\n[limits] # slow machine\nengines = 1\nworkflows = 1 # one\n";
        let after = changed(before, &[set(false, "model", "b"), set(true, "workflows", 3), set(true, "analyzers", 1), set(false, "effort", "high")]).unwrap();
        assert_eq!(after, "# mine\nsandbox = \"auto\" # keep\nmodel = \"b\"  # the model\neffort = \"high\"\n\n[limits] # slow machine\nengines = 1\nworkflows = 3 # one\nanalyzers = 1\n");
        let out = changed(&after, &[Change { limit: false, key: "model", value: None }]).unwrap();
        assert!(!out.contains("model =") && out.contains("engines = 1"), "{out}");
        assert_eq!(changed("", &[set(true, "workflows", 2)]).unwrap(), "[limits]\nworkflows = 2\n");
        assert_eq!(changed("a = 1\r\n", &[set(false, "conversations", false)]).unwrap(), "a = 1\r\nconversations = false\r\n");
    }

    #[test]
    fn a_file_that_chennai_cannot_read_is_left_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        for bad in ["model = \n", "model = 3\n", "limits = 4\n"] {
            std::fs::write(&file, bad).unwrap();
            assert!(write(&file, &[set(true, "workflows", 2)]).is_err(), "{bad}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), bad);
            assert!(read(&file, &Given::default()).broken.is_some());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_file_stays_a_link_and_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (real, link) = (dir.path().join("real.toml"), dir.path().join("config.toml"));
        std::fs::write(&real, "").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        write(&link, &[set(false, "effort", "low")]).unwrap();
        assert!(link.symlink_metadata().unwrap().is_symlink());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "effort = \"low\"\n");
        assert_eq!(real.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
}
