//! The optional sandbox around the programs that chennai starts, made with safer-exec-rt, the engine of
//! safer-exec.
//!
//! It is off unless the person who runs chennai asks for it. With `auto` a program runs without it
//! when it cannot be had, which is said once. With `require` the program does not run then.

mod grants;
#[cfg(all(test, any(target_os = "macos", windows)))]
mod hostile;
mod profiles;
mod rt;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod toolchains;
mod wrap;

pub use grants::{OwnRepository, own_repository};
pub use profiles::profile;
pub use rt::{Level, SaferExec, global_modules, make_startable, package_to_install};
pub use wrap::{After, Plain, wrap};

use crate::shared::context::{self, ProjectContext};
use crate::shared::run::Tool;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The variable that chooses the mode.
const VARIABLE: &str = "CHENNAI_SANDBOX";
/// Where a project can ask for a stricter mode than the user's.
const PROJECT_FILE: &str = ".chennai/config.toml";
/// A file of settings of this size is no file of settings.
const MAX_SETTINGS: u64 = 64 * 1024;

/// How the programs run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
pub enum Mode {
    #[default]
    Off,
    /// In the sandbox where it can be had.
    Auto,
    /// In the full sandbox, or not at all.
    Require,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Auto => "auto",
            Mode::Require => "require",
        }
    }

    fn parse(value: &str, from: &str) -> Result<Mode, String> {
        match value.trim() {
            "off" => Ok(Mode::Off),
            "auto" => Ok(Mode::Auto),
            "require" => Ok(Mode::Require),
            other => Err(format!("{from} names the sandbox mode '{other}'; it is off, auto or require")),
        }
    }
}

/// The mode of the user: the command line, else the environment, else the settings file, else off.
pub fn user_mode(option: Option<Mode>, variable: Option<&str>, file: Option<&str>) -> Result<Mode, String> {
    if let Some(mode) = option {
        return Ok(mode);
    }
    if let Some(value) = variable.filter(|v| !v.trim().is_empty()) {
        return Mode::parse(value, VARIABLE);
    }
    file.map_or(Ok(Mode::Off), |value| Mode::parse(value, "the settings file"))
}

/// A project can only make the mode stricter, and a value that is no mode asks for nothing.
pub fn with_project(user: Mode, project: Option<&str>) -> Mode {
    project.and_then(|value| Mode::parse(value, PROJECT_FILE).ok()).map_or(user, |asked| asked.max(user))
}

/// The `sandbox` key of a TOML file, and `None` when there is no file or no key.
fn setting(path: &Path) -> Result<Option<String>, String> {
    let metadata = match path.metadata() {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if !metadata.is_file() || metadata.len() > MAX_SETTINGS {
        return Err(format!("{} is not a file of settings", path.display()));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let table: toml::Table = text.parse().map_err(|e| format!("{}: {e}", path.display()))?;
    match table.get("sandbox") {
        None => Ok(None),
        Some(toml::Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(format!("{}: sandbox is one of \"off\", \"auto\" and \"require\"", path.display())),
    }
}

/// A refusal of the sandbox, or a sign of one, that a result may be missing something for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Refusal {
    pub tool: &'static str,
    pub what: String,
}

#[derive(Default)]
struct State {
    user: Mode,
    said: BTreeSet<String>,
    /// Messages that wait until the interface has given the screen back.
    waiting: Vec<String>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn state<T>(use_it: impl FnOnce(&mut State) -> T) -> T {
    let mut held: MutexGuard<Option<State>> = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    use_it(held.get_or_insert_with(State::default))
}

/// Take the mode from the command line, the environment and the settings of the user.
pub fn configure(option: Option<Mode>) -> Result<(), String> {
    let variable = std::env::var(VARIABLE).ok();
    let file = match option {
        // The command line decides, whatever the file holds.
        Some(_) => None,
        None => setting(&crate::config::Config::config_path())?,
    };
    let user = user_mode(option, variable.as_deref(), file.as_deref())?;
    state(|s| s.user = user);
    Ok(())
}

/// The mode that the user chose, without what a project asks for.
pub(crate) fn mode_of_user() -> Mode {
    state(|s| s.user)
}

/// The mode that the settings of the project in `root` ask for.
pub(crate) fn asked_by(root: &Path) -> Option<String> {
    let file = root.join(PROJECT_FILE);
    // A link could name a file of the user, and what is wrong with a file is not printed, since the
    // project wrote it.
    (!file.is_symlink()).then(|| setting(&file)).and_then(|asked| {
        asked.unwrap_or_else(|_| {
            let path = crate::agent::markdown::visible(&file.display().to_string());
            say(&format!("project settings {path}"), &format!("{path} cannot be read; the sandbox mode of the user stays"));
            None
        })
    })
}

/// Name the project that this thread works on from here on. It may ask for a stricter mode, and no
/// program that lies in it is taken for safer-exec-rt.
pub fn about(project: &Path) {
    ProjectContext::open(project).enter();
}

/// The mode of the project of this thread. A thread that works on no project gets the strictest one.
pub fn mode() -> Mode {
    context::current().map_or(Mode::Require, |c| c.mode())
}

pub(super) fn project() -> Option<PathBuf> {
    context::current().and_then(|c| c.root().map(Path::to_path_buf))
}

/// The engine for the project of this thread and what it can do. The error says why it cannot be used.
pub fn safer_exec() -> Arc<Result<SaferExec, String>> {
    match context::current() {
        Some(context) => context.safer_exec(),
        None => Arc::new(Err("this thread works on no project".into())),
    }
}

pub(crate) fn find_safer(project: Option<&Path>) -> Result<SaferExec, String> {
    rt::find(project)
}

/// Whether the program of `tool` is started in a sandbox here.
pub fn wraps(tool: Tool) -> bool {
    let profile = profile(tool);
    mode() != Mode::Off
        && profile.never.is_none()
        && safer_exec().as_ref().as_ref().is_ok_and(|s| !matches!(s.level, Level::None(_)) && s.cannot_hold(profile).is_none())
}

/// Under `require`, why nothing can be analyzed here.
pub fn ready() -> Result<(), String> {
    if mode() != Mode::Require {
        return Ok(());
    }
    let found = safer_exec();
    let why = match found.as_ref() {
        Err(why) => why.clone(),
        Ok(safer) => match &safer.level {
            Level::Full => return Ok(()),
            Level::Reduced(why) | Level::None(why) => why.clone(),
        },
    };
    Err(format!("--sandbox require: nothing was run, because {why}"))
}

/// Print `text` once for `key`, now or when the interface has given the screen back.
pub(crate) fn say(key: &str, text: &str) {
    tell(key, format!("[sandbox] {text}"));
}

/// Print `line` once for `key`, in the same way.
pub(crate) fn tell(key: &str, line: String) {
    let line = state(|s| {
        if !s.said.insert(key.to_string()) {
            return None;
        }
        if crate::shared::screen_in_use() {
            s.waiting.push(line);
            return None;
        }
        Some(line)
    });
    if let Some(line) = line {
        print(&line);
    }
}

/// Prints what waited for the screen when it is dropped, at the end of `main`.
pub struct PrintWaiting;

impl Drop for PrintWaiting {
    fn drop(&mut self) {
        print_waiting();
    }
}

/// Print what waited for the screen.
pub fn print_waiting() {
    for line in state(|s| std::mem::take(&mut s.waiting)) {
        print(&line);
    }
}

/// `eprintln!` would panic when the terminal is gone.
fn print(line: &str) {
    let _ = std::io::Write::write_all(&mut std::io::stderr(), format!("{line}\n").as_bytes());
}

pub(crate) fn refused(tool: Tool, what: String) {
    let tool = profile(tool).name;
    say(&format!("refused {tool} {what}"), &format!("{tool} was refused inside the sandbox: {what}"));
    if let Some(context) = context::current() {
        context.refused(Refusal { tool, what });
    }
}

/// Forget what was refused for the project of this thread.
pub fn forget_refusals() {
    if let Some(context) = context::current() {
        context.forget_refusals();
    }
}

/// What the sandbox refused the programs of the project of this thread.
pub fn refusals() -> Vec<Refusal> {
    context::current().map_or_else(Vec::new, |c| c.refusals())
}

/// The most refusals of one tool that a sentence names.
const SHOWN: usize = 5;

/// What was refused, one sentence for each tool, for the coverage of a report.
pub fn sentences(refusals: &[Refusal]) -> Vec<String> {
    let without = match mode_of_user() < mode() {
        true => "The project's settings ask for the sandbox.",
        false => "`--sandbox off` runs it without.",
    };
    let mut by_tool: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for refusal in refusals {
        by_tool.entry(refusal.tool).or_default().push(&refusal.what);
    }
    by_tool
        .into_iter()
        .map(|(tool, refused)| {
            let more = refused.len().saturating_sub(SHOWN);
            let more = if more > 0 { format!("; and {more} more") } else { String::new() };
            let shown = refused[..refused.len().min(SHOWN)].join("; ");
            format!(
                "The sandbox refused {tool} something, so what {tool} reports may be incomplete: {shown}{more}. \
                 {without}"
            )
        })
        .collect()
}

/// What `chennai doctor` says about the sandbox.
pub struct Summary {
    pub mode: Mode,
    pub version: Option<String>,
    pub engine: Option<PathBuf>,
    /// The contract that the engine is spoken to with.
    pub contract: Option<u64>,
    /// `full`, `reduced` or `none`.
    pub level: &'static str,
    /// Why the level is not full, or what the sandbox cannot do here.
    pub notes: Vec<String>,
    /// The tools that run without a sandbox under `auto`, and do not run under `require`.
    pub without: Vec<(&'static str, String)>,
}

pub fn summary() -> Summary {
    let found = safer_exec();
    let mut notes = Vec::new();
    let level = match found.as_ref() {
        Err(why) => {
            notes.push(why.clone());
            "none"
        }
        Ok(safer) => {
            notes.extend(safer.notes());
            safer.level.name()
        }
    };
    let without = profiles::ALL
        .iter()
        .filter_map(|p| {
            let why = match found.as_ref() {
                _ if p.never.is_some() => p.never.map(str::to_string),
                Err(_) => Some(format!("{} is not usable", rt::NAME)),
                Ok(safer) => safer.cannot_hold(p),
            };
            why.map(|why| (p.name, why))
        })
        .collect();
    let found = found.as_ref().as_ref().ok();
    Summary {
        mode: mode(),
        version: found.map(|s| s.version.clone()),
        engine: found.map(|s| s.program.clone()),
        contract: found.map(|_| rt::CONTRACT),
        level,
        notes,
        without,
    }
}
