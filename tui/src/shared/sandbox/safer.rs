//! Finding safer-exec and learning what it can do, from the program itself.

use super::profiles::Profile;
use crate::shared::programs::{self, RealPath};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// The variable that names safer-exec when it is not on `PATH`.
pub const VARIABLE: &str = "SAFER_EXEC_CMD";
const INSTALL: &str = "install it with `npm install -g @cdxgen/safer-exec` or set SAFER_EXEC_CMD";

/// How much of a profile the machine can enforce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Level {
    Full,
    /// Some of the isolation is missing, and why.
    Reduced(String),
    /// Nothing can be run in a sandbox, and why.
    None(String),
}

impl Level {
    pub fn name(&self) -> &'static str {
        match self {
            Level::Full => "full",
            Level::Reduced(_) => "reduced",
            Level::None(_) => "none",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SaferExec {
    pub program: PathBuf,
    pub version: String,
    /// `--strict`, which refuses a run that would be weaker than asked.
    pub strict: bool,
    /// `--stdin`, which gives a program its input.
    pub stdin: bool,
    /// `--no-default-tmp`. Releases that have it also let programs built with GraalVM run.
    pub no_default_tmp: bool,
    /// `--denials-output-file`, which lists what was refused.
    pub denials: bool,
    pub no_registry_settings: bool,
    pub level: Level,
}

impl SaferExec {
    /// What the help of the program names.
    pub(super) fn of_help(program: PathBuf, version: &str, help: &str) -> SaferExec {
        let has = |option: &str| {
            help.match_indices(option).any(|(at, _)| {
                !help[at + option.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-')
            })
        };
        SaferExec {
            program,
            version: version.trim().trim_start_matches("safer-exec").trim().trim_start_matches('v').to_string(),
            strict: has("--strict"),
            stdin: has("--stdin"),
            no_default_tmp: has("--no-default-tmp"),
            denials: has("--denials-output-file"),
            no_registry_settings: has("--no-registry-settings"),
            level: Level::Full,
        }
    }

    /// What it lacks for every tool, so that `require` cannot be kept.
    pub fn missing_for_all(&self) -> Option<String> {
        if !self.strict {
            return Some(format!("safer-exec {} has no --strict", self.version));
        }
        (cfg!(target_os = "macos") && !self.no_default_tmp).then(|| {
            format!("safer-exec {} has no --no-default-tmp, so every program could write to /tmp", self.version)
        })
    }

    /// Why the tool of `profile` cannot run in it, or `None`.
    pub fn cannot_hold(&self, profile: &Profile) -> Option<String> {
        if profile.input && !self.stdin {
            return Some(format!("safer-exec {} has no --stdin, so it cannot be given its input", self.version));
        }
        (profile.graal && !self.no_default_tmp).then(|| {
            format!("safer-exec {} stops programs built with GraalVM when they start", self.version)
        })
    }

    /// What `chennai doctor` adds about it.
    pub fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        match &self.level {
            Level::Full => {}
            Level::Reduced(why) | Level::None(why) => notes.push(why.clone()),
        }
        notes.extend(self.missing_for_all());
        if !self.denials {
            notes.push(format!(
                "safer-exec {} does not list what it refused, so chennai can only check the results",
                self.version
            ));
        }
        notes
    }
}

/// safer-exec of `SAFER_EXEC_CMD`, else of `PATH`, never one that lies in `project`.
fn locate(variable: Option<PathBuf>, on_path: Option<PathBuf>, project: Option<&Path>) -> Result<PathBuf, String> {
    let found = match variable {
        Some(named) => programs::startable(&named)
            .ok_or_else(|| format!("{VARIABLE} names no program: {}", named.display()))?,
        None => on_path.ok_or_else(|| format!("safer-exec was not found; {INSTALL}"))?,
    };
    let found = std::path::absolute(&found).map_err(|e| format!("{}: {e}", found.display()))?;
    let real = found.real_path().map_err(|e| format!("{}: {e}", found.display()))?;
    if let Some(project) = project.and_then(|p| p.real_path().ok())
        && [&found, &real].iter().any(|p| p.starts_with(&project))
    {
        return Err(format!("{} lies in the analyzed project, which may not bring its own sandbox", found.display()));
    }
    Ok(found)
}

pub(super) fn find(project: Option<&Path>) -> Result<SaferExec, String> {
    find_from(
        std::env::var_os(VARIABLE).filter(|v| !v.is_empty()).map(PathBuf::from),
        std::env::var_os("PATH").and_then(|path| on_path_outside(&path, project)),
        project,
    )
}

/// safer-exec of the first folder of `path` that does not lie in the project. One that the project
/// brings, as in `node_modules/.bin`, would otherwise hide the one of the user.
pub(super) fn on_path_outside(path: &std::ffi::OsStr, project: Option<&Path>) -> Option<PathBuf> {
    let project = project.and_then(|p| p.real_path().ok());
    let outside = std::env::split_paths(path)
        .filter(|dir| project.as_ref().is_none_or(|p| !super::grants::resolved(dir).starts_with(p)));
    let outside = std::env::join_paths(outside).ok()?;
    programs::in_folders(&outside, "safer-exec", cfg!(windows))
}

pub(super) fn find_from(
    variable: Option<PathBuf>,
    on_path: Option<PathBuf>,
    project: Option<&Path>,
) -> Result<SaferExec, String> {
    let program = locate(variable, on_path, project)?;
    let ask = |argument: &str| {
        let output = start(&program, project).arg(argument).output();
        match output {
            Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
            Ok(o) => Err(format!("{} {argument} failed: {}", program.display(), last_line(&o))),
            Err(e) => Err(format!("{} does not start: {e}", program.display())),
        }
    };
    let mut safer = SaferExec::of_help(program.clone(), &ask("--version")?, &ask("--help")?);
    safer.level = level(&safer, project);
    Ok(safer)
}

/// safer-exec as chennai starts it itself: without the keys of the user, and with a `PATH` that does
/// not lead into the project, since it is a script of Node.js.
pub(super) fn start(program: &Path, project: Option<&Path>) -> Command {
    let mut command = Command::new(program);
    command.stdin(Stdio::null()).current_dir(std::env::temp_dir());
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(super::grants::is_credential) {
            command.env_remove(&name);
        }
    }
    if let Some(path) = super::grants::path_outside(project) {
        command.env("PATH", path);
    }
    command
}

fn last_line(output: &Output) -> String {
    let said = [&output.stderr, &output.stdout].map(|text| String::from_utf8_lossy(text).into_owned()).join("\n");
    let line = said.lines().rev().map(str::trim).find(|l| !l.is_empty() && !l.starts_with("[safer-exec] Command"));
    crate::agent::markdown::visible(line.unwrap_or("no message")).chars().take(300).collect()
}

/// Find out by running a program that does nothing.
fn level(safer: &SaferExec, project: Option<&Path>) -> Level {
    if cfg!(windows) {
        return Level::None("chennai does not use safer-exec on Windows yet".into());
    }
    let nothing = if Path::new("/usr/bin/true").is_file() { "/usr/bin/true" } else { "/bin/true" };
    let run = |strict: bool| {
        let mut command = start(&safer.program, project);
        command.args(["--timeout=60000", "--disable-network", "--cwd=/"]);
        if strict {
            command.arg("--strict");
        }
        if safer.no_default_tmp {
            command.arg("--no-default-tmp");
        }
        command.args(["--", nothing]).output()
    };
    let full = safer.strict.then(|| run(true));
    if let Some(Ok(output)) = &full
        && output.status.success()
        && !String::from_utf8_lossy(&output.stderr).contains("reduced isolation")
    {
        return Level::Full;
    }
    let why = match &full {
        Some(Ok(output)) => last_line(output),
        Some(Err(e)) => e.to_string(),
        None => format!("safer-exec {} has no --strict", safer.version),
    };
    match run(false) {
        Ok(output) if output.status.success() => {
            if safer.strict {
                Level::Reduced(format!("the sandbox is only partly there on this machine ({why})"))
            } else {
                Level::Full
            }
        }
        Ok(output) => Level::None(format!("safer-exec cannot run a program here ({})", last_line(&output))),
        Err(e) => Level::None(format!("safer-exec cannot run a program here ({e})")),
    }
}
