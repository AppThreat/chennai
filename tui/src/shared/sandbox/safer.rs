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
        if profile.graal && !self.no_default_tmp {
            return Some(format!("safer-exec {} stops programs built with GraalVM when they start", self.version));
        }
        // Java asks for the real path of a file by looking into every folder above it, which a Windows
        // container refuses. atom then ends well with no code in the atom, and cdxgen starts atom.
        if cfg!(windows) && profile.graal {
            return Some(
                "Java cannot resolve the path of a file in a Windows container, so files would be left out".into(),
            );
        }
        None
    }

    /// What `chennai doctor` adds about it.
    pub fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        match &self.level {
            Level::Full => {}
            Level::Reduced(why) | Level::None(why) => notes.push(why.clone()),
        }
        notes.extend(self.missing_for_all());
        if cfg!(windows) && self.level == Level::Full {
            notes.push(
                "on Windows a program in the sandbox may start any program that it can read, which includes those \
                 of Windows"
                    .into(),
            );
        }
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
    let others = crate::shared::context::open_roots();
    let home = std::env::home_dir().and_then(|h| h.real_path().ok());
    // Whoever analyzes the home folder for another session has the programs of the user in it.
    let others = others.iter().filter(|o| !home.as_ref().is_some_and(|h| h.starts_with(o)));
    if project.into_iter().chain(others.map(PathBuf::as_path))
        .filter_map(|p| p.real_path().ok())
        .any(|project| [&found, &real].iter().any(|p| p.starts_with(&project)))
    {
        return Err(format!("{} lies in the analyzed project, which may not bring its own sandbox", found.display()));
    }
    Ok(found)
}

pub(super) fn find(project: Option<&Path>) -> Result<SaferExec, String> {
    find_from(
        std::env::var_os(VARIABLE).filter(|v| !v.is_empty()).map(PathBuf::from),
        programs::on_path("safer-exec"),
        project,
    )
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
    // safer-exec 1.4.5 on Windows fails when it writes that file, and the exit status is lost with it.
    safer.denials &= !cfg!(windows);
    safer.level = level(&safer, project);
    Ok(safer)
}

/// safer-exec as chennai starts it itself: without the keys of the user, and with a `PATH` that does
/// not lead into the project, since it is a script of Node.js.
pub(super) fn start(program: &Path, project: Option<&Path>) -> Command {
    let mut command = match node_and_script(program, project) {
        Some((node, script)) => {
            let mut command = Command::new(node);
            command.arg(script);
            command
        }
        None => Command::new(program),
    };
    command.stdin(Stdio::null()).current_dir(std::env::temp_dir());
    crate::shared::environment::apply(&mut command);
    for (name, _) in crate::shared::environment::vars_os() {
        if name.to_str().is_some_and(super::grants::is_credential) {
            command.env_remove(&name);
        }
    }
    if let Some(path) = programs::path_outside(project) {
        command.env("PATH", path);
    }
    command
}

/// The launcher that npm writes on Windows is a batch file, through which cmd would read every argument
/// again. So its script is given to Node.js directly.
fn node_and_script(program: &Path, project: Option<&Path>) -> Option<(PathBuf, PathBuf)> {
    let batch = program.extension().is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"));
    if !cfg!(windows) || !batch {
        return None;
    }
    let folder = program.parent()?;
    // A global installation, and the `.bin` folder of a local one.
    let script = [Some(folder.join("node_modules")), folder.parent().map(Path::to_path_buf)]
        .into_iter()
        .flatten()
        .map(|modules| modules.join("@cdxgen").join("safer-exec").join("src").join("cli.js"))
        .find(|script| script.is_file())?;
    Some((node(project)?, script))
}

/// Node.js of `PATH`, outside of the project.
fn node(project: Option<&Path>) -> Option<PathBuf> {
    programs::in_folders(&programs::path_outside(project)?, "node", cfg!(windows))
}

fn last_line(output: &Output) -> String {
    let said = [&output.stderr, &output.stdout].map(|text| String::from_utf8_lossy(text).into_owned()).join("\n");
    let line = said.lines().rev().map(str::trim).find(|l| !l.is_empty() && !l.starts_with("[safer-exec] Command"));
    crate::agent::markdown::visible(line.unwrap_or("no message")).chars().take(300).collect()
}

/// Find out by running a program that does nothing.
fn level(safer: &SaferExec, project: Option<&Path>) -> Level {
    if cfg!(windows) {
        return windows_level(safer, project);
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

/// On Windows a policy is enforced in full or the program is not started, so there is no level between.
/// cmd shows that there is a container, and Node.js that the session can start programs that use the
/// desktop's libraries in one.
fn windows_level(safer: &SaferExec, project: Option<&Path>) -> Level {
    if !safer.strict {
        return Level::None(format!(
            "safer-exec {} has no --strict, so it cannot be told whether a policy is enforced in full",
            safer.version
        ));
    }
    let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let system = root.join("System32");
    let run = |program: &Path, args: &[&str]| {
        let mut cwd = std::ffi::OsString::from("--cwd=");
        cwd.push(&system);
        let mut command = start(&safer.program, project);
        command.args(["--timeout=60000", "--disable-network", "--strict"]).arg(cwd).arg("--").arg(program);
        command.args(args).output()
    };
    let refused = |output: std::io::Result<Output>| match output {
        Ok(output) if output.status.success() => None,
        Ok(output) if String::from_utf8_lossy(&output.stderr).contains("STATUS_DLL_INIT_FAILED") => Some(
            "this session has no desktop (SSH, or a service), and Windows cannot start Node.js, Java or git in a \
             container there; run chennai in a terminal of a signed-in user"
                .to_string(),
        ),
        Ok(output) => Some(format!("safer-exec cannot run a program here ({})", last_line(&output))),
        Err(e) => Some(format!("safer-exec cannot run a program here ({e})")),
    };
    let why = refused(run(&system.join("cmd.exe"), &["/c", "exit", "0"]))
        .or_else(|| node(project).and_then(|node| refused(run(&node, &["--version"]))));
    why.map_or(Level::Full, Level::None)
}
