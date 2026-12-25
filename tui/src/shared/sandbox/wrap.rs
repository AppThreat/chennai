//! Turning one program that chennai starts into the command that runs it in its sandbox, and seeing
//! afterwards what it was refused.

use super::grants::{self, Grants, Host, Request};
use super::profiles::{Harmless, Profile};
use super::rt::{self, Level, text};
use super::{Mode, refused, say};
use crate::shared::run::{self, Tool};
use serde_json::Value;
use crate::shared::context::{self, ProjectContext};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::{Arc, Mutex, PoisonError};

/// The most refusals of one run that are kept.
const MAX_REFUSALS: usize = 30;
/// The most of a line of the errors of a program that is looked at.
const MAX_LINE: usize = 64 * 1024;

/// Gives the launcher of atom the property that moves the temp folder of the program it starts.
const ATOM_PRELOAD: &str = r#"const script = process.argv[1] || "";
let real = script;
try { real = require("node:fs").realpathSync(script); } catch {}
if (/[\\/]atom[\\/]index\.js$/.test(real)) {
  process.argv.splice(2, 0, "-Djava.io.tmpdir=" + process.env.TMPDIR);
}
"#;

/// A command that runs a program in its sandbox, and what to look at when it has ended.
pub struct Wrapped {
    pub command: Command,
    pub after: After,
}

/// The program that is to be wrapped.
pub struct Plain<'a> {
    pub tool: Tool,
    pub command: &'a Command,
    pub reads: &'a [PathBuf],
    pub writes: &'a [PathBuf],
    /// Something is given as its input.
    pub input: bool,
    /// The result is used, so what was refused is looked at.
    pub check: bool,
}

/// The command that runs `plain` in its sandbox. `None` when it runs without one, which under
/// `require` is an error instead.
pub fn wrap(plain: &Plain) -> io::Result<Option<Wrapped>> {
    let mode = super::mode();
    if mode == Mode::Off {
        return Ok(None);
    }
    let profile = super::profile(plain.tool);
    if let Some(why) = profile.never {
        if plain.tool == Tool::Npm {
            say("npm", &format!("npm runs without a sandbox: {why}"));
        }
        return Ok(None);
    }
    let without = |why: &str| {
        if mode == Mode::Require {
            return Err(io::Error::other(format!("--sandbox require: {} was not started, because {why}", profile.name)));
        }
        say(&format!("without {}", profile.name), &format!("{} runs without a sandbox: {why}", profile.name));
        Ok(None)
    };
    let found = super::safer_exec();
    let safer = match found.as_ref() {
        Ok(safer) => safer,
        Err(why) => return without(why),
    };
    match &safer.level {
        Level::Full => {}
        Level::None(why) => return without(why),
        Level::Reduced(why) if mode == Mode::Require => return without(why),
        Level::Reduced(why) => say("reduced", why),
    }
    if let Some(why) = safer.cannot_hold(profile) {
        return without(&why);
    }
    // What cannot be said in the configuration must not be run with less, so it is not run at all.
    let unsayable = |why: String| {
        if plain.check && plain.tool != Tool::Tests {
            refused(plain.tool, why.clone());
        }
        io::Error::other(format!("{} was not started, because {why}; `--sandbox off` runs it without", profile.name))
    };
    let program = program_of(plain.command)?;
    let work = run::temp_dir(&format!("sandbox-{}", profile.name.replace(' ', "-")))?;
    for folder in ["home", "bundle", "dotnet"] {
        std::fs::create_dir(work.path().join(folder))?;
    }
    if cfg!(windows) {
        std::fs::create_dir_all(work.path().join("home").join("AppData").join("Roaming"))?;
    }
    // Beside the folder that the program writes, so that it cannot write its own report.
    let folder = rt::Folder::new()?;
    let project = super::project();
    let host = Host::here(project.clone());
    let env: Vec<String> = plain
        .command
        .get_envs()
        .filter_map(|(name, value)| value.and(name.to_str()).map(str::to_string))
        .collect();
    let writes: Vec<PathBuf> = plain.writes.to_vec();
    let request = Request { profile, program: &program, reads: plain.reads, writes: &writes, env: &env, work: work.path() };
    let mut grants = grants::grants(&host, &request).map_err(|why| {
        io::Error::other(format!("{} cannot be put into a sandbox: {why}", profile.name))
    })?;
    if let Some(cache) = grants.set.get("GOCACHE") {
        std::fs::create_dir_all(cache)?;
    }
    let cwd = match plain.command.get_current_dir() {
        // The working directory can be read, and the temp folder of the machine holds what other
        // programs and other runs left there.
        Some(dir) if grants::resolved(dir) != host.temp => std::path::absolute(dir)?,
        // chennai's own folder is often the project or the home folder, which is not to be granted.
        _ => work.path().to_path_buf(),
    };
    let strict = safer.level == Level::Full;
    // With only part of the isolation there is no `/proc` of its own, and a program built with GraalVM
    // needs one to start.
    if cfg!(target_os = "linux") && !strict && profile.graal {
        grants.reads.insert("/proc".into());
    }

    if profile.starts_atom {
        let file = folder.path().join("atom-temp.cjs");
        std::fs::write(&file, ATOM_PRELOAD)?;
        let file = grants::resolved(&file);
        let quoted = file.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
        grants.reads.insert(file);
        grants.set.insert("NODE_OPTIONS".into(), format!("--require=\"{quoted}\"").into());
        // The engine drops it unless it is named, because it loads code. This one is chennai's.
        grants.pass.insert("NODE_OPTIONS".into());
    }
    // The tests of a project may use Java, which makes temp files in `/tmp` whatever `TMPDIR` says.
    // What the user set stays, and comes after, so that it decides.
    if profile.tool == Some(Tool::Tests) {
        let said = java_temp_options(work.path(), host.vars.get("JAVA_TOOL_OPTIONS"));
        grants.set.insert("JAVA_TOOL_OPTIONS".into(), said.into());
        grants.pass.insert("JAVA_TOOL_OPTIONS".into());
    }
    let mut arguments = arguments(profile, plain, work.path())?;
    if cfg!(windows) && profile.tool == Some(Tool::Tests) {
        arguments = for_cmd(arguments);
    }
    let run = Run { program: &program, arguments: &arguments, cwd: &cwd, report: folder.report_path() };
    let mut config = configuration(&run, &grants, plain.command).map_err(unsayable)?;
    config.strict = strict;
    config.stdin = if plain.input { "inherit" } else { "null" };
    // Many tests start a server and talk to it. On Linux the loopback interface of a full sandbox is
    // its own. On macOS it is that of the machine, with the services that the user runs.
    config.allow_loopback = cfg!(target_os = "linux") && profile.tool == Some(Tool::Tests) && strict;
    // On Windows the engine can only say which connections it refused, which is not asked for.
    config.report_denials = profile.check && plain.check && !cfg!(windows);
    let argument = folder.configure(&config)?;

    let mut command = rt::command(&safer.program, project.as_deref());
    command.current_dir(&cwd);
    for (name, value) in plain.command.get_envs() {
        match value {
            Some(_) if name.to_str().is_some_and(grants::is_credential) => continue,
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    command.arg(argument);
    let asked = config.read_paths.iter().chain(&config.write_paths).chain([&config.working_dir]);
    let after = After {
        context: context::current_or_user(),
        profile,
        check: plain.check,
        heard: Arc::default(),
        asked: asked.cloned().collect(),
        reads: grants.reads,
        denials: config.report_denials,
        strict,
        engine: safer.program.clone(),
        folder,
        _work: work,
    };
    Ok(Some(Wrapped { command, after }))
}

/// What runs, apart from what it is granted.
pub(super) struct Run<'a> {
    pub program: &'a Path,
    pub arguments: &'a [OsString],
    pub cwd: &'a Path,
    pub report: &'a Path,
}

/// The configuration of a run with these grants. `given` holds the variables that the caller set.
pub(super) fn configuration(run: &Run, grants: &Grants, given: &Command) -> Result<rt::Config, String> {
    let paths = |paths: &BTreeSet<PathBuf>| paths.iter().map(text).collect::<Result<Vec<_>, _>>();
    let mut config = rt::Config::new(text(run.program)?, text(run.cwd)?, text(run.report)?);
    config.args = run.arguments.iter().map(text).collect::<Result<_, _>>()?;
    config.read_paths = paths(&grants.reads)?;
    config.write_paths = paths(&grants.writes)?;
    config.allow_hidden = grants.hidden;
    config.block_fork = grants.block_fork;
    // The engine would have to start a process of its own after that rule is in place.
    config.use_reaper &= !grants.block_fork;
    config.allow_exec = grants.starts.as_ref().map(paths).transpose()?.unwrap_or_default();
    config.allow_envs = grants.pass.iter().cloned().collect();
    let own = crate::shared::environment::vars_os();
    for name in &grants.pass {
        let same = |other: &OsStr| match cfg!(windows) {
            true => other.eq_ignore_ascii_case(name),
            false => other == name.as_str(),
        };
        let value = match given.get_envs().find(|(n, _)| same(n)) {
            Some((_, value)) => value,
            None => own.iter().find(|(n, _)| same(n)).map(|(_, value)| value.as_os_str()),
        };
        if let Some(value) = value {
            config.env.insert(name.clone(), text(value)?);
        }
    }
    for (name, value) in &grants.set {
        config.env.insert(name.clone(), text(value)?);
    }
    Ok(config)
}

/// `JAVA_TOOL_OPTIONS` with `work` as the temp folder, before what `given` holds.
fn java_temp_options(work: &Path, given: Option<&String>) -> String {
    let property = format!("\"-Djava.io.tmpdir={}\"", work.display());
    given.map_or(property.clone(), |given| format!("{property} {given}"))
}

/// The absolute path of the program, which is looked up in `PATH` when it is only a name.
fn program_of(command: &Command) -> io::Result<PathBuf> {
    let named = Path::new(command.get_program());
    if named.components().count() > 1 {
        return std::path::absolute(named);
    }
    named
        .to_str()
        .and_then(crate::shared::programs::on_path)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{} was not found", named.display())))
}

/// The arguments of the program. A relative name of a granted path is made absolute, because the
/// program can have another current folder than chennai.
fn arguments(profile: &Profile, plain: &Plain, work: &Path) -> io::Result<Vec<OsString>> {
    let mut arguments = Vec::new();
    if profile.java_temp {
        let mut property = OsString::from("-Djava.io.tmpdir=");
        property.push(work);
        arguments.push(property);
    }
    let relative: Vec<&PathBuf> =
        plain.reads.iter().chain(plain.writes).filter(|p| p.is_relative()).collect();
    for argument in plain.command.get_args() {
        let path = Path::new(argument);
        let granted = plain.command.get_current_dir().is_none()
            && path.is_relative()
            && relative.iter().any(|r| path.starts_with(r));
        arguments.push(match granted {
            true => std::path::absolute(path)?.into_os_string(),
            false => argument.to_owned(),
        });
    }
    Ok(arguments)
}

/// The tests are given to cmd as one raw line, `/D /S /C "command"`. The engine writes the line of cmd
/// itself, from the switches and the command apart, and puts the quotes around the command.
fn for_cmd(arguments: Vec<OsString>) -> Vec<OsString> {
    let line = match arguments.as_slice() {
        [line] => line.to_str().and_then(|l| l.strip_prefix("/D /S /C \"")?.strip_suffix('"')),
        _ => None,
    };
    match line {
        Some(command) => ["/D", "/S", "/C", command].map(OsString::from).to_vec(),
        None => arguments,
    }
}

/// What was read from the errors of a wrapped program.
#[derive(Default)]
pub struct Heard {
    /// Lines of the program that show that something it needs was not there.
    failed: BTreeSet<String>,
    /// Lines of the program that can come from a refusal.
    refused: BTreeSet<String>,
    /// The start of the line that has not ended yet.
    line: Vec<u8>,
}

impl Heard {
    fn take(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let end = bytes.iter().position(|b| *b == b'\n');
            let (part, rest) = bytes.split_at(end.map_or(bytes.len(), |at| at + 1));
            self.line.extend_from_slice(&part[..part.len().min(MAX_LINE - self.line.len())]);
            if end.is_some() || self.line.len() == MAX_LINE {
                self.end_line();
            }
            bytes = rest;
        }
    }

    /// Note what the line shows.
    fn end_line(&mut self) {
        let text = String::from_utf8_lossy(&self.line).trim_end().to_string();
        self.line.clear();
        let clipped = || crate::agent::markdown::visible(&text).chars().take(200).collect::<String>();
        let failed = [
            "astgen failed",
            "Cannot find module",
            "Failed to create the main Isolate",
            "CSunMiscSignal",
            "STATUS_DLL_INIT_FAILED",
        ];
        // Windows, Java and .NET word their refusals in their own ways.
        let denied = [
            "Operation not permitted",
            "operation not permitted",
            "Permission denied",
            "permission denied",
            "EPERM",
            "EACCES",
            "Access is denied",
            "Access to the path",
            "AccessDeniedException",
        ];
        if failed.iter().any(|sign| text.contains(sign)) && self.failed.len() < MAX_REFUSALS {
            self.failed.insert(clipped());
        } else if denied.iter().any(|sign| text.contains(sign)) && self.refused.len() < MAX_REFUSALS {
            self.refused.insert(clipped());
        }
    }
}

pub struct After {
    /// What was refused belongs to the project that the program was started for, also when another
    /// thread waits for it.
    context: Arc<ProjectContext>,
    profile: &'static Profile,
    check: bool,
    heard: Arc<Mutex<Heard>>,
    /// The paths that the configuration named.
    asked: BTreeSet<String>,
    /// What it could read.
    reads: BTreeSet<PathBuf>,
    /// The engine was asked what it refused.
    denials: bool,
    strict: bool,
    engine: PathBuf,
    folder: rt::Folder,
    _work: tempfile::TempDir,
}

impl After {
    /// The errors of the program, which are looked at as they pass.
    pub fn observe<R: Read + Send + 'static>(&self, errors: R) -> impl Read + Send + use<R> {
        Observed { errors, heard: self.heard.clone() }
    }

    /// The program has ended by itself. An error says that the engine did not run it as asked, or
    /// does not know how it ended, so that its status and what it wrote count for nothing.
    pub fn finish(&self, status: ExitStatus) -> io::Result<()> {
        self.context.run(|| self.judge(status))
    }

    fn judge(&self, status: ExitStatus) -> io::Result<()> {
        let report = self.folder.report().and_then(|report| report.check(status, self.strict).map(|()| report));
        let report = match report {
            Ok(report) => report,
            Err(why) => {
                let engine = crate::agent::markdown::visible(&self.engine.display().to_string()).to_string();
                let why = format!("{} ({engine}) {why}, so there is no result of {}", rt::NAME, self.profile.name);
                if self.check && self.profile.tool != Some(Tool::Tests) {
                    refused(self.profile.tool.unwrap_or(Tool::Tests), why.clone());
                }
                return Err(io::Error::other(why));
            }
        };
        self.look_at(&report, status.success());
        Ok(())
    }

    fn look_at(&self, report: &rt::Report, success: bool) {
        let mut heard = std::mem::take(&mut *self.heard.lock().unwrap_or_else(PoisonError::into_inner));
        heard.end_line();
        if !self.check {
            return;
        }
        let tool = self.profile.tool.unwrap_or(Tool::Tests);
        // The tests are the user's, and their result is what counts. What they were refused explains a
        // failure, and takes nothing from the findings.
        let tests = tool == Tool::Tests;
        if tests && success {
            return;
        }
        let refused = |tool: Tool, what: String| match tests {
            true => say(&format!("tests {what}"), &format!("the tests failed, and the sandbox had refused them: {what}")),
            false => refused(tool, what),
        };
        let shown = |text: &str| crate::agent::markdown::visible(text).chars().take(200).collect::<String>();
        for (path, reason) in &report.dropped {
            // The engine also leaves out what is missing of its own base paths.
            if reason == "hidden" && self.asked.contains(path) {
                refused(tool, format!("reading {}, which is hidden", shown(path)));
            }
        }
        // On Windows a program can run with a part of its policy left out, which the engine says.
        let unheld = ["windows sandbox (", "strict mode:", "not enforced on Windows"];
        for (_, text) in report.messages.iter().filter(|(_, text)| unheld.iter().any(|sign| text.contains(sign))) {
            refused(tool, format!("{} said \"{}\"", rt::NAME, shown(text)));
        }
        let mut logged = false;
        match report.denials.as_ref().map(read_denials) {
            Some(list) => {
                logged = list.complete;
                for what in relevant(&list, self.profile.harmless, &self.reads) {
                    refused(tool, what);
                }
                if !list.complete {
                    say("coverage", "what was refused cannot be listed in full on this system");
                }
            }
            None if self.denials => say("no report", &format!("{} wrote no list of what it refused", rt::NAME)),
            None => {}
        }
        for line in &heard.failed {
            refused(tool, format!("it said \"{line}\""));
        }
        if !logged {
            for line in &heard.refused {
                refused(tool, format!("it said \"{line}\""));
            }
        }
        if !success {
            for (_, text) in report.messages.iter().filter(|(level, _)| level == "error").take(3) {
                let text = shown(text);
                let name = self.profile.name;
                say(&format!("own {text}"), &format!("{name} ended with an error, and {} said: {text}", rt::NAME));
            }
        }
    }
}

struct Observed<R> {
    errors: R,
    heard: Arc<Mutex<Heard>>,
}

impl<R: Read> Read for Observed<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let n = self.errors.read(into)?;
        self.heard.lock().unwrap_or_else(PoisonError::into_inner).take(&into[..n]);
        Ok(n)
    }
}

struct Refused {
    /// Whether all refusals are listed.
    complete: bool,
    denials: Vec<Value>,
}

fn read_denials(report: &Value) -> Refused {
    // `null`, and a system that cannot list its refusals, never mean that nothing was refused.
    let denials = report["denials"].as_array();
    let complete = report["coverage"] == "logged" && report["truncated"] != true && denials.is_some();
    Refused { complete, denials: denials.cloned().unwrap_or_default() }
}

/// What of a report may have cost a result, in words.
fn relevant(report: &Refused, harmless: &[Harmless], reads: &BTreeSet<PathBuf>) -> Vec<String> {
    let mut found = BTreeSet::new();
    for denial in &report.denials {
        let operation = denial["operation"].as_str().unwrap_or("an operation");
        let target = match (denial["path"].as_str(), denial["host"].as_str()) {
            (Some(path), _) => path.to_string(),
            (None, Some(host)) => host.to_string(),
            (None, None) => String::new(),
        };
        if harmless.iter().any(|h| operation.starts_with(h.operation) && h.at.matches(&target)) {
            continue;
        }
        // Programs look into the folders above what they work on, for settings and packages that
        // lie there. None of those is meant for this run.
        let above = |read: &PathBuf| read.starts_with(&target) && read != Path::new(&target);
        if operation.starts_with("file-read") && !target.is_empty() && reads.iter().any(above) {
            continue;
        }
        // A system names the operations in more detail, as in `file-read-data`.
        let verbs = [
            ("file-read", "reading"),
            ("file-write", "writing"),
            ("process-exec", "starting"),
            ("network-connect", "connecting to"),
            ("network-outbound", "connecting to"),
            ("network-bind", "listening on"),
        ];
        let verb = verbs.iter().find(|(start, _)| operation.starts_with(start)).map_or(operation, |(_, verb)| verb);
        let target: String = crate::agent::markdown::visible(&target).chars().take(200).collect();
        found.insert(format!("{verb} {target}").trim_end().to_string());
    }
    found.into_iter().take(MAX_REFUSALS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_errors_of_the_tool_pass_as_they_are_and_are_looked_at() {
        let said = "safer-exec: a line of the tool\nastgen failed for a.js\nhalf\nopen /x: operation not permitted";
        let heard: Arc<Mutex<Heard>> = Arc::default();
        let mut observed = Observed { errors: said.as_bytes(), heard: heard.clone() };
        let mut left = Vec::new();
        let mut piece = [0; 3];
        while let n @ 1.. = observed.read(&mut piece).unwrap() {
            left.extend_from_slice(&piece[..n]);
        }
        assert_eq!(left, said.as_bytes());
        let mut heard = heard.lock().unwrap();
        heard.end_line();
        assert_eq!(heard.failed, ["astgen failed for a.js".to_string()].into());
        assert_eq!(heard.refused, ["open /x: operation not permitted".to_string()].into());
        let long = vec![b'x'; 3 * MAX_LINE];
        heard.take(&long);
        assert!(heard.line.len() < MAX_LINE);
    }

    #[test]
    fn the_line_of_cmd_is_taken_apart_for_the_engine() {
        let given = vec![OsString::from(r#"/D /S /C "node "a b.js"""#)];
        assert_eq!(for_cmd(given), ["/D", "/S", "/C", r#"node "a b.js""#].map(OsString::from));
        let other = vec![OsString::from("-c"), OsString::from("make")];
        assert_eq!(for_cmd(other.clone()), other);
    }

    #[test]
    fn the_compiler_cache_of_the_developer_tools_costs_nothing() {
        let denials = vec![
            serde_json::json!({"operation": "file-write-create", "path": "/private/var/folders/a/b/T/xcrun_db-1a2b"}),
            serde_json::json!({"operation": "file-read-data", "path": "/private/var/folders/a/b/T/xcrun_db"}),
        ];
        let report = Refused { complete: true, denials };
        for tool in [Tool::Atom, Tool::Cdxgen, Tool::Golem, Tool::Tests] {
            let harmless = crate::shared::sandbox::profile(tool).harmless;
            assert!(relevant(&report, harmless, &BTreeSet::new()).is_empty(), "{tool:?}");
        }
    }

    #[test]
    fn the_tests_get_a_temp_folder_for_java_before_the_options_of_the_user() {
        let work = Path::new("/w k");
        assert_eq!(java_temp_options(work, None), "\"-Djava.io.tmpdir=/w k\"");
        let both = java_temp_options(work, Some(&"-Xmx1g".to_string()));
        assert_eq!(both, "\"-Djava.io.tmpdir=/w k\" -Xmx1g");
    }

    #[test]
    fn a_refusal_that_is_known_to_cost_nothing_is_left_out() {
        let denials = vec![
            serde_json::json!({"operation": "file-write-data", "path": "/dev/tty"}),
            serde_json::json!({"operation": "file-read-data", "path": "/x/.npmrc"}),
            serde_json::json!({"operation": "network-connect", "host": "example.org"}),
            serde_json::json!({"operation": "file-read-data", "path": "/a"}),
        ];
        let report = Refused { complete: true, denials };
        let profile = crate::shared::sandbox::profile(Tool::Atom);
        let reads = ["/a/b".into()].into();
        assert_eq!(relevant(&report, profile.harmless, &reads), ["connecting to example.org", "reading /x/.npmrc"]);
    }
}
