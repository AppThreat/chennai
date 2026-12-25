//! Turning one program that chennai starts into the command that runs it in its sandbox, and seeing
//! afterwards what it was refused.

use super::grants::{self, Grants, Host, Request};
use super::profiles::{Harmless, Profile};
use super::safer::{self, Level, SaferExec};
use super::{Mode, refused, say};
use crate::shared::run::{self, Tool};
use serde_json::Value;
use crate::shared::context::{self, ProjectContext};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};

/// The most refusals of one run that are kept.
const MAX_REFUSALS: usize = 30;
/// The most of a report of refusals that is read.
const MAX_REPORT: u64 = 8 * 1024 * 1024;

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
    if mode == Mode::Require
        && let Some(why) = safer.missing_for_all()
    {
        return without(&why);
    }
    let program = program_of(plain.command)?;
    let work = run::temp_dir(&format!("sandbox-{}", profile.name.replace(' ', "-")))?;
    for folder in ["home", "bundle", "dotnet"] {
        std::fs::create_dir(work.path().join(folder))?;
    }
    if cfg!(windows) {
        std::fs::create_dir_all(work.path().join("home").join("AppData").join("Roaming"))?;
    }
    // Beside the folder that the program writes, so that it cannot write its own report.
    let report = run::temp_dir("denials")?;
    let project = super::project();
    let host = Host::here(project.clone());
    let env: Vec<String> = plain
        .command
        .get_envs()
        .filter_map(|(name, value)| value.and(name.to_str()).map(str::to_string))
        .collect();
    let writes: Vec<PathBuf> = plain.writes.to_vec();
    let request = Request { profile, program: &program, reads: plain.reads, writes: &writes, env: &env, work: work.path() };
    let grants = grants::grants(&host, &request).map_err(|why| {
        io::Error::other(format!("{} cannot be put into a sandbox: {why}", profile.name))
    })?;
    if let Some(cache) = grants.set.get("GOCACHE") {
        std::fs::create_dir_all(cache)?;
    }
    let denials = (profile.check && plain.check && safer.denials).then(|| report.path().join("denials.json"));
    let cwd = match plain.command.get_current_dir() {
        Some(dir) => std::path::absolute(dir)?,
        // chennai's own folder is often the project or the home folder, which is not to be granted.
        None => work.path().to_path_buf(),
    };
    let strict = safer.level == Level::Full;
    let mut grants = grants;
    // With only part of the isolation there is no `/proc` of its own, and a program built with GraalVM
    // needs one to start.
    if cfg!(target_os = "linux") && !strict && profile.graal {
        grants.reads.insert("/proc".into());
    }

    let mut preload = None;
    if profile.starts_atom {
        let file = report.path().join("atom-temp.cjs");
        std::fs::write(&file, ATOM_PRELOAD)?;
        grants.reads.insert(grants::resolved(&file));
        let quoted = grants::resolved(&file).display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
        preload = Some(format!("--require=\"{quoted}\""));
    }
    if let Some(preload) = preload {
        // For what runs in the sandbox only: safer-exec is a script of Node.js too.
        grants.set.insert("NODE_OPTIONS".into(), preload.into());
        // safer-exec drops it unless it is named, because it loads code. This one is chennai's.
        grants.pass.insert("NODE_OPTIONS".into());
    }
    // The tests of a project may use Java, which makes temp files in `/tmp` whatever `TMPDIR` says.
    // What the user set stays, and comes after, so that it decides.
    if profile.tool == Some(Tool::Tests) {
        let said = java_temp_options(work.path(), host.vars.get("JAVA_TOOL_OPTIONS"));
        grants.set.insert("JAVA_TOOL_OPTIONS".into(), said.into());
        grants.pass.insert("JAVA_TOOL_OPTIONS".into());
    }
    let mut options = options(safer, &grants, strict, &cwd, plain.input, denials.as_deref());
    // Many tests start a server and talk to it. On Linux the loopback interface of a full sandbox is
    // its own. On macOS it is that of the machine, with the services that the user runs.
    if cfg!(target_os = "linux") && profile.tool == Some(Tool::Tests) && strict {
        options.insert(0, "--allow-loopback".into());
    }
    let mut command = safer::start(&safer.program, project.as_deref());
    command.current_dir(&cwd);
    for (name, value) in plain.command.get_envs() {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    command.args(options).arg("--").arg(&program);
    let mut arguments = arguments(profile, plain, work.path())?;
    if cfg!(windows) && profile.tool == Some(Tool::Tests) {
        arguments = for_cmd(arguments);
    }
    command.args(arguments);
    let reads = grants.reads;
    let after = After {
        context: context::current_or_user(),
        profile,
        check: plain.check,
        heard: Arc::default(),
        reads,
        denials,
        _folders: (work, report),
    };
    Ok(Some(Wrapped { command, after }))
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

/// The tests are given to cmd as one raw line, `/D /S /C "command"`. safer-exec writes the line of cmd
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

/// The options of safer-exec for these grants.
pub(super) fn options(
    safer: &SaferExec,
    grants: &Grants,
    strict: bool,
    cwd: &Path,
    input: bool,
    denials: Option<&Path>,
) -> Vec<OsString> {
    let mut options: Vec<OsString> =
        ["--timeout=0", "--disable-network", "--deny-persistence-writes"].map(OsString::from).to_vec();
    let mut flag = |on: bool, name: &str| {
        if on {
            options.push(name.into());
        }
    };
    flag(strict && safer.strict, "--strict");
    flag(safer.no_default_tmp, "--no-default-tmp");
    flag(safer.no_registry_settings, "--no-registry-settings");
    flag(grants.hidden, "--allow-hidden");
    flag(grants.block_fork, "--block-fork");
    flag(input && safer.stdin, "--stdin");
    let mut with = |name: &str, value: &OsStr| {
        let mut option = OsString::from(format!("--{name}="));
        option.push(value);
        options.push(option);
    };
    with("cwd", cwd.as_os_str());
    grants.reads.iter().for_each(|p| with("read-path", p.as_os_str()));
    grants.writes.iter().for_each(|p| with("write-path", p.as_os_str()));
    grants.starts.iter().flatten().for_each(|p| with("allow-exec", p.as_os_str()));
    for name in &grants.pass {
        with("allow-envs", name.as_ref());
    }
    for (name, value) in &grants.set {
        let mut pair = OsString::from(format!("{name}="));
        pair.push(value);
        with("env", &pair);
    }
    if let Some(file) = denials {
        with("denials-output-file", file.as_os_str());
    }
    options
}

/// What was read from the errors of a wrapped program.
#[derive(Default)]
pub struct Heard {
    /// The errors of safer-exec itself.
    own: Vec<String>,
    /// Lines of the program that show that something it needs was not there.
    failed: BTreeSet<String>,
    /// Lines of the program that can come from a refusal.
    refused: BTreeSet<String>,
}

pub struct After {
    /// What was refused belongs to the project that the program was started for, also when another
    /// thread waits for it.
    context: Arc<ProjectContext>,
    profile: &'static Profile,
    check: bool,
    heard: Arc<Mutex<Heard>>,
    /// What it could read.
    reads: BTreeSet<PathBuf>,
    denials: Option<PathBuf>,
    _folders: (tempfile::TempDir, tempfile::TempDir),
}

impl After {
    /// The errors of the program without the lines of safer-exec.
    pub fn filter<R: Read + Send + 'static>(&self, errors: R) -> impl Read + Send + use<R> {
        Filtered { errors: BufReader::new(errors), heard: self.heard.clone(), line: Vec::new(), given: 0 }
    }

    /// The program has ended by itself.
    pub fn finish(&self, success: bool) {
        self.context.run(|| self.judge(success));
    }

    fn judge(&self, success: bool) {
        let heard = std::mem::take(&mut *self.heard.lock().unwrap_or_else(PoisonError::into_inner));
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
        let listed = self.denials.as_deref().map(read_report);
        let mut logged = false;
        match listed {
            Some(Some(report)) => {
                logged = report.complete;
                for what in relevant(&report, self.profile.harmless, &self.reads) {
                    refused(tool, what);
                }
                if !report.complete {
                    say("coverage", "what was refused cannot be listed in full on this system");
                }
            }
            Some(None) => say("no report", "safer-exec wrote no list of what it refused"),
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
            for line in heard.own.iter().take(3) {
                say(&format!("own {line}"), &format!("{} ended with an error, and safer-exec said: {line}", self.profile.name));
            }
        }
    }
}

struct Report {
    /// Whether all refusals are listed.
    complete: bool,
    denials: Vec<Value>,
}

fn read_report(file: &Path) -> Option<Report> {
    let mut text = String::new();
    std::fs::File::open(file).ok()?.take(MAX_REPORT).read_to_string(&mut text).ok()?;
    let report: Value = serde_json::from_str(&text).ok()?;
    // `null`, and a system that cannot list its refusals, never mean that nothing was refused.
    let denials = report["denials"].as_array();
    let complete = report["coverage"] == "logged" && report["truncated"] != true && denials.is_some();
    Some(Report { complete, denials: denials.cloned().unwrap_or_default() })
}

/// What of a report may have cost a result, in words.
fn relevant(report: &Report, harmless: &[Harmless], reads: &BTreeSet<PathBuf>) -> Vec<String> {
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

struct Filtered<R> {
    errors: BufReader<R>,
    heard: Arc<Mutex<Heard>>,
    line: Vec<u8>,
    given: usize,
}

impl<R: Read> Read for Filtered<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        while self.given == self.line.len() {
            self.line.clear();
            self.given = 0;
            if self.errors.read_until(b'\n', &mut self.line)? == 0 {
                return Ok(0);
            }
            sort_out(&mut self.line, &mut self.heard.lock().unwrap_or_else(PoisonError::into_inner));
        }
        let n = into.len().min(self.line.len() - self.given);
        into[..n].copy_from_slice(&self.line[self.given..self.given + n]);
        self.given += n;
        Ok(n)
    }
}

/// Take what safer-exec wrote out of a line, and note what the rest shows.
fn sort_out(line: &mut Vec<u8>, heard: &mut Heard) {
    let text = String::from_utf8_lossy(line).trim_end().to_string();
    if let Some(at) = text.find("[safer-exec] ") {
        if text[at..].starts_with("[safer-exec] Error") {
            heard.own.push(text[at..].to_string());
        }
        // The program can have written the start of the line without ending it.
        let keep = String::from_utf8_lossy(line).find("[safer-exec] ").unwrap_or(0);
        line.truncate(keep);
        return;
    }
    if let Some(rest) = text.strip_prefix("safer-exec: ") {
        // On Windows the program was not started, or not held, so its result is missing something.
        let unheld = ["windows sandbox (", "strict mode:", "not enforced on Windows"];
        if unheld.iter().any(|sign| rest.contains(sign)) && heard.failed.len() < MAX_REFUSALS {
            heard.failed.insert(crate::agent::markdown::visible(&text).chars().take(200).collect());
        }
        if !rest.starts_with("warning: ") {
            heard.own.push(text.clone());
        }
        line.clear();
        return;
    }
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
    if failed.iter().any(|sign| text.contains(sign)) && heard.failed.len() < MAX_REFUSALS {
        heard.failed.insert(clipped());
    } else if denied.iter().any(|sign| text.contains(sign)) && heard.refused.len() < MAX_REFUSALS {
        heard.refused.insert(clipped());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filtered(said: &str) -> (String, Heard) {
        let heard: Arc<Mutex<Heard>> = Arc::default();
        let mut left = String::new();
        let errors = BufReader::new(io::Cursor::new(said.as_bytes().to_vec()));
        Filtered { errors, heard: heard.clone(), line: Vec::new(), given: 0 }.read_to_string(&mut left).unwrap();
        let heard = std::mem::take(&mut *heard.lock().unwrap());
        (left, heard)
    }

    #[test]
    fn the_lines_of_safer_exec_are_taken_out_and_those_of_the_tool_stay() {
        let said = "safer-exec: warning: w\nreal message\nsafer-exec: binary not found\nhalf[safer-exec] Command exited with code 7\n\
                    astgen failed for a.js\nopen /x: operation not permitted\n";
        let (left, heard) = filtered(said);
        assert_eq!(left, "real message\nhalfastgen failed for a.js\nopen /x: operation not permitted\n");
        assert_eq!(heard.own, ["safer-exec: binary not found"]);
        assert_eq!(heard.failed, ["astgen failed for a.js".to_string()].into());
        assert_eq!(heard.refused, ["open /x: operation not permitted".to_string()].into());
    }

    #[test]
    fn the_line_of_cmd_is_taken_apart_for_safer_exec() {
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
        let report = Report { complete: true, denials };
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
        let report = Report { complete: true, denials };
        let profile = crate::shared::sandbox::profile(Tool::Atom);
        let reads = ["/a/b".into()].into();
        assert_eq!(relevant(&report, profile.harmless, &reads), ["connecting to example.org", "reading /x/.npmrc"]);
    }
}
