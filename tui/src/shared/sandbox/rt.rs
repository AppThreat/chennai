//! The client of safer-exec-rt, the engine of safer-exec: finding it, asking what it can do, writing
//! the configuration of a run and reading the report of it. The interface is contract 2, which is
//! described in the folder `contract` of safer-exec.

use super::grants::Host;
use super::profiles::Profile;
use crate::shared::programs::{self, RealPath};
use crate::shared::run;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// The variable that names the engine.
pub const VARIABLE: &str = "SAFER_EXEC_RT_CMD";
/// The variable that named the command line of safer-exec, which chennai does not use.
const REPLACED: &str = "SAFER_EXEC_CMD";
pub const NAME: &str = "safer-exec-rt";
/// The contract that is spoken with the engine.
pub const CONTRACT: u64 = 2;
/// The versions of the packages of the engine that `chennai setup` installs.
const MAJOR: &str = "^2";
const INSTALL: &str = "run `chennai setup`, or set SAFER_EXEC_RT_CMD to a safer-exec-rt with contract 2";
/// The most of a report that is read. A longer one is not taken.
const MAX_REPORT: u64 = 8 * 1024 * 1024;
/// How long the engine has to say what it can do, and to run a program that does nothing.
const PROBE_LIMIT: Duration = Duration::from_secs(60);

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
    pub level: Level,
}

impl SaferExec {
    /// Why the tool of `profile` cannot run in it, or `None`.
    pub fn cannot_hold(&self, profile: &Profile) -> Option<String> {
        // Java asks for the real path of a file by looking into every folder above it, which a Windows
        // container refuses. atom then ends well with no code in the atom, and cdxgen starts atom.
        (cfg!(windows) && profile.graal).then(|| {
            "Java cannot resolve the path of a file in a Windows container, so files would be left out".into()
        })
    }

    /// What `chennai doctor` adds about it.
    pub fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        match &self.level {
            Level::Full => {}
            Level::Reduced(why) | Level::None(why) => notes.push(why.clone()),
        }
        if cfg!(windows) && self.level == Level::Full {
            notes.push(
                "on Windows a program in the sandbox may start any program that it can read, which includes those \
                 of Windows"
                    .into(),
            );
        }
        notes
    }
}

// ---------------------------------------------------------------------------
// Finding the engine
// ---------------------------------------------------------------------------

/// The name of the npm package that holds the engine of this machine.
pub fn package() -> Option<String> {
    let system = match std::env::consts::OS {
        "macos" => "darwin",
        "linux" => "linux",
        "windows" => "windows",
        _ => return None,
    };
    let processor = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return None,
    };
    Some(format!("@cdxgen/safer-exec-{system}-{processor}"))
}

/// What `chennai setup` asks npm to install.
pub fn package_to_install() -> Option<String> {
    package().map(|name| format!("{name}@{MAJOR}"))
}

/// The `node_modules` folders of global npm installations that `PATH` leads to, outside of the
/// project.
pub fn global_modules(project: Option<&Path>) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    let path = programs::path_outside(project).unwrap_or_default();
    for folder in std::env::split_paths(&path) {
        if cfg!(windows) {
            found.push(folder.join("node_modules"));
        } else if folder.file_name() == Some(OsStr::new("bin")) {
            found.extend(folder.parent().map(|prefix| prefix.join("lib").join("node_modules")));
        }
    }
    // Where npm itself is installed, for a prefix whose programs are linked from elsewhere.
    let npm = programs::on_path("npm").and_then(|npm| npm.real_path().ok());
    let own = npm.as_deref().and_then(|npm| npm.ancestors().find(|a| a.file_name() == Some(OsStr::new("node_modules"))));
    found.extend(own.map(Path::to_path_buf));
    if cfg!(windows) {
        found.extend(crate::shared::environment::var_os("APPDATA").map(|d| PathBuf::from(d).join("npm").join("node_modules")));
    }
    found.retain(|folder| folder.is_absolute());
    found
}

/// The engine of the package of this machine below one of the folders `modules`: installed by itself,
/// as `chennai setup` does it, or as a part of a global `@cdxgen/safer-exec`.
fn packaged(modules: &[PathBuf], of_safer_exec: bool) -> Option<PathBuf> {
    let package = package()?;
    modules.iter().find_map(|folder| {
        let folder = match of_safer_exec {
            true => folder.join("@cdxgen").join("safer-exec").join("node_modules"),
            false => folder.clone(),
        };
        let engine = package.split('/').fold(folder, |all, part| all.join(part));
        let engine = engine.join("bin").join(format!("{NAME}{}", std::env::consts::EXE_SUFFIX));
        engine.is_file().then_some(engine)
    })
}

/// Let the engine that npm has installed be started. The package does not name it as a program, so
/// npm does not have to have made it one.
pub fn make_startable() {
    #[cfg(unix)]
    if let Some(engine) = packaged(&global_modules(super::project().as_deref()), false) {
        use std::os::unix::fs::PermissionsExt;
        if engine.metadata().is_ok_and(|m| m.permissions().mode() & 0o111 == 0) {
            let _ = std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o755));
        }
    }
}

/// Where the engine may come from, in the order in which it is looked for.
#[derive(Default)]
pub(super) struct Places {
    pub variable: Option<PathBuf>,
    pub installed: Option<PathBuf>,
    pub on_path: Option<PathBuf>,
    pub of_safer_exec: Option<PathBuf>,
}

/// The first of `places`, never one that lies in `project`.
fn locate(places: Places, project: Option<&Path>) -> Result<PathBuf, String> {
    let found = match places.variable {
        Some(named) => programs::startable(&named)
            .ok_or_else(|| format!("{VARIABLE} names no program: {}", named.display()))?,
        None => places
            .installed
            .or(places.on_path)
            .or(places.of_safer_exec)
            .ok_or_else(|| format!("{NAME} was not found; {INSTALL}"))?,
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
    // Windows gives a batch file to cmd, which reads the arguments again.
    if cfg!(windows) && !found.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        return Err(format!("{} is not an .exe file, so it is not taken for {NAME}", found.display()));
    }
    Ok(found)
}

pub(super) fn find(project: Option<&Path>) -> Result<SaferExec, String> {
    if crate::shared::environment::var_os(REPLACED).is_some_and(|v| !v.is_empty()) {
        super::say(REPLACED, &format!("{REPLACED} is not used any more; {VARIABLE} names {NAME}"));
    }
    let modules = global_modules(project);
    let places = Places {
        variable: crate::shared::environment::var_os(VARIABLE).filter(|v| !v.is_empty()).map(PathBuf::from),
        installed: packaged(&modules, false),
        on_path: programs::on_path(NAME),
        of_safer_exec: packaged(&modules, true),
    };
    find_from(places, project)
}

pub(super) fn find_from(places: Places, project: Option<&Path>) -> Result<SaferExec, String> {
    let program = locate(places, project)?;
    let version = describe(&program, project)?;
    let level = level(&program, project);
    Ok(SaferExec { program, version, level })
}

/// The version of the engine, when it speaks the contract.
fn describe(program: &Path, project: Option<&Path>) -> Result<String, String> {
    let mut command = self::command(program, project);
    command.arg("--describe");
    let ran = limited(&mut command).map_err(|e| format!("{} does not start: {e}", program.display()))?;
    let about: Value = serde_json::from_slice(&ran.stdout).unwrap_or_default();
    let holds = |key: &str, wanted: Value| about[key].as_array().is_some_and(|all| all.contains(&wanted));
    let version = about["version"].as_str();
    match version {
        Some(version)
            if ran.status.success()
                && holds("contracts", CONTRACT.into())
                && holds("features", "config-file".into())
                && holds("features", "report-file".into()) =>
        {
            Ok(crate::agent::markdown::visible(version).chars().take(60).collect())
        }
        _ => Err(format!(
            "{} has no contract {CONTRACT} of safer-exec, so it is too old or not {NAME}; {INSTALL}",
            program.display()
        )),
    }
}

/// The engine as chennai starts it: without the keys of the user, and with a `PATH` that does not lead
/// into the project.
pub(super) fn command(program: &Path, project: Option<&Path>) -> Command {
    let mut command = Command::new(program);
    command.stdin(Stdio::null()).current_dir(std::env::temp_dir());
    crate::shared::console::without_window(&mut command);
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

struct Ran {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Run the engine for a question about itself, and end it when it does not answer in time.
fn limited(command: &mut Command) -> io::Result<Ran> {
    let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        let (send, read) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            if let Some(pipe) = pipe {
                let _ = pipe.take(MAX_REPORT).read_to_end(&mut kept);
            }
            let _ = send.send(kept);
        });
        read
    };
    let stdout = drain(child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let stderr = drain(child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() > PROBE_LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("it did not answer"));
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    // What the engine left behind would hold the pipes open.
    let read = |from: std::sync::mpsc::Receiver<Vec<u8>>| from.recv_timeout(Duration::from_secs(5)).unwrap_or_default();
    Ok(Ran { status, stdout: read(stdout), stderr: read(stderr) })
}

// ---------------------------------------------------------------------------
// The configuration and the report of a run
// ---------------------------------------------------------------------------

/// The configuration of one run: the fields of the contract that chennai uses.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    pub contract: u64,
    pub cmd: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub read_paths: Vec<String>,
    pub write_paths: Vec<String>,
    pub working_dir: String,
    pub disable_network: bool,
    pub allow_loopback: bool,
    pub deny_persistence_writes: bool,
    pub no_default_tmp: bool,
    pub strict: bool,
    pub allow_hidden: bool,
    pub block_fork: bool,
    /// Keeps a process of the engine as the first one of the sandbox on Linux. The kernel does not end the
    /// first process of a sandbox by its own abort, so that a tool that crashes could run forever.
    pub use_reaper: bool,
    /// Empty when the program may start what it can read.
    pub allow_exec: Vec<String>,
    pub allow_envs: Vec<String>,
    pub report_denials: bool,
    /// `inherit` when the program is given its input, else `null`.
    pub stdin: &'static str,
    pub timeout_ms: u64,
    pub die_with_parent: bool,
    pub new_session: bool,
    #[serde(rename = "setUpDev")]
    pub set_up_dev: bool,
    /// `false` keeps programs from the libraries and files of cryptography.
    pub allow_crypto: bool,
    pub report_file: String,
}

impl Config {
    /// A run of `cmd` without a network, with what keeps it apart from chennai and ends it with it.
    pub fn new(cmd: String, working_dir: String, report_file: String) -> Config {
        Config {
            contract: CONTRACT,
            cmd,
            args: Vec::new(),
            env: BTreeMap::new(),
            read_paths: Vec::new(),
            write_paths: Vec::new(),
            working_dir,
            disable_network: true,
            allow_loopback: false,
            deny_persistence_writes: true,
            no_default_tmp: true,
            strict: false,
            allow_hidden: false,
            block_fork: false,
            use_reaper: cfg!(target_os = "linux"),
            allow_exec: Vec::new(),
            allow_envs: Vec::new(),
            report_denials: false,
            stdin: "null",
            timeout_ms: 0,
            die_with_parent: true,
            new_session: true,
            set_up_dev: true,
            allow_crypto: true,
            report_file,
        }
    }
}

/// `value` as JSON can hold it. A path that is not UTF-8 would be another path in the configuration.
pub fn text(value: impl AsRef<OsStr>) -> Result<String, String> {
    value.as_ref().to_str().map(str::to_string).ok_or_else(|| {
        let shown = value.as_ref().to_string_lossy();
        format!(
            "{} is not UTF-8, so it cannot be named in the configuration of the sandbox",
            crate::agent::markdown::visible(&shown)
        )
    })
}

/// The private folder of one run, which holds the configuration and the report. The program in the
/// sandbox is not allowed to write into it. It goes with the value.
pub struct Folder {
    // The file is closed before the folder is removed.
    report: File,
    report_path: PathBuf,
    path: PathBuf,
    _folder: tempfile::TempDir,
}

impl Folder {
    pub fn new() -> io::Result<Folder> {
        let folder = run::temp_dir("sandbox-run")?;
        #[cfg(unix)]
        std::fs::set_permissions(folder.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        // The engine does not follow links, and the temp folder of macOS lies behind one.
        let path = folder.path().real_path()?;
        let report_path = path.join("report.jsonl");
        let report = private(&report_path)?;
        Ok(Folder { report, report_path, path, _folder: folder })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn report_path(&self) -> &Path {
        &self.report_path
    }

    /// Write the configuration and return the argument that names it to the engine.
    pub fn configure(&self, config: &Config) -> io::Result<OsString> {
        let file = self.path.join("config.json");
        private(&file)?.write_all(&serde_json::to_vec(config)?)?;
        let mut argument = OsString::from("--config-file=");
        argument.push(file);
        Ok(argument)
    }

    /// What the engine has reported.
    pub fn report(&self) -> Result<Report, String> {
        let mut file = &self.report;
        let mut text = String::new();
        file.rewind()
            .and_then(|()| file.take(MAX_REPORT + 1).read_to_string(&mut text))
            .map_err(|e| format!("wrote a report that cannot be read ({e})"))?;
        if text.len() as u64 > MAX_REPORT {
            return Err("wrote a report that is too long".into());
        }
        Report::parse(&text)
    }
}

/// A new file that only the user can read and write.
fn private(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// How the engine says that the run ended.
#[derive(Debug, PartialEq, Eq)]
pub struct Exit {
    /// The command was not started, or its result is not known.
    pub by_engine: bool,
    pub code: i64,
    pub signalled: bool,
    pub timed_out: bool,
}

/// What the engine says that it applied.
#[derive(Debug)]
pub struct Isolation {
    pub full: bool,
    /// The protections that are missing, by their names in the contract.
    pub missing: Vec<String>,
    pub notes: Vec<String>,
}

impl Isolation {
    fn why(&self) -> String {
        [&self.missing[..], &self.notes[..]].concat().join(", ")
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub isolation: Option<Isolation>,
    /// Grants that were left out, each with its reason.
    pub dropped: Vec<(String, String)>,
    /// Messages of the engine, each with its level.
    pub messages: Vec<(String, String)>,
    pub denials: Option<Value>,
    pub exit: Option<Exit>,
}

impl Report {
    /// The records of a report, one object on each line, read as the contract asks: a line counts
    /// when it was written to its end, a record that is not known is skipped, and nothing counts
    /// after the exit record. A line that is no object, or a known record that is not as the contract
    /// says, makes the whole report unusable, since it can be what says that something is missing.
    pub fn parse(text: &str) -> Result<Report, String> {
        let broken = |line: usize| format!("wrote a report that cannot be read (line {})", line + 1);
        let text = &text[..text.rfind('\n').map_or(0, |end| end + 1)];
        let strings = |value: &Value| -> Vec<String> {
            value.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
        };
        let mut report = Report::default();
        let mut lines = text.lines().enumerate().filter(|(_, line)| !line.trim().is_empty());
        let opened = lines.next().and_then(|(_, line)| serde_json::from_str::<Value>(line).ok());
        if opened.is_none_or(|first| first["report"].as_u64() != Some(CONTRACT)) {
            return Err(format!("wrote no report of contract {CONTRACT}"));
        }
        for (number, line) in lines {
            let broken = || broken(number);
            if report.exit.is_some() {
                break;
            }
            let record: Value = serde_json::from_str(line).map_err(|_| broken())?;
            let object = record.as_object().ok_or_else(broken)?;
            if let Some(isolation) = object.get("isolation") {
                let full = match isolation["level"].as_str() {
                    Some("full") => true,
                    Some("reduced") => false,
                    _ => return Err(broken()),
                };
                let [missing, notes] = ["missing", "notes"].map(|key| strings(&isolation[key]));
                if report.isolation.replace(Isolation { full, missing, notes }).is_some() {
                    return Err(broken());
                }
            } else if let Some(dropped) = object.get("dropped") {
                for entry in dropped.as_array().ok_or_else(broken)? {
                    let part = |key: &str| entry[key].as_str().map(str::to_string).ok_or_else(broken);
                    report.dropped.push((part("path")?, part("reason")?));
                }
            } else if let Some(message) = object.get("message") {
                let part = |key: &str| message[key].as_str().map(str::to_string).ok_or_else(broken);
                report.messages.push((part("level")?, part("text")?));
            } else if let Some(exit) = object.get("exit") {
                let by_engine = match exit["by"].as_str() {
                    Some("engine") => true,
                    Some("command") => false,
                    _ => return Err(broken()),
                };
                report.exit = Some(Exit {
                    by_engine,
                    code: exit["code"].as_i64().ok_or_else(broken)?,
                    signalled: !exit["signal"].is_null(),
                    timed_out: exit["timedOut"].as_bool().ok_or_else(broken)?,
                });
            } else if object.get("result").is_some_and(|result| result == "DENIALS") {
                report.denials = object.get("data").cloned();
            }
        }
        Ok(report)
    }

    /// The last errors of the engine, in one line.
    fn errors(&self) -> Option<String> {
        let errors: Vec<&str> =
            self.messages.iter().filter(|(level, _)| level == "error").map(|(_, text)| text.as_str()).collect();
        let said = errors[errors.len().saturating_sub(3)..].join("; ");
        (!said.is_empty()).then(|| crate::agent::markdown::visible(&said).chars().take(300).collect())
    }

    /// Whether the command ran as asked and its result is known, so that its exit status counts. The
    /// error continues a sentence that starts with the name of the engine.
    pub fn check(&self, status: ExitStatus, strict: bool) -> Result<(), String> {
        let because = || self.errors().map_or_else(String::new, |said| format!(": {said}"));
        let Some(exit) = &self.exit else {
            return Err(format!("ended with {status} without saying how the run ended{}", because()));
        };
        if exit.by_engine {
            return Err(format!("did not run the program, or lost its result ({status}){}", because()));
        }
        match &self.isolation {
            None => return Err("did not say how the program was isolated".into()),
            Some(isolation) if strict && !isolation.full => {
                return Err("ran the program with less than the full sandbox".into());
            }
            _ => {}
        }
        let well = exit.code == 0 && !exit.signalled && !exit.timed_out;
        if well != status.success() {
            return Err(format!("reported another result than it ended with ({status})"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// What the machine can do
// ---------------------------------------------------------------------------

/// Run `program`, which does nothing, in a sandbox, and return what was applied or why it did not run.
fn probe(engine: &Path, project: Option<&Path>, program: &Path, args: &[&str], reads: &[PathBuf], cwd: &Path, strict: bool)
-> Result<Isolation, String> {
    let folder = Folder::new().map_err(|e| e.to_string())?;
    let mut config = Config::new(text(program)?, text(cwd)?, text(folder.report_path())?);
    config.args = args.iter().map(ToString::to_string).collect();
    config.read_paths = reads.iter().filter(|p| p.exists()).map(text).collect::<Result<_, _>>()?;
    config.strict = strict;
    config.timeout_ms = PROBE_LIMIT.as_millis() as u64;
    // The program can lie in a hidden folder, as Node.js of a version manager does.
    config.allow_hidden = !reads.is_empty();
    let argument = folder.configure(&config).map_err(|e| e.to_string())?;
    let mut command = command(engine, project);
    command.arg(argument);
    let ran = limited(&mut command).map_err(|e| e.to_string())?;
    // Only the engine and a program that says nothing wrote these errors.
    let last = || {
        let said = String::from_utf8_lossy(&ran.stderr);
        let line = said.lines().rev().map(str::trim).find(|l| !l.is_empty()).unwrap_or("no message");
        crate::agent::markdown::visible(line).chars().take(300).collect::<String>()
    };
    let report = folder.report().map_err(|why| format!("{why}: {}", last()))?;
    report.check(ran.status, strict).map_err(|why| match report.exit {
        Some(_) => why,
        None => format!("{why}: {}", last()),
    })?;
    if !ran.status.success() {
        let code = report.exit.map_or(0, |e| e.code);
        // Windows says with this status that it could not load the libraries of a program.
        let said = if code as u32 == 0xC000_0142 { "STATUS_DLL_INIT_FAILED".to_string() } else { last() };
        return Err(format!("the program ended with {}: {said}", ran.status));
    }
    report.isolation.ok_or_else(|| "no isolation was reported".into())
}

/// Find out by running a program that does nothing.
fn level(engine: &Path, project: Option<&Path>) -> Level {
    let cwd = match run::temp_dir("sandbox-probe") {
        Ok(folder) => folder,
        Err(e) => return Level::None(format!("no folder for a test of the sandbox: {e}")),
    };
    if cfg!(windows) {
        return windows_level(engine, project);
    }
    let nothing = if Path::new("/usr/bin/true").is_file() { "/usr/bin/true" } else { "/bin/true" };
    let run = |strict: bool| probe(engine, project, Path::new(nothing), &[], &[], cwd.path(), strict);
    let why = match run(true) {
        Ok(applied) if applied.full => return Level::Full,
        Ok(applied) => applied.why(),
        Err(why) => why,
    };
    match run(false) {
        Ok(applied) => {
            let why = match applied.full || applied.missing.is_empty() {
                true => why,
                false => format!("missing: {}", applied.why()),
            };
            Level::Reduced(format!("the sandbox is only partly there on this machine ({why})"))
        }
        Err(why) => Level::None(format!("{NAME} cannot run a program here ({why})")),
    }
}

/// On Windows a policy is enforced in full or the program is not started, so there is no level between.
/// cmd shows that there is a container, and Node.js that the session can start programs that use the
/// desktop's libraries in one.
fn windows_level(engine: &Path, project: Option<&Path>) -> Level {
    let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let system = root.join("System32");
    let run = |program: &Path, args: &[&str], reads: &[PathBuf]| {
        match probe(engine, project, program, args, reads, &system, true) {
            Ok(applied) if applied.full => None,
            Ok(applied) => Some(format!("the sandbox is only partly there ({})", applied.why())),
            Err(why) if why.contains("STATUS_DLL_INIT_FAILED") => Some(
                "this session has no desktop (SSH, or a service), and Windows cannot start Node.js, Java or git in \
                 a container there; run chennai in a terminal of a signed-in user"
                    .to_string(),
            ),
            Err(why) => Some(format!("{NAME} cannot run a program here ({why})")),
        }
    };
    let why = run(&system.join("cmd.exe"), &["/c", "exit", "0"], &[]).or_else(|| {
        let node = programs::in_folders(&programs::path_outside(project)?, "node", true)?;
        let reads = Host::here(project.map(Path::to_path_buf)).installation(&node);
        run(&node, &["--version"], &reads)
    });
    why.map_or(Level::Full, Level::None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENED: &str = r#"{"report":2,"engine":"1.0.0"}"#;
    const FULL: &str = r#"{"isolation":{"level":"full","missing":[],"notes":[]}}"#;

    fn exit(by: &str, code: i32) -> String {
        format!(r#"{{"exit":{{"by":"{by}","code":{code},"signal":null,"timedOut":false}}}}"#)
    }

    fn status(code: i32) -> ExitStatus {
        #[cfg(unix)]
        return std::os::unix::process::ExitStatusExt::from_raw(code << 8);
        #[cfg(windows)]
        return std::os::windows::process::ExitStatusExt::from_raw(code as u32);
    }

    fn checked(lines: &[&str], code: i32, strict: bool) -> Result<(), String> {
        let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
        Report::parse(&text)?.check(status(code), strict)
    }

    #[test]
    fn only_a_complete_report_of_the_command_gives_its_status_any_meaning() {
        let well = exit("command", 0);
        assert_eq!(checked(&[OPENED, FULL, &well], 0, true), Ok(()));
        let failed = exit("command", 125);
        assert_eq!(checked(&[OPENED, FULL, &failed], 125, true), Ok(()));
        let reduced = r#"{"isolation":{"level":"reduced","missing":["user-namespaces"],"notes":[]}}"#;
        assert_eq!(checked(&[OPENED, reduced, &well], 0, false), Ok(()));
        let refused = r#"{"message":{"level":"error","text":"strict mode: no"}}"#;
        let engine = exit("engine", 125);
        let why = checked(&[OPENED, refused, &engine], 125, true).unwrap_err();
        assert!(why.contains("did not run the program") && why.contains("strict mode: no"), "{why}");
        for (lines, code, sign) in [
            (vec![], 0, "no report"),
            (vec!["garbage"], 0, "no report"),
            (vec![r#"{"report":1}"#, FULL, &well], 0, "no report"),
            (vec![OPENED, FULL], 0, "without saying how"),
            (vec![OPENED, FULL], 137, "without saying how"),
            (vec![OPENED, FULL, "garbage", &well], 0, "cannot be read"),
            (vec![OPENED, FULL, FULL, &well], 0, "cannot be read"),
            (vec![OPENED, FULL, r#"{"exit":{"by":"command"}}"#], 0, "cannot be read"),
            (vec![OPENED, &well], 0, "how the program was isolated"),
            (vec![OPENED, reduced, &well], 0, "less than the full sandbox"),
            (vec![OPENED, FULL, &well], 1, "another result"),
            (vec![OPENED, FULL, &failed], 0, "another result"),
        ] {
            let why = checked(&lines, code, true).unwrap_err();
            assert!(why.contains(sign), "{lines:?}: {why}");
        }
        // What the contract lets a later engine add, and what follows the end of the run.
        assert_eq!(checked(&[OPENED, r#"{"later":1}"#, FULL, &well, "garbage"], 0, true), Ok(()));
    }

    /// The reports of the contract, as safer-exec has them, are read as it says.
    #[test]
    fn the_reports_of_the_contract_are_read_as_it_says() {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests-data/contract/reports");
        let mut read = 0;
        for entry in std::fs::read_dir(folder).unwrap() {
            let file = entry.unwrap().path();
            if file.extension() != Some(OsStr::new("jsonl")) {
                continue;
            }
            let expected = std::fs::read(file.with_extension("json")).unwrap();
            let expected: Value = serde_json::from_slice(&expected).unwrap();
            let report = Report::parse(&std::fs::read_to_string(&file).unwrap());
            read += 1;
            if expected["error"] == true {
                // A result without an isolation record is found when the run is judged.
                let judged = report.and_then(|r| r.check(status(0), true));
                assert!(judged.is_err(), "{}", file.display());
                continue;
            }
            let report = report.unwrap_or_else(|why| panic!("{}: {why}", file.display()));
            let isolation = report.isolation.as_ref();
            let level = isolation.map(|i| if i.full { "full" } else { "reduced" });
            let missing: Vec<&String> = isolation.into_iter().flat_map(|i| &i.missing).collect();
            let dropped: Vec<Value> =
                report.dropped.iter().map(|(path, reason)| serde_json::json!({"path": path, "reason": reason})).collect();
            let exit = report.exit.as_ref();
            let exit = exit.map(|e| (e.by_engine, e.code, e.signalled, e.timed_out));
            let wanted = expected["exit"].as_object().map(|e| {
                (e["by"] == "engine", e["code"].as_i64().unwrap(), !e["signal"].is_null(), e["timedOut"] == true)
            });
            assert_eq!(
                (serde_json::json!(level), serde_json::json!(missing), Value::Array(dropped), exit),
                (expected["level"].clone(), expected["missing"].clone(), expected["dropped"].clone(), wanted),
                "{}",
                file.display()
            );
        }
        assert!(read > 10, "{read} reports");
    }

    #[test]
    fn the_engine_comes_from_the_variable_then_setup_then_path_then_safer_exec_and_never_from_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let file = |folder: &Path, name: &str| {
            let path = folder.join(format!("{name}.exe"));
            std::fs::write(&path, "").unwrap();
            path
        };
        let [variable, installed, on_path, nested] = ["a", "b", "c", "d"].map(|name| file(dir.path(), name));
        let places = |variable: Option<&PathBuf>, installed: Option<&PathBuf>, on_path: Option<&PathBuf>| Places {
            variable: variable.cloned(),
            installed: installed.cloned(),
            on_path: on_path.cloned(),
            of_safer_exec: Some(nested.clone()),
        };
        let found = |places| locate(places, Some(project.path()));
        assert_eq!(found(places(Some(&variable), Some(&installed), Some(&on_path))), Ok(variable.clone()));
        assert_eq!(found(places(None, Some(&installed), Some(&on_path))), Ok(installed));
        assert_eq!(found(places(None, None, Some(&on_path))), Ok(on_path.clone()));
        assert_eq!(found(places(None, None, None)), Ok(nested.clone()));
        let inside = file(project.path(), "e");
        for places in [places(Some(&inside), None, None), places(None, Some(&inside), Some(&on_path))] {
            assert!(found(places).unwrap_err().contains("lies in the analyzed project"));
        }
        #[cfg(unix)]
        {
            let link = dir.path().join("link.exe");
            std::os::unix::fs::symlink(&inside, &link).unwrap();
            assert!(found(places(Some(&link), None, None)).unwrap_err().contains("lies in the analyzed project"));
        }
        // A variable that names no program does not fall back to another place.
        let why = found(places(Some(&dir.path().join("gone")), None, Some(&on_path))).unwrap_err();
        assert!(why.contains(VARIABLE), "{why}");
        let why = locate(Places::default(), None).unwrap_err();
        assert!(why.contains("was not found") && why.contains("chennai setup"), "{why}");
    }

    #[test]
    fn the_engine_of_setup_is_told_from_the_one_of_safer_exec() {
        let Some(package) = package() else { return };
        let dir = tempfile::tempdir().unwrap();
        let engine = format!("{package}/bin/{NAME}{}", std::env::consts::EXE_SUFFIX);
        let nested = dir.path().join("@cdxgen/safer-exec/node_modules").join(&engine);
        std::fs::create_dir_all(nested.parent().unwrap()).unwrap();
        std::fs::write(&nested, "").unwrap();
        let modules = [dir.path().to_path_buf()];
        assert_eq!(packaged(&modules, false), None);
        assert!(packaged(&modules, true).is_some());
        let own = dir.path().join(&engine);
        std::fs::create_dir_all(own.parent().unwrap()).unwrap();
        std::fs::write(&own, "").unwrap();
        assert!(packaged(&modules, false).is_some());
    }

    #[test]
    fn the_configuration_has_the_names_of_the_contract() {
        let config = Config::new("/bin/true".into(), "/".into(), "/r".into());
        let json = serde_json::to_value(&config).unwrap();
        for (name, value) in [
            ("contract", serde_json::json!(2)),
            ("disableNetwork", true.into()),
            ("denyPersistenceWrites", true.into()),
            ("noDefaultTmp", true.into()),
            ("dieWithParent", true.into()),
            ("newSession", true.into()),
            ("setUpDev", true.into()),
            ("allowCrypto", true.into()),
            ("timeoutMs", 0.into()),
            ("stdin", "null".into()),
            ("reportFile", "/r".into()),
            ("workingDir", "/".into()),
        ] {
            assert_eq!(json[name], value, "{name}");
        }
    }

    /// Every field that can be sent is one of the schema of the contract, with its type.
    #[test]
    fn the_configuration_is_one_of_the_schema_of_the_contract() {
        let schema = include_str!("../../../tests-data/contract/config.schema.json");
        let schema: Value = serde_json::from_str(schema).unwrap();
        let mut config = Config::new("/bin/true".into(), "/".into(), "/r".into());
        config.args = vec!["a".into()];
        config.env = [("A".to_string(), "b".to_string())].into();
        let sent = serde_json::to_value(&config).unwrap();
        for (name, value) in sent.as_object().unwrap() {
            let wanted = schema["properties"][name]["type"].as_str().unwrap_or_else(|| panic!("{name} is unknown"));
            let is = match value {
                Value::Bool(_) => "boolean",
                Value::Number(_) => "integer",
                Value::String(_) => "string",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
                Value::Null => "null",
            };
            assert_eq!(is, wanted, "{name}");
        }
        for name in schema["required"].as_array().unwrap() {
            assert!(sent.get(name.as_str().unwrap()).is_some(), "{name}");
        }
        assert_eq!(schema["properties"]["stdin"]["enum"].as_array().map(|all| all.contains(&sent["stdin"])), Some(true));
    }

    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_utf8_is_not_put_into_a_configuration() {
        use std::os::unix::ffi::OsStrExt;
        let why = text(OsStr::from_bytes(b"/a/\xff")).unwrap_err();
        assert!(why.contains("not UTF-8"), "{why}");
    }

    #[cfg(unix)]
    #[test]
    fn the_files_of_a_run_are_private_its_own_and_go_with_it() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
        let [one, two] = [Folder::new().unwrap(), Folder::new().unwrap()];
        assert_ne!(one.path(), two.path());
        let config = Config::new("/bin/true".into(), "/".into(), "/r".into());
        one.configure(&config).unwrap();
        assert_eq!(mode(one.path()), 0o700);
        assert_eq!(mode(one.report_path()), 0o600);
        assert_eq!(mode(&one.path().join("config.json")), 0o600);
        let path = one.path().to_path_buf();
        drop(one);
        assert!(!path.exists() && two.path().is_dir());
    }
}
