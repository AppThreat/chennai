//! This run of chennai: its temp folder and the programs it starts.
//!
//! Everything that chennai keeps for a short time lies in one folder per process, and every program
//! is started here, so that both can be taken away again: at the end, on a signal, and, when
//! chennai was killed, by the next run.

use crate::agent::seal;
use crate::shared::context::{self, ProjectContext};
use crate::shared::places;
use crate::shared::sandbox;
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const PREFIX: &str = "chennai-run-";
/// The prefix of a temp folder that has to lie beside its target.
const BESIDE: &str = ".chennai-tmp-";
const RECORD: &str = "run.json";
const LOCK: &str = "lock";
const CONTAINERS: &str = "containers.json";
const LABEL: &str = "chennai.run";
/// The extension of the file in which a program writes its number before it runs.
const PROCESS: &str = "process";
/// How long after its note a program can have started, in seconds.
#[cfg(unix)]
const STARTED_WITHIN: i64 = 10;
/// How long a program has to end after it is asked to.
const GRACE: Duration = Duration::from_secs(2);
/// How long a removal waits for a file that is still locked.
const LOCKED: Duration = Duration::from_secs(2);
const RUNTIME_LIMIT: Duration = Duration::from_secs(10);

struct Folder {
    path: PathBuf,
    /// Held until the process ends. A run whose lock can be taken is over.
    _lock: File,
}

static FOLDER: Mutex<Option<Folder>> = Mutex::new(None);
/// The projects that this run was about, for the record of its temp folder.
static PROJECTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static CHILDREN: Mutex<Vec<Tracked>> = Mutex::new(Vec::new());
static BESIDES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static CLEANING: Mutex<()> = Mutex::new(());
/// The process is about to end, and nothing new is started.
static STOPPING: AtomicBool = AtomicBool::new(false);
static SOFT: Mutex<Option<Soft>> = Mutex::new(None);
static NOTES: AtomicU64 = AtomicU64::new(0);

fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keep a thread where it is once the process is ending. What it would do next, such as report that
/// a program failed, would be about programs that chennai itself has ended.
pub fn hold_if_stopping() {
    while STOPPING.load(Ordering::SeqCst) {
        std::thread::park();
    }
}

/// Whether the process is ending.
pub fn stopping() -> bool {
    STOPPING.load(Ordering::SeqCst)
}

// ---------------------------------------------------------------------------
// The folder of the run
// ---------------------------------------------------------------------------

/// Name the project that this thread works on from here on, which the record of the temp folder of
/// the run names too.
pub fn about(project: &Path) -> Arc<ProjectContext> {
    let context = ProjectContext::open(project);
    context.enter();
    if let Some(root) = context.root() {
        let mut projects = held(&PROJECTS);
        if !projects.iter().any(|p| p == root) {
            projects.push(root.to_path_buf());
            drop(projects);
            if let Some(folder) = held(&FOLDER).as_ref() {
                let _ = write_record(&folder.path);
            }
        }
    }
    context
}

/// The folder of this run, made on first use.
fn folder() -> io::Result<PathBuf> {
    hold_if_stopping();
    let mut folder = held(&FOLDER);
    if let Some(folder) = folder.as_ref().filter(|f| f.path.is_dir()) {
        return Ok(folder.path.clone());
    }
    let parent = places::run_temp();
    std::fs::create_dir_all(&parent)?;
    let made = new_folder(&parent)?;
    let path = made.path.clone();
    *folder = Some(made);
    #[cfg(all(test, unix))]
    sys::end_at_exit();
    Ok(path)
}

fn new_folder(parent: &Path) -> io::Result<Folder> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(PREFIX);
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let path = builder.tempdir_in(parent)?.keep();
    // The lock comes before the record, so that no other run takes a new folder for an old one.
    let lock = File::create(path.join(LOCK))?;
    let _ = lock.try_lock();
    if let Err(e) = write_record(&path) {
        drop(lock);
        let _ = patiently(|| std::fs::remove_dir_all(&path));
        return Err(e);
    }
    Ok(Folder { path, _lock: lock })
}

fn write_record(folder: &Path) -> io::Result<()> {
    let record = json!({
        "projects": held(&PROJECTS).clone(),
        "start": chrono::Utc::now().to_rfc3339(),
        "version": env!("CARGO_PKG_VERSION"),
    });
    seal::write(&folder.join(RECORD), &record.to_string()).map_err(io::Error::other)
}

/// A temp folder inside the folder of this run. It goes when it is dropped, and with the run.
pub fn temp_dir(purpose: &str) -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new().prefix(&format!("{purpose}-")).tempdir_in(folder()?)
}

/// A temp file inside the folder of this run.
pub fn temp_file(purpose: &str) -> io::Result<tempfile::NamedTempFile> {
    tempfile::Builder::new().prefix(&format!("{purpose}-")).tempfile_in(folder()?)
}

/// A temp file in `dir`, for content that is renamed to a name there and stays.
pub fn file_in(dir: &Path) -> io::Result<tempfile::NamedTempFile> {
    tempfile::NamedTempFile::new_in(dir)
}

/// A temp folder in `dir`, for what has to be on the same file system as its target. It is noted in
/// the folder of the run, so that it is removed even when it cannot be dropped.
pub fn temp_dir_beside(dir: &Path) -> io::Result<tempfile::TempDir> {
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let run = folder()?;
    let mut builder = tempfile::Builder::new();
    let made = builder.prefix(BESIDE).tempdir_in(dir)?;
    let path = std::path::absolute(made.path())?;
    let number = NOTES.fetch_add(1, Ordering::Relaxed);
    let _ = seal::write(&run.join(format!("beside-{number}.json")), &json!({ "path": path }).to_string());
    held(&BESIDES).push(path);
    Ok(made)
}

/// Copy `from` to `to` by way of a temp file beside it, so that a link at `to`, which the project can
/// have put there, is replaced and not followed.
pub fn copy_over(from: &Path, to: &Path) -> io::Result<()> {
    let folder = temp_dir_beside(to.parent().unwrap_or(Path::new(".")))?;
    let copy = folder.path().join("copy");
    std::fs::copy(from, &copy)?;
    std::fs::rename(copy, to)
}

/// Remove with `remove`, and try again for a moment where that fails. Windows keeps the files of a
/// program that was just ended locked for a short while.
fn patiently(mut remove: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    let start = Instant::now();
    loop {
        match remove().or_else(gone) {
            Err(_) if cfg!(windows) && start.elapsed() < LOCKED => std::thread::sleep(Duration::from_millis(20)),
            result => return result,
        }
    }
}

/// Remove a file that a program did not finish. A link stays.
fn remove_part(path: &Path) {
    if path.symlink_metadata().is_ok_and(|m| m.is_file() && sys::is_mine(&m)) {
        let _ = patiently(|| std::fs::remove_file(path));
    }
}

fn remove_beside(path: &Path) {
    let ours = path.file_name().is_some_and(|n| n.to_string_lossy().starts_with(BESIDE));
    if ours && own_folder(path) {
        let _ = patiently(|| std::fs::remove_dir_all(path));
    }
}

/// Whether a file belongs to the user that runs chennai. Windows has no owner to compare.
pub fn is_mine(metadata: &std::fs::Metadata) -> bool {
    sys::is_mine(metadata)
}

/// A real folder, not a link, of this user.
fn own_folder(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_dir() && sys::is_mine(&m))
}

// ---------------------------------------------------------------------------
// What earlier runs left
// ---------------------------------------------------------------------------

/// The folder of a run that is over and did not remove it.
#[derive(Debug)]
pub struct Leftover {
    pub path: PathBuf,
    pub projects: Vec<PathBuf>,
    pub bytes: u64,
}

/// The folders of runs that are over.
pub fn leftovers() -> Vec<Leftover> {
    temp_folders().iter().flat_map(|temp| leftovers_in(temp)).collect()
}

/// The folders that runs may have made their temp folder in.
fn temp_folders() -> Vec<PathBuf> {
    let (system, own) = (std::env::temp_dir(), places::run_temp());
    let second = (own != system).then_some(own);
    [system].into_iter().chain(second).collect()
}

fn leftovers_in(temp: &Path) -> Vec<Leftover> {
    let entries = std::fs::read_dir(temp).into_iter().flatten().flatten();
    entries
        .filter(|e| e.file_name().to_string_lossy().starts_with(PREFIX))
        .filter_map(|e| {
            let path = e.path();
            let (_, record) = dead_run(&path)?;
            // A run of an earlier chennai named one project.
            let projects = record["projects"].as_array().into_iter().flatten().chain([&record["project"]]);
            let projects = projects.filter_map(Value::as_str).map(PathBuf::from).collect();
            Some(Leftover { bytes: size(&path), projects, path })
        })
        .collect()
}

/// Whether another chennai of this user has programs running.
pub fn others_run() -> bool {
    let own = held(&FOLDER).as_ref().map(|f| f.path.clone());
    let entries = temp_folders().into_iter().flat_map(|temp| std::fs::read_dir(temp).into_iter().flatten().flatten());
    entries.map(|e| e.path()).any(|path| {
        let named = path.file_name().is_some_and(|n| n.to_string_lossy().starts_with(PREFIX));
        let lock = path.join(LOCK);
        let plain = named && own_folder(&path) && lock.symlink_metadata().is_ok_and(|m| m.is_file());
        // The system can name the folder in another way than this run does.
        let ours = own.as_ref().is_some_and(|own| own.file_name() == path.file_name());
        plain && !ours && File::options().write(true).open(lock).is_ok_and(|l| matches!(l.try_lock(), Err(std::fs::TryLockError::WouldBlock)))
    })
}

/// The lock and the record of the run at `path`, when it is a folder that chennai made for this
/// user and its run is over. Whoever holds the lock is the only one to remove it.
fn dead_run(path: &Path) -> Option<(File, Value)> {
    if !path.file_name()?.to_string_lossy().starts_with(PREFIX) || !own_folder(path) {
        return None;
    }
    let record: Value = match seal::read(&path.join(RECORD)) {
        Some(record) => serde_json::from_str(&record).ok()?,
        None if is_unfinished(path) => Value::Null,
        None => return None,
    };
    let lock = path.join(LOCK);
    if !lock.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return None;
    }
    let lock = File::options().write(true).open(lock).ok()?;
    lock.try_lock().ok()?;
    Some((lock, record))
}

/// Whether a run was killed while it made this folder, before the record had its seal. Such a folder
/// has nothing but the lock and what [`write_record`] writes first. The record begins after the lock
/// is taken, so a folder without any part of it can be that of a run that is just starting.
fn is_unfinished(folder: &Path) -> bool {
    let part = |name: &str| name.starts_with(&format!(".{RECORD}.")) && name.ends_with(".tmp");
    let Ok(entries) = std::fs::read_dir(folder) else { return false };
    let mut begun = false;
    for entry in entries {
        let Ok(entry) = entry else { return false };
        let Ok(name) = entry.file_name().into_string() else { return false };
        let of_record = name == RECORD || part(&name);
        // The type of an entry is that of a link itself.
        if !(of_record || name == LOCK) || !entry.file_type().is_ok_and(|t| t.is_file()) {
            return false;
        }
        begun |= of_record;
    }
    begun
}

fn size(folder: &Path) -> u64 {
    let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
    // The metadata of an entry is that of a link itself.
    entries
        .filter_map(|e| e.metadata().ok().map(|m| if m.is_dir() { size(&e.path()) } else { m.len() }))
        .sum()
}

/// Remove what a run left: its programs that still run, its containers, its temp folders.
pub fn remove_leftover(leftover: &Leftover) -> io::Result<()> {
    let path = &leftover.path;
    if path.symlink_metadata().is_err() {
        return Ok(());
    }
    let Some((lock, _)) = dead_run(path) else {
        return Err(io::Error::other(format!("{} is not the folder of a run that is over", path.display())));
    };
    let notes: Vec<(String, Value)> = std::fs::read_dir(path)?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let content = name.ends_with(".json").then(|| seal::read(&e.path())).flatten()?;
            let mut note: Value = serde_json::from_str(&content).ok()?;
            // Who a program is stands beside the note that was made before it was started.
            if let Ok(process) = seal::read_plain(&e.path().with_extension(PROCESS)) {
                note["process"] = process.trim().into();
            }
            Some((name, note))
        })
        .collect();
    let groups = || notes.iter().filter(|(n, _)| n.starts_with("group-")).map(|(_, v)| v);
    end_orphans(groups());
    // A note of a group is removed when its program ends, so these were still running.
    let parts = groups().flat_map(|note| note["unfinished"].as_array().into_iter().flatten());
    parts.filter_map(Value::as_str).for_each(|file| remove_part(Path::new(file)));
    for (_, note) in notes.iter().filter(|(n, _)| n == CONTAINERS) {
        if let Some(runtime) = note["runtime"].as_str().map(Path::new).filter(|r| is_runtime(r)) {
            remove_containers(runtime, path)?;
        }
    }
    for (_, note) in notes.iter().filter(|(n, _)| n.starts_with("beside-")) {
        if let Some(beside) = note["path"].as_str() {
            remove_beside(Path::new(beside));
        }
    }
    // The record and the lock go last, so that a removal that is stopped can be made again.
    let last = [LOCK.to_string(), RECORD.to_string(), format!("{RECORD}.seal")];
    for entry in std::fs::read_dir(path)?.flatten() {
        if last.iter().any(|name| entry.file_name() == OsStr::new(name)) {
            continue;
        }
        let folder = entry.file_type()?.is_dir();
        patiently(|| if folder { std::fs::remove_dir_all(entry.path()) } else { std::fs::remove_file(entry.path()) })?;
    }
    drop(lock);
    patiently(|| std::fs::remove_dir_all(path))
}

fn gone(error: io::Error) -> io::Result<()> {
    if error.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(error) }
}

/// Remove all leftovers. What cannot be removed is kept for the next time.
pub fn sweep() {
    for leftover in leftovers() {
        let _ = remove_leftover(&leftover);
    }
}

/// End the process groups that a run noted, when their leader is still the program that was
/// started: a number that another process has by now is never signalled.
fn end_orphans<'a>(notes: impl Iterator<Item = &'a Value>) {
    #[cfg(unix)]
    {
        let groups: std::collections::BTreeSet<u32> = notes.filter_map(orphan).collect();
        sys::end_groups(&groups.into_iter().collect::<Vec<_>>());
    }
    // A job ends with the process that holds it.
    #[cfg(not(unix))]
    let _ = notes;
}

#[cfg(unix)]
fn orphan(note: &Value) -> Option<u32> {
    if note["group"].is_null() {
        return begun_orphan(note);
    }
    let group = u32::try_from(note["group"].as_u64()?).ok()?;
    let (start, command) = sys::identity(group)?;
    let tail = note["args"].as_str().unwrap_or_default();
    // An interpreter can have replaced itself, which keeps the arguments and the time of the start.
    let same_program = note["command"] == command.as_str() || (!tail.is_empty() && command.ends_with(&format!(" {tail}")));
    (note["start"] == start.as_str() && same_program).then_some(group)
}

/// The group of a program whose run was killed before it could note who leads the group. The number
/// that the program wrote is not sealed, so it only says where to look: the process has to have the
/// arguments of the sealed note, and to have started right after that was made.
#[cfg(unix)]
fn begun_orphan(note: &Value) -> Option<u32> {
    let group = note["process"].as_str()?.parse().ok()?;
    let args = note["args"].as_str().filter(|args| !args.is_empty())?;
    let (start, command) = sys::identity(group)?;
    // The start is known to the second, and can be computed a second too early.
    let after = sys::seconds(&start)? - note["begun"].as_i64()?;
    ((-2..=STARTED_WITHIN).contains(&after) && command.ends_with(&format!(" {args}"))).then_some(group)
}

// ---------------------------------------------------------------------------
// Containers
// ---------------------------------------------------------------------------

/// The label of the containers of this run.
pub fn container_label() -> io::Result<String> {
    let folder = folder()?;
    Ok(format!("{LABEL}={}", folder.file_name().unwrap_or_default().to_string_lossy()))
}

/// Note that containers are about to be started with `runtime`, so that they are looked for.
pub fn note_containers(runtime: &Path) -> io::Result<()> {
    let note = json!({ "runtime": runtime }).to_string();
    seal::write(&folder()?.join(CONTAINERS), &note).map_err(io::Error::other)
}

fn is_runtime(program: &Path) -> bool {
    program.is_absolute() && program.file_stem().is_some_and(|n| n == "docker" || n == "podman") && program.is_file()
}

/// Remove the containers that carry the label of the run at `folder`. Images stay.
fn remove_containers(runtime: &Path, folder: &Path) -> io::Result<()> {
    let name = folder.file_name().unwrap_or_default().to_string_lossy();
    let filter = format!("label={LABEL}={name}");
    let asked = quietly(runtime, &["ps", "--all", "--quiet", "--filter", &filter])?;
    let ids: Vec<&str> = asked.split_whitespace().collect();
    if !ids.is_empty() {
        let args: Vec<&str> = ["rm", "--force"].into_iter().chain(ids).collect();
        quietly(runtime, &args)?;
    }
    Ok(())
}

/// The output of a command of a container runtime, which is not waited for without end.
fn quietly(program: &Path, args: &[&str]) -> io::Result<String> {
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    crate::shared::console::without_window(&mut command);
    let mut child = command.spawn()?;
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut out = String::new();
        if let Some(stdout) = stdout.as_mut() {
            let _ = stdout.read_to_string(&mut out);
        }
        out
    });
    let start = Instant::now();
    loop {
        match child.try_wait()? {
            Some(status) if status.success() => return Ok(reader.join().unwrap_or_default()),
            Some(status) => return Err(io::Error::other(format!("{} ended with {status}", program.display()))),
            None if start.elapsed() < RUNTIME_LIMIT => std::thread::sleep(Duration::from_millis(20)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::other(format!("{} did not answer", program.display())));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Programs
// ---------------------------------------------------------------------------

/// What chennai starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Engine,
    Atom,
    Cdxgen,
    CdxAudit,
    /// dep-scan over the SBOM and the code, which it does without the network.
    Depscan,
    /// dep-scan as it fetches its vulnerability database. It is not shown the project.
    DepscanDatabase,
    Golem,
    Rusi,
    /// rusi with the compiler, which runs the build scripts and macros of the project.
    RusiBuild,
    Kosi,
    Dosai,
    Blint,
    Git,
    Ripgrep,
    Cargo,
    Rustup,
    Npm,
    /// Docker or podman.
    Container,
    /// The program of GitHub, and git where it uses its login.
    GitHub,
    /// A parser of a language, which reads one file from its input.
    Parser,
    /// A command of the user that runs the code of the project.
    Tests,
}

/// A program that is about to be started, with what it needs besides its own installation.
///
/// Its standard input is empty unless one is given: it runs in a process group of its own, where
/// reading from the terminal would stop it.
pub struct Launch {
    /// The project that the program is started for.
    context: Option<Arc<ProjectContext>>,
    tool: Tool,
    command: Command,
    reads: Vec<PathBuf>,
    writes: Vec<PathBuf>,
    /// Files that are not whole until the program has ended.
    unfinished: Vec<PathBuf>,
    /// The streams are kept until the start, which decides which command they are given to.
    stdin: Option<Stdio>,
    stdout: Option<Stdio>,
    stderr: Option<Errors>,
    /// Whether what the program prints is a message, which goes to standard error.
    messages: bool,
    /// Nothing is read from the result, so what a sandbox refused is not asked for.
    unchecked: bool,
    /// Whether the program is chennai.
    itself: bool,
    /// A folder that the program works in and that goes when it has ended.
    scratch: Option<tempfile::TempDir>,
}

/// Where the errors of a program go. chennai has to know, because it looks at those of a program in a
/// sandbox.
pub enum Errors {
    Null,
    Piped,
    /// Those of chennai.
    Inherit,
    File(File),
}

impl From<Errors> for Stdio {
    fn from(errors: Errors) -> Stdio {
        match errors {
            Errors::Null => Stdio::null(),
            Errors::Piped => Stdio::piped(),
            Errors::Inherit => io::stderr().into(),
            Errors::File(file) => file.into(),
        }
    }
}

/// With the locale of `C` or `POSIX`, which containers have, Java cannot open a file whose name has
/// letters beyond ASCII. Returns the variable to set then, from the values of `LC_ALL`, `LC_CTYPE`
/// and `LANG`. A locale that the user chose stays.
fn locale_without_utf8(values: &[Option<String>; 3]) -> Option<&'static str> {
    let set = values.iter().position(|v| v.as_deref().is_some_and(|v| !v.is_empty()));
    let plain = set.is_none_or(|at| matches!(values[at].as_deref(), Some("C" | "POSIX")));
    plain.then_some(if set == Some(0) { "LC_ALL" } else { "LC_CTYPE" })
}

impl Launch {
    pub fn new(tool: Tool, program: &Path) -> Self {
        let mut command = Command::new(program);
        crate::shared::environment::apply(&mut command);
        // cdxgen asks dotnet for its version in CI, and .NET 11 sends usage data even then.
        command.env("DOTNET_CLI_TELEMETRY_OPTOUT", "1");
        // These run on the JVM or are built from it.
        if cfg!(target_os = "linux") && matches!(tool, Tool::Engine | Tool::Atom | Tool::Kosi) {
            let locale = ["LC_ALL", "LC_CTYPE", "LANG"].map(crate::shared::environment::var);
            if let Some(name) = locale_without_utf8(&locale) {
                command.env(name, "C.UTF-8");
            }
        }
        Launch {
            context: context::current(),
            tool,
            command,
            reads: Vec::new(),
            writes: Vec::new(),
            unfinished: Vec::new(),
            stdin: None,
            stdout: None,
            stderr: None,
            messages: false,
            unchecked: false,
            itself: false,
            scratch: None,
        }
    }

    /// chennai itself at `program`, which runs a command of its own. It applies the sandbox to what
    /// it starts, so it is not wrapped, and it gets the environment as it is.
    pub(crate) fn itself(program: &Path) -> Self {
        let mut launch = Launch::new(Tool::Git, program);
        launch.itself = true;
        if let Some(work) = places::work_dir() {
            launch.env(places::WORK_DIR_VAR, work);
        }
        launch
    }

    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.command.arg(arg);
        self
    }

    pub fn args(&mut self, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> &mut Self {
        self.command.args(args);
        self
    }

    /// An argument that is not quoted, for `cmd`, which has rules of its own for quotes.
    #[cfg(windows)]
    pub fn raw_arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        std::os::windows::process::CommandExt::raw_arg(&mut self.command, arg);
        self
    }

    pub fn env(&mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> &mut Self {
        self.command.env(name, value);
        self
    }

    pub fn env_remove(&mut self, name: impl AsRef<OsStr>) -> &mut Self {
        self.command.env_remove(name);
        self
    }

    pub fn current_dir(&mut self, dir: impl AsRef<Path>) -> &mut Self {
        self.command.current_dir(dir);
        self
    }

    pub fn stdin(&mut self, stdin: impl Into<Stdio>) -> &mut Self {
        self.stdin = Some(stdin.into());
        self
    }

    pub fn stdout(&mut self, stdout: impl Into<Stdio>) -> &mut Self {
        self.stdout = Some(stdout.into());
        self
    }

    /// What the program prints is a message for the user and not a result. It goes to standard
    /// error without its control characters, and nowhere while an interface is open.
    pub fn stdout_as_messages(&mut self) -> &mut Self {
        if crate::shared::screen_in_use() {
            self.stdout = Some(Stdio::null());
        } else {
            (self.stdout, self.messages) = (Some(Stdio::piped()), true);
        }
        self
    }

    pub fn stderr(&mut self, stderr: Errors) -> &mut Self {
        self.stderr = Some(stderr);
        self
    }

    /// A file or folder that the program reads.
    pub fn reads(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.reads.push(path.as_ref().to_path_buf());
        self
    }

    /// A file or folder that the program writes, and so may read.
    pub fn writes(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.writes.push(path.as_ref().to_path_buf());
        self
    }

    /// A file that the program writes and that a later run would read. When chennai ends before the
    /// program has, the part that is there is removed.
    pub fn unfinished(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.unfinished.push(std::path::absolute(path.as_ref()).unwrap_or_else(|_| path.as_ref().to_path_buf()));
        self
    }

    /// The program, the tool it is, and what it reads and writes.
    #[cfg(test)]
    pub fn parts(&self) -> (&Command, Tool, &[PathBuf], &[PathBuf]) {
        (&self.command, self.tool, &self.reads, &self.writes)
    }

    /// The program is only asked about itself, so what a sandbox refuses it costs no result.
    pub fn unchecked(&mut self) -> &mut Self {
        self.unchecked = true;
        self
    }

    pub fn status(&mut self) -> io::Result<ExitStatus> {
        let mut running = self.spawn()?;
        // In a sandbox the errors are read, since they can show that something was not there.
        if running.after.is_some()
            && let Some(mut errors) = running.errors.take()
        {
            let _ = io::copy(&mut errors, &mut io::sink());
        }
        running.wait()
    }

    /// Run a program whose failure is to be told. Its messages go where the caller said. While an
    /// interface is open they are kept instead, and when it fails, the line that names what went
    /// wrong is returned.
    pub fn status_and_complaint(&mut self) -> io::Result<(ExitStatus, Option<String>)> {
        if !crate::shared::screen_in_use() {
            return Ok((self.status()?, None));
        }
        self.stdout = Some(Stdio::piped());
        self.stderr = Some(Errors::Piped);
        let mut running = self.spawn()?;
        let printed = running.take_stdout().map(|from| std::thread::spawn(move || last_of(from)));
        let errors = running.take_stderr().map(|from| std::thread::spawn(move || last_of(from)));
        let status = running.wait()?;
        let said = |from: Option<std::thread::JoinHandle<String>>| from.and_then(|t| t.join().ok()).unwrap_or_default();
        let (errors, printed) = (said(errors), said(printed));
        let complaint = (!status.success())
            .then(|| crate::shared::complaint(&errors).or_else(|| crate::shared::complaint(&printed)))
            .flatten();
        Ok((status, complaint))
    }

    /// Run to the end and collect what was printed, where nothing else was given for it.
    pub fn output(&mut self) -> io::Result<Output> {
        self.stdout.get_or_insert_with(Stdio::piped);
        self.stderr.get_or_insert(Errors::Piped);
        self.spawn()?.wait_with_output()
    }

    /// [`Launch::output`] of a program that has at most `limit` to end and may print at most `most`
    /// bytes, since what it reads can come from a hostile project or server. `input` is given to it.
    /// The error is of the kind `TimedOut` or `FileTooLarge` then. Of the errors only the start is kept.
    pub(crate) fn output_within(&mut self, input: Option<Vec<u8>>, limit: Duration, most: usize) -> io::Result<Output> {
        const ERRORS: u64 = 64 * 1024;
        /// How long to wait for the end of a stream that something left behind may hold open.
        const LATE: Duration = Duration::from_secs(2);
        self.stdout = Some(Stdio::piped());
        self.stderr = Some(Errors::Piped);
        if input.is_some() {
            self.stdin = Some(Stdio::piped());
        }
        let start = Instant::now();
        let mut running = self.spawn()?;
        if let Some((input, mut stdin)) = input.zip(running.take_stdin()) {
            // The program can end before it has read all, which its status tells.
            std::thread::spawn(move || io::Write::write_all(&mut stdin, &input));
        }
        let read = |from: Option<Box<dyn Read + Send>>, most: u64| {
            let (send, receive) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut kept = Vec::new();
                let Some(mut from) = from else { return drop(send.send(Ok(kept))) };
                let read = from.by_ref().take(most).read_to_end(&mut kept).map(|_| kept);
                let _ = send.send(read);
                let _ = io::copy(&mut from, &mut io::sink());
            });
            receive
        };
        let errors = running.take_stderr();
        let errors = read(errors, ERRORS);
        let stdout = running.take_stdout().map(|out| Box::new(out) as Box<dyn Read + Send>);
        let printed = read(stdout, most as u64 + 1);
        let mut out: Option<Vec<u8>> = None;
        let status = loop {
            match &out {
                None => match printed.recv_timeout(Duration::from_millis(5)) {
                    Ok(read) => out = Some(read?),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(_) => return Err(io::Error::other("cannot read the output")),
                },
                Some(_) => std::thread::sleep(Duration::from_millis(1)),
            }
            if out.as_ref().is_some_and(|out| out.len() > most) {
                running.kill();
                return Err(io::Error::new(io::ErrorKind::FileTooLarge, "it printed too much"));
            }
            if let Some(status) = running.try_wait()? {
                break status;
            }
            if start.elapsed() > limit {
                running.kill();
                return Err(io::Error::new(io::ErrorKind::TimedOut, format!("it did not end within {} s", limit.as_secs())));
            }
        };
        let stdout = match out {
            Some(out) => out,
            None => printed.recv_timeout(LATE).map_err(|_| io::Error::other("cannot read the output"))??,
        };
        if stdout.len() > most {
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, "it printed too much"));
        }
        let stderr = errors.recv_timeout(LATE).ok().and_then(Result::ok).unwrap_or_default();
        Ok(Output { status, stdout, stderr })
    }

    /// atom, cdxgen and dep-scan leave temp files behind when they are ended, so theirs lie in the folder of
    /// the run.
    fn keep_temp_files(&mut self) {
        if !matches!(self.tool, Tool::Atom | Tool::Cdxgen | Tool::Depscan) {
            return;
        }
        let Ok(dir) = folder().map(|run| run.join("tools")) else { return };
        if std::fs::create_dir_all(&dir).is_ok() {
            for name in ["TMPDIR", "TMP", "TEMP"] {
                self.command.env(name, &dir);
            }
        }
    }

    /// Point the program at folders below the state root of the project, where it is not to write
    /// what it keeps elsewhere.
    fn keep_writes_below_state_root(&mut self) {
        if self.itself {
            return;
        }
        let Some(root) = context::current().and_then(|c| c.root().map(Path::to_path_buf)) else { return };
        let tools = places::tools(&root);
        let java = matches!(self.tool, Tool::Engine | Tool::Atom | Tool::Kosi | Tool::Cdxgen | Tool::Depscan | Tool::Tests);
        let mut java_options = Vec::new();
        if let Some(temp) = &tools.temp
            && std::fs::create_dir_all(temp).is_ok()
        {
            for name in ["TMPDIR", "TMP", "TEMP"] {
                self.command.env(name, temp);
            }
            self.writes.push(temp.clone());
            if java {
                java_options.push(format!("\"-Djava.io.tmpdir={}\"", temp.display()));
            }
        }
        let folders = [("GOCACHE", &tools.go_cache), ("CARGO_TARGET_DIR", &tools.cargo_target)];
        for (name, folder) in folders {
            if let Some(folder) = folder
                && std::fs::create_dir_all(folder).is_ok()
            {
                self.command.env(name, folder);
                self.writes.push(folder.clone());
            }
        }
        if tools.fresh_astgen && matches!(self.tool, Tool::Atom | Tool::Cdxgen | Tool::Depscan) {
            // atom parses nothing when this folder holds a parse, whatever the code is by then, so
            // each run gets an empty one.
            if let Ok(astgen) = temp_dir("astgen") {
                self.command.env("CHEN_ASTGEN_OUT", astgen.path());
                self.writes.push(astgen.path().to_path_buf());
                self.scratch = Some(astgen);
            }
            // The atom that cdxgen and dep-scan start would keep its caches in the project.
            if matches!(self.tool, Tool::Cdxgen | Tool::Depscan) {
                java_options.push("-Dchen.cache.disabled=true".into());
            }
        }
        if !java_options.is_empty() {
            let given = self.command.get_envs().find(|(name, _)| *name == "JAVA_TOOL_OPTIONS").map(|(_, v)| v);
            let given = match given {
                Some(value) => value.map(|v| v.to_string_lossy().into_owned()),
                None => crate::shared::environment::var("JAVA_TOOL_OPTIONS"),
            };
            java_options.extend(given.filter(|g| !g.is_empty()));
            self.command.env("JAVA_TOOL_OPTIONS", java_options.join(" "));
        }
    }

    pub fn spawn(&mut self) -> io::Result<Running> {
        let Some(context) = self.context.clone().or_else(context::current) else {
            return Err(io::Error::other("nothing was started, because this thread works on no project"));
        };
        context.run(|| self.spawn_here())
    }

    fn spawn_here(&mut self) -> io::Result<Running> {
        hold_if_stopping();
        self.keep_writes_below_state_root();
        let plain = sandbox::Plain {
            tool: self.tool,
            command: &self.command,
            reads: &self.reads,
            writes: &self.writes,
            input: self.stdin.is_some(),
            check: !self.unchecked,
        };
        let mut wrapped = if self.itself { None } else { sandbox::wrap(&plain)? };
        if wrapped.is_none() && !self.itself {
            self.keep_temp_files();
        }
        // What a program starts by name comes from outside of the project too, except in its tests.
        if self.tool != Tool::Tests
            && !self.command.get_envs().any(|(name, _)| name.eq_ignore_ascii_case("PATH"))
            && let Some(path) = crate::shared::programs::path_outside(sandbox::project().as_deref())
        {
            self.command.env("PATH", path);
        }
        // While an interface is open, nothing that a program says may reach the terminal.
        let quiet = crate::shared::screen_in_use();
        let (mut sandboxed, after) = wrapped.take().map(|w| (w.command, w.after)).unzip();
        let command = sandboxed.as_mut().unwrap_or(&mut self.command);
        command.stdin(self.stdin.take().unwrap_or_else(Stdio::null));
        match self.stdout.take() {
            Some(stdout) => {
                command.stdout(stdout);
            }
            None if quiet => {
                command.stdout(Stdio::null());
            }
            None => {}
        }
        let errors = match self.stderr.take().unwrap_or(Errors::Inherit) {
            Errors::Inherit if quiet => Errors::Null,
            errors => errors,
        };
        // Messages of a program can name files of the project, so what is meant for the terminal
        // goes through chennai, which takes the control characters out. In a sandbox the errors
        // come through it too, and it looks in them for refusals.
        let relayed = matches!(errors, Errors::Inherit) && !self.itself;
        let (errors, forward) = match after {
            _ if relayed => (Stdio::piped(), Some(errors)),
            Some(_) => (Stdio::piped(), (!matches!(errors, Errors::Piped)).then_some(errors)),
            None => (errors.into(), None),
        };
        command.stderr(errors);
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(command, 0);
        // A group of its own does not get Ctrl-C from the console, so chennai decides when it ends.
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(
            command,
            sys::CREATE_NEW_PROCESS_GROUP | crate::shared::console::window_flags(),
        );
        // The program can write a part of a file before this run says who leads the group, and this
        // run can be killed in between.
        let begun = Begun::note(command, &self.unfinished);
        let mut children = held(&CHILDREN);
        // The process can have begun to end while this thread waited.
        if stopping() {
            drop(children);
            hold_if_stopping();
            return Err(io::Error::other("chennai is ending"));
        }
        let scope = Scope::current();
        if scope.as_ref().is_some_and(Scope::is_over) {
            return Err(io::Error::other("the project was closed"));
        }
        let mut child = command.spawn()?;
        #[cfg(windows)]
        let job = sys::job(&child);
        children.push(Tracked {
            id: child.id(),
            itself: self.itself,
            unfinished: self.unfinished.clone(),
            scope,
            #[cfg(windows)]
            job,
        });
        drop(children);
        // A job ends what was started, so only a group is noted.
        #[cfg(unix)]
        let note = note(command, child.id());
        #[cfg(not(unix))]
        let note = None;
        let printed = self.messages.then(|| child.stdout.take()).flatten();
        let printed = printed.map(|from| forward_errors(until_ended(from, child.id()), Errors::Inherit));
        let mut errors: Option<Box<dyn Read + Send>> = match (child.stderr.take(), &after) {
            (Some(pipe), Some(after)) => Some(until_ended(after.observe(pipe), child.id())),
            (Some(pipe), None) if relayed => Some(until_ended(pipe, child.id())),
            (Some(pipe), None) => Some(Box::new(pipe)),
            (None, _) => None,
        };
        let forwarding = forward.and_then(|to| errors.take().map(|from| forward_errors(from, to)));
        Ok(Running {
            child,
            ended: false,
            note,
            _begun: begun,
            errors,
            forwarding,
            printed,
            after: after.map(Box::new),
            failed: None,
            _scratch: self.scratch.take(),
        })
    }
}

/// The errors of a program in a sandbox. What it left behind can be in a group of its own, which is
/// not ended with it, and would hold the pipe open. So the reading ends a little after the program.
#[cfg(unix)]
pub(crate) fn until_ended(mut from: impl Read + Send + 'static, program: u32) -> Box<dyn Read + Send> {
    let (send, pieces) = std::sync::mpsc::sync_channel::<Vec<u8>>(16);
    std::thread::spawn(move || {
        let mut buffer = [0; 8192];
        while let Ok(n @ 1..) = from.read(&mut buffer) {
            if send.send(buffer[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    Box::new(UntilEnded { pieces, program, ended: None, piece: io::Cursor::default() })
}

#[cfg(not(unix))]
pub(crate) fn until_ended(from: impl Read + Send + 'static, _: u32) -> Box<dyn Read + Send> {
    Box::new(from)
}

#[cfg(unix)]
struct UntilEnded {
    pieces: std::sync::mpsc::Receiver<Vec<u8>>,
    program: u32,
    /// When the program was seen to have ended.
    ended: Option<Instant>,
    piece: io::Cursor<Vec<u8>>,
}

#[cfg(unix)]
impl Read for UntilEnded {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        use std::sync::mpsc::RecvTimeoutError;
        loop {
            let n = self.piece.read(into)?;
            if n > 0 {
                return Ok(n);
            }
            if self.ended.is_none() && sys::has_exited(self.program) {
                self.ended = Some(Instant::now());
            }
            let since = self.ended.map(|at| at.elapsed());
            // What was left behind can also write without end.
            if since.is_some_and(|s| s > Duration::from_secs(10)) {
                return Ok(0);
            }
            match self.pieces.recv_timeout(Duration::from_millis(50)) {
                Ok(piece) => self.piece = io::Cursor::new(piece),
                Err(RecvTimeoutError::Disconnected) => return Ok(0),
                Err(RecvTimeoutError::Timeout) if since.is_some_and(|s| s > Duration::from_millis(500)) => return Ok(0),
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

/// The end of what a program printed, which is where it says why it stopped.
fn last_of(mut from: impl Read) -> String {
    const KEPT: usize = 64 * 1024;
    let (mut kept, mut piece) = (Vec::new(), [0; 8192]);
    while let Ok(n @ 1..) = from.read(&mut piece) {
        kept.extend_from_slice(&piece[..n]);
        if kept.len() > 2 * KEPT {
            kept.drain(..kept.len() - KEPT);
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}

/// Pass what a program says on to where its errors were to go.
fn forward_errors(mut from: Box<dyn Read + Send>, to: Errors) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut to: Box<dyn io::Write> = match to {
            Errors::File(file) => Box::new(file),
            Errors::Inherit => return crate::shared::relay_all(from),
            Errors::Null | Errors::Piped => Box::new(io::sink()),
        };
        let _ = io::copy(&mut from, &mut to);
    })
}

/// The note of a program that is about to be started and of the files that it will begin. It goes
/// when the program has ended or was not started.
struct Begun(Option<PathBuf>);

impl Begun {
    fn note(command: &mut Command, unfinished: &[PathBuf]) -> Begun {
        static NUMBER: AtomicU64 = AtomicU64::new(0);
        // A job ends what was started, so there only the files are of use.
        if cfg!(not(unix)) && unfinished.is_empty() {
            return Begun(None);
        }
        let name = format!("group-begun-{}.json", NUMBER.fetch_add(1, Ordering::Relaxed));
        let note = json!({
            "unfinished": unfinished, "args": arguments(command), "begun": chrono::Utc::now().timestamp(),
        });
        let path = folder().ok().map(|folder| folder.join(name));
        let begun = Begun(path.filter(|path| seal::write(path, &note.to_string()).is_ok()));
        #[cfg(unix)]
        if let Some(file) = begun.0.as_ref().and_then(|path| File::create(path.with_extension(PROCESS)).ok()) {
            sys::write_number_before_it_runs(command, file);
        }
        begun
    }
}

fn arguments(command: &Command) -> String {
    command.get_args().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" ")
}

impl Drop for Begun {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = std::fs::remove_file(path.with_extension(PROCESS));
            let _ = seal::remove(path);
        }
    }
}

/// Write down who leads the group, for the next run in case this one is killed.
#[cfg(unix)]
fn note(command: &Command, group: u32) -> Option<PathBuf> {
    let (start, leader) = sys::identity(group)?;
    let note = json!({
        "group": group, "start": start, "command": leader, "args": arguments(command),
    });
    let path = folder().ok()?.join(format!("group-{group}.json"));
    seal::write(&path, &note.to_string()).ok()?;
    Some(path)
}

struct Tracked {
    id: u32,
    /// A chennai, which starts programs in groups of their own.
    itself: bool,
    unfinished: Vec<PathBuf>,
    scope: Option<Scope>,
    #[cfg(windows)]
    job: Option<sys::Job>,
}

/// A program that was started. Dropping it before the program has ended ends the program with all
/// that it has started.
pub struct Running {
    child: Child,
    ended: bool,
    note: Option<PathBuf>,
    /// Goes after `drop` has ended the program.
    _begun: Begun,
    /// The errors of the program, when they are piped to the caller.
    errors: Option<Box<dyn Read + Send>>,
    /// Passes the errors of a program in a sandbox on.
    forwarding: Option<std::thread::JoinHandle<()>>,
    printed: Option<std::thread::JoinHandle<()>>,
    /// What to look at when a program in a sandbox has ended.
    after: Option<Box<sandbox::After>>,
    /// Why the run of a program in a sandbox has no result, which every wait says again.
    failed: Option<String>,
    /// The folder of [`Launch::scratch`].
    _scratch: Option<tempfile::TempDir>,
}

impl Running {
    pub(crate) fn id(&self) -> u32 {
        self.child.id()
    }

    /// Let the program go on when the scope that it was started in ends. It still ends when this
    /// is dropped.
    pub(crate) fn outlive_scope(&self) {
        if let Some(child) = held(&CHILDREN).iter_mut().find(|c| c.id == self.child.id()) {
            child.scope = None;
        }
    }

    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        self.errors.take()
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait();
        if !matches!(status, Ok(None)) {
            hold_if_stopping();
        }
        if let Ok(Some(status)) = &status {
            self.done(*status)?;
        }
        status
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.child.wait();
        hold_if_stopping();
        if let Ok(status) = &status {
            self.done(*status)?;
        }
        status
    }

    /// The program has ended by itself, and what it wrote is for the caller to judge.
    fn done(&mut self, status: ExitStatus) -> io::Result<()> {
        self.ended = true;
        // What it left behind goes at once, while the number of the group cannot belong to another.
        #[cfg(unix)]
        sys::kill_group(self.child.id());
        let unfinished = held(&CHILDREN)
            .iter_mut()
            .find(|c| c.id == self.child.id())
            .map_or_else(Vec::new, |child| std::mem::take(&mut child.unfinished));
        for forwarding in [self.forwarding.take(), self.printed.take()].into_iter().flatten() {
            let _ = forwarding.join();
        }
        if let Some(after) = self.after.take()
            && let Err(why) = after.finish(status)
        {
            // What the program wrote can be cut short, and a later run must not read it.
            unfinished.iter().for_each(|file| remove_part(file));
            self.failed = Some(why.to_string());
        }
        self.failed.as_ref().map_or(Ok(()), |why| Err(io::Error::other(why.clone())))
    }

    pub fn wait_with_output(mut self) -> io::Result<Output> {
        drop(self.child.stdin.take());
        let errors = self.errors.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut read = Vec::new();
                pipe.read_to_end(&mut read).map(|_| read)
            })
        });
        let mut stdout = Vec::new();
        if let Some(mut pipe) = self.child.stdout.take() {
            pipe.read_to_end(&mut stdout)?;
        }
        let stderr = match errors {
            Some(reader) => reader.join().map_err(|_| io::Error::other("cannot read the output"))??,
            None => Vec::new(),
        };
        let status = self.wait()?;
        Ok(Output { status, stdout, stderr })
    }

    /// End the program now, with all that it has started.
    pub fn kill(&mut self) {
        // The engine is asked first, so that it ends what runs in its sandbox, which can be a group of
        // its own.
        #[cfg(unix)]
        if self.after.is_some() {
            sys::ask_to_end(self.child.id());
            let start = Instant::now();
            while matches!(self.child.try_wait(), Ok(None)) && start.elapsed() < GRACE {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        self.end_tree();
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.ended = true;
    }

    fn end_tree(&self) {
        #[cfg(unix)]
        sys::kill_group(self.child.id());
        #[cfg(windows)]
        {
            let jobs = held(&CHILDREN);
            match jobs.iter().find(|c| c.id == self.child.id()).and_then(|c| c.job.as_ref()) {
                Some(job) => job.end(),
                None => sys::taskkill(self.child.id()),
            }
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.ended {
            self.kill();
        }
        held(&CHILDREN).retain(|c| c.id != self.child.id());
        if let Some(note) = &self.note {
            let _ = seal::remove(note);
        }
    }
}

// ---------------------------------------------------------------------------
// The end of the process
// ---------------------------------------------------------------------------

/// Ends what the run started and removes its folder when it is dropped, also by a panic.
pub struct AtEnd;

impl Drop for AtEnd {
    fn drop(&mut self) {
        end_all();
    }
}

/// End every program that still runs and remove the folder of this run. Nothing is started after
/// this, so it is only for the end of the process.
pub fn end_all() {
    STOPPING.store(true, Ordering::SeqCst);
    let _cleaning = held(&CLEANING);
    let run = held(&FOLDER).as_ref().map(|f| f.path.clone());
    let runtime = run.as_ref().and_then(|run| {
        let note: Value = serde_json::from_str(&seal::read(&run.join(CONTAINERS))?).ok()?;
        note["runtime"].as_str().map(PathBuf::from).filter(|r| is_runtime(r))
    });
    // A client that is asked to end passes that on to its container and waits for it, so the
    // containers go first. One that was still being made shows up afterwards.
    let containers = |run: &Path| runtime.as_ref().is_none_or(|r| remove_containers(r, run).is_ok());
    if let Some(run) = &run {
        containers(run);
    }
    {
        let children = held(&CHILDREN);
        #[cfg(unix)]
        sys::end_groups(&children.iter().map(|c| c.id).collect::<Vec<_>>());
        #[cfg(windows)]
        for child in children.iter() {
            match &child.job {
                Some(job) => job.end(),
                None => sys::taskkill(child.id),
            }
        }
        children.iter().flat_map(|c| &c.unfinished).for_each(|file| remove_part(file));
    }
    // A chennai that was killed here could not end what it had started.
    if held(&CHILDREN).iter().any(|c| c.itself) {
        sweep();
    }
    // The atom that a session gave this run is of no use to anyone else.
    if let Some(copy) = crate::analysis::current::atom_copy().filter(|c| c.ends_with("session.atom")) {
        remove_part(copy);
        remove_part(&crate::bom::atom_gen::left_out_path(copy));
    }
    for beside in held(&BESIDES).iter() {
        remove_beside(beside);
    }
    crate::session::finish_all();
    sandbox::print_waiting();
    let Some(run) = run else { return };
    // Containers that could not be removed are tried again by the next run.
    if !containers(&run) {
        return;
    }
    // A thread that was still writing can bring a file back.
    let start = Instant::now();
    let patience = if cfg!(windows) { LOCKED } else { Duration::from_millis(250) };
    while std::fs::remove_dir_all(&run).is_err() && run.exists() && start.elapsed() < patience {
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The programs of one project that is open in an interface which stays when the project is
/// closed, such as a window. A thread is in the scope that it entered, and what it starts belongs
/// to it.
#[derive(Debug, Clone, Default)]
pub struct Scope(Arc<AtomicBool>);

thread_local! {
    static SCOPE: std::cell::RefCell<Option<Scope>> = const { std::cell::RefCell::new(None) };
}

impl Scope {
    pub fn enter(&self) {
        SCOPE.set(Some(self.clone()));
    }

    /// Do `work` in the scope, and be where the thread was before after it.
    pub fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        struct Back(Option<Scope>);
        impl Drop for Back {
            fn drop(&mut self) {
                SCOPE.set(self.0.take());
            }
        }
        let _back = Back(SCOPE.replace(Some(self.clone())));
        work()
    }

    fn current() -> Option<Scope> {
        SCOPE.with_borrow(Clone::clone)
    }

    fn is_over(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// End the programs of the scope, with the files that they did not finish. Nothing more is
    /// started in it.
    pub fn end(&self) {
        self.0.store(true, Ordering::SeqCst);
        let (ids, unfinished) = {
            let children = held(&CHILDREN);
            let mine = || children.iter().filter(|c| c.scope.as_ref().is_some_and(|s| Arc::ptr_eq(&s.0, &self.0)));
            #[cfg(windows)]
            mine().filter_map(|c| c.job.as_ref()).for_each(sys::Job::end);
            #[cfg(windows)]
            let mine = || mine().filter(|c| c.job.is_none());
            let ids: Vec<u32> = mine().map(|c| c.id).collect();
            let unfinished: Vec<PathBuf> = mine().flat_map(|c| c.unfinished.clone()).collect();
            (ids, unfinished)
        };
        // Without the lock, because the programs get time to end, and others start and end theirs.
        #[cfg(unix)]
        sys::end_groups(&ids);
        #[cfg(windows)]
        ids.into_iter().for_each(sys::taskkill);
        unfinished.iter().for_each(|file| remove_part(file));
    }
}

/// Whether the scope of this thread has been ended.
pub(crate) fn scope_is_over() -> bool {
    Scope::current().is_some_and(|scope| scope.is_over())
}

/// `work` for a new thread, which then works on the project of the thread that asks and is in its
/// scope.
pub fn scoped<T>(work: impl FnOnce() -> T) -> impl FnOnce() -> T {
    let (scope, context) = (Scope::current(), context::current());
    move || {
        if let Some(scope) = scope {
            scope.enter();
        }
        if let Some(context) = context {
            context.enter();
        }
        work()
    }
}

/// Leave the process with `code`, like `std::process::exit`, which drops nothing.
pub fn exit(code: i32) -> ! {
    crate::events::finished(code, None);
    crate::outside::leave();
    end_all();
    std::process::exit(code)
}

struct Soft {
    cancel: Arc<AtomicBool>,
    first: Option<Instant>,
}

/// Stop as for a first Ctrl+C: a run that can stop in order does, and another one ends.
pub fn stop_now() {
    crate::events::stop_asked();
    if let Some(soft) = held(&SOFT).as_mut()
        && soft.first.is_none()
    {
        soft.first = Some(Instant::now());
        soft.cancel.store(true, Ordering::SeqCst);
        return;
    }
    exit(130);
}

/// Let the first signal set `cancel`, so that a run can stop in order. A second one ends the process.
pub fn stop_softly(cancel: &Arc<AtomicBool>) {
    *held(&SOFT) = Some(Soft { cancel: cancel.clone(), first: None });
}

/// End the programs of the run and the process on Ctrl-C, a request to terminate or a lost terminal.
/// `restore` puts the terminal back first.
pub fn handle_signals(restore: fn()) {
    #[cfg(unix)]
    let hangup_ignored = sys::is_ignored(sys::SIGHUP);
    let handler = move || {
        if let Some(soft) = held(&SOFT).as_mut() {
            match soft.first {
                None => {
                    soft.first = Some(Instant::now());
                    soft.cancel.store(true, Ordering::SeqCst);
                    // The terminal can be gone, and then there is nobody to tell.
                    let _ = io::Write::write_all(
                        &mut io::stderr(),
                        b"\nStopping. The reports are written for what was done so far; signal again to end at once.\n",
                    );
                    return;
                }
                // `timeout` signals the process and then its group, which is one request to stop.
                Some(first) if first.elapsed() <= Duration::from_secs(1) => return,
                Some(_) => {}
            }
        }
        STOPPING.store(true, Ordering::SeqCst);
        restore();
        exit(130);
    };
    if let Err(e) = ctrlc::set_handler(handler) {
        eprintln!("Cannot handle Ctrl-C: {e}");
    }
    // Under `nohup` a closed terminal is not to end the run.
    #[cfg(unix)]
    if hangup_ignored {
        sys::ignore(sys::SIGHUP);
    }
}

#[cfg(unix)]
mod sys {
    use std::os::unix::fs::MetadataExt;
    use std::time::{Duration, Instant};

    pub const SIGHUP: i32 = 1;
    const SIGKILL: i32 = 9;
    const SIGTERM: i32 = 15;
    const SIG_DFL: usize = 0;
    const SIG_IGN: usize = 1;
    const WNOHANG: i32 = 1;

    // The C library that the standard library links already.
    unsafe extern "C" {
        fn kill(process: i32, signal: i32) -> i32;
        fn waitpid(process: i32, status: *mut i32, options: i32) -> i32;
        fn waitid(kind: i32, id: u32, info: *mut [u64; 16], options: i32) -> i32;
        fn geteuid() -> u32;
        fn getpgrp() -> i32;
        fn signal(number: i32, handler: usize) -> usize;
        #[cfg(test)]
        fn atexit(call: extern "C" fn()) -> i32;
    }

    /// The tests have no `main` that removes the folder of their run.
    #[cfg(test)]
    pub fn end_at_exit() {
        extern "C" fn remove() {
            if let Some(folder) = super::held(&super::FOLDER).as_ref() {
                let _ = std::fs::remove_dir_all(&folder.path);
            }
        }
        static ONCE: std::sync::Once = std::sync::Once::new();
        // SAFETY: `remove` takes nothing and can run at any time after `main`.
        ONCE.call_once(|| unsafe {
            atexit(remove);
        });
    }

    pub fn is_mine(metadata: &std::fs::Metadata) -> bool {
        // SAFETY: the call takes nothing and cannot fail.
        metadata.uid() == unsafe { geteuid() }
    }

    pub fn is_ignored(number: i32) -> bool {
        // SAFETY: both calls set a disposition that is no function, and the second puts back the first.
        unsafe {
            let before = signal(number, SIG_DFL);
            signal(number, before);
            before == SIG_IGN
        }
    }

    pub fn ignore(number: i32) {
        // SAFETY: ignoring a signal runs no code.
        unsafe {
            signal(number, SIG_IGN);
        }
    }

    /// Signal a group. `false` when it has no process that could be signalled. The groups of the
    /// system and the one of chennai are never signalled.
    /// Whether a child has ended, without taking its status.
    pub fn has_exited(child: u32) -> bool {
        const P_PID: i32 = 1;
        const WNOHANG: i32 = 1;
        const WEXITED: i32 = 4;
        const WNOWAIT: i32 = if cfg!(target_os = "macos") { 0x20 } else { 0x0100_0000 };
        let mut info = [0; 16];
        // SAFETY: the buffer is as large as a `siginfo_t`, and all zero is one.
        let result = unsafe { waitid(P_PID, child, &mut info, WNOHANG | WEXITED | WNOWAIT) };
        // It fails for a child whose status was taken. The signal is zero while it runs.
        result != 0 || info[0] != 0
    }

    fn signal_group(group: u32, number: i32) -> bool {
        let Ok(group) = i32::try_from(group) else { return false };
        // SAFETY: the calls take numbers only.
        unsafe { group > 1 && group != getpgrp() && kill(-group, number) == 0 }
    }

    pub fn ask_to_end(group: u32) {
        signal_group(group, SIGTERM);
    }

    pub fn kill_group(group: u32) {
        signal_group(group, SIGKILL);
    }

    /// Ask the groups to end, and kill what is left of them after the grace period.
    pub fn end_groups(groups: &[u32]) {
        let mut left: Vec<u32> = groups.iter().copied().filter(|g| signal_group(*g, SIGTERM)).collect();
        let wait = |left: &mut Vec<u32>, time: Duration| {
            let start = Instant::now();
            while !left.is_empty() && start.elapsed() < time {
                std::thread::sleep(Duration::from_millis(10));
                left.retain(|group| {
                    // A child that has ended counts as a member of its group until it is waited for.
                    // In a container chennai can be the process that waits for all of them.
                    if let Ok(members) = i32::try_from(*group) {
                        // SAFETY: a null status is allowed, and the call does not block.
                        while unsafe { waitpid(-members, std::ptr::null_mut(), WNOHANG) } > 0 {}
                    }
                    signal_group(*group, 0)
                });
            }
        };
        wait(&mut left, super::GRACE);
        left.iter().for_each(|group| kill_group(*group));
        wait(&mut left, Duration::from_secs(1));
    }

    /// Let the program of `command` write its number to `file` before it runs. So it is known also
    /// when chennai is killed as soon as it has started the program.
    pub fn write_number_before_it_runs(command: &mut std::process::Command, file: std::fs::File) {
        use std::io::Write;
        let write = move || {
            // Between fork and exec nothing may allocate or take a lock.
            let mut digits = [0; 10];
            let mut from = digits.len();
            let mut number = std::process::id();
            while number > 0 {
                from -= 1;
                digits[from] = b'0' + (number % 10) as u8;
                number /= 10;
            }
            // Without the number the program can run too.
            let _ = (&file).write(&digits[from..]);
            Ok(())
        };
        // SAFETY: the closure only asks for the process number and writes to an open file.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(command, write);
        }
    }

    /// The start that [`identity`] gives, in seconds since 1970.
    #[cfg(target_os = "linux")]
    pub fn seconds(start: &str) -> Option<i64> {
        // The kernel tells programs 100 ticks for each second on every architecture.
        let ticks: f64 = start.rsplit_once(' ')?.1.parse().ok()?;
        let up = std::fs::read_to_string("/proc/uptime").ok()?;
        let up: f64 = up.split_whitespace().next()?.parse().ok()?;
        Some(chrono::Utc::now().timestamp() - (up - ticks / 100.0).round() as i64)
    }

    /// The start that [`identity`] gives, in seconds since 1970.
    #[cfg(not(target_os = "linux"))]
    pub fn seconds(start: &str) -> Option<i64> {
        let start = chrono::NaiveDateTime::parse_from_str(start, "%a %b %e %H:%M:%S %Y").ok()?;
        Some(start.and_utc().timestamp())
    }

    /// When the process started and its command line, or `None` when it runs no more.
    #[cfg(target_os = "linux")]
    pub fn identity(process: u32) -> Option<(String, String)> {
        // Read from the kernel, because a small container has no `ps`.
        let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
        let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
        if fields.first() == Some(&"Z") {
            return None;
        }
        // The time in ticks since the start of the system, so the start of the system belongs to it.
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
        let start = format!("{} {}", boot.trim(), fields.get(19)?);
        let command = std::fs::read(format!("/proc/{process}/cmdline")).ok()?;
        let command = String::from_utf8_lossy(&command).replace('\0', " ");
        Some((start, command.trim_end().to_string()))
    }

    /// When the process started and its command line, or `None` when it runs no more.
    #[cfg(not(target_os = "linux"))]
    pub fn identity(process: u32) -> Option<(String, String)> {
        // Not through `Launch`, which calls this.
        let output = std::process::Command::new("/bin/ps")
            .args(["-ww", "-o", "lstart=", "-o", "command=", "-p", &process.to_string()])
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .stdin(std::process::Stdio::null())
            .output()
            .ok()?;
        let line = String::from_utf8_lossy(&output.stdout).trim().to_string();
        // `Thu Dec 24 10:00:00 2026`
        let (start, command) = line.split_at_checked(24)?;
        Some((start.to_string(), command.trim().to_string()))
    }
}

#[cfg(windows)]
mod sys {
    use std::os::windows::io::AsRawHandle;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    pub use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation,
        QueryInformationJobObject, SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    /// The temp folder of Windows belongs to one user.
    pub fn is_mine(_: &std::fs::Metadata) -> bool {
        true
    }

    /// A job that ends its processes when it is closed, which also happens when chennai is killed.
    pub struct Job(HANDLE);

    // SAFETY: a handle of a job can be used from every thread.
    unsafe impl Send for Job {}

    impl Job {
        /// End every process of the job and wait until they are gone. A program that is still
        /// ending keeps its files locked, also when the one that started it has ended.
        pub fn end(&self) {
            // The handles are opened first, while the processes can still be found.
            let processes = self.processes();
            // SAFETY: the handle is open as long as `self` lives.
            unsafe {
                TerminateJobObject(self.0, 1);
            }
            let start = Instant::now();
            for process in processes {
                let left = super::GRACE.saturating_sub(start.elapsed()).as_millis() as u32;
                // SAFETY: the handle was opened above, to be waited for, and is closed once.
                unsafe {
                    WaitForSingleObject(process, left);
                    CloseHandle(process);
                }
            }
        }

        /// A handle of each process of the job, as far as the list holds them.
        fn processes(&self) -> Vec<HANDLE> {
            /// `JOBOBJECT_BASIC_PROCESS_ID_LIST` with room for more than one number.
            #[repr(C)]
            struct Ids {
                assigned: u32,
                listed: u32,
                numbers: [usize; 256],
            }
            let mut ids = Ids { assigned: 0, listed: 0, numbers: [0; 256] };
            // SAFETY: the handle is open, and the structure has the size that is given. A job with
            // more processes fills it and says so, which leaves a list that can be used.
            unsafe {
                QueryInformationJobObject(
                    self.0,
                    JobObjectBasicProcessIdList,
                    (&raw mut ids).cast(),
                    size_of::<Ids>() as u32,
                    std::ptr::null_mut(),
                );
            }
            ids.numbers
                .iter()
                .take(ids.listed as usize)
                // SAFETY: the call takes numbers only, and returns no handle for a process that is gone.
                .map(|&number| unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, number as u32) })
                .filter(|process| !process.is_null())
                .collect()
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle is closed once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// Put the child into a job of its own, which what it starts joins.
    pub fn job(child: &Child) -> Option<Job> {
        // SAFETY: no attributes and no name are allowed, and the structure has the size that is given.
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return None;
            }
            let job = Job(handle);
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let set = SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            (set != 0 && AssignProcessToJobObject(handle, child.as_raw_handle() as HANDLE) != 0).then_some(job)
        }
    }

    pub fn taskkill(process: u32) {
        let mut command = Command::new("taskkill");
        crate::shared::console::without_window(&mut command);
        let _ = command
            .args(["/T", "/F", "/PID", &process.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_locale_without_utf8_is_replaced_and_a_chosen_one_stays() {
        let of = |values: [&str; 3]| locale_without_utf8(&values.map(|v| (!v.is_empty()).then(|| v.to_string())));
        assert_eq!(of(["", "", ""]), Some("LC_CTYPE"));
        assert_eq!(of(["", "", "POSIX"]), Some("LC_CTYPE"));
        assert_eq!(of(["C", "", "de_DE.UTF-8"]), Some("LC_ALL"));
        assert_eq!(of(["", "C", "de_DE.UTF-8"]), Some("LC_CTYPE"));
        assert_eq!(of(["", "", "de_DE.ISO-8859-1"]), None);
        assert_eq!(of(["", "C.UTF-8", "C"]), None);
    }

    /// A folder of a run that is over, with `content` in a temp folder of it.
    fn left_over(temp: &Path) -> PathBuf {
        let folder = new_folder(temp).unwrap();
        std::fs::create_dir(folder.path.join("patch-x")).unwrap();
        std::fs::write(folder.path.join("patch-x").join("copy"), "12345").unwrap();
        let path = folder.path.clone();
        drop(folder);
        until(|| dead_run(&path).is_some());
        path
    }

    /// Wait for `done`. A program that another test starts has the locks of this one too, until it runs.
    fn until(done: impl Fn() -> bool) {
        let start = Instant::now();
        while !done() && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn paths(temp: &Path) -> Vec<PathBuf> {
        leftovers_in(temp).into_iter().map(|l| l.path).collect()
    }

    #[test]
    fn only_a_sealed_folder_of_a_run_that_is_over_is_left_over() {
        let temp = tempfile::tempdir().unwrap();
        let dead = left_over(temp.path());
        let live = new_folder(temp.path()).unwrap();
        let unsealed = left_over(temp.path());
        std::fs::remove_file(unsealed.join("run.json.seal")).unwrap();
        // A record and seal of another folder say nothing about this one.
        let foreign = left_over(temp.path());
        for name in [RECORD, "run.json.seal"] {
            std::fs::copy(dead.join(name), foreign.join(name)).unwrap();
        }
        let other_name = temp.path().join("something-else");
        std::fs::create_dir(&other_name).unwrap();

        assert_eq!(paths(temp.path()), std::slice::from_ref(&dead));
        let found = &leftovers_in(temp.path())[0];
        assert!(found.bytes > 5, "{found:?}");
        for kept in [&live.path, &unsealed, &foreign, &other_name] {
            let leftover = Leftover { path: kept.clone(), projects: Vec::new(), bytes: 0 };
            assert!(remove_leftover(&leftover).is_err(), "{}", kept.display());
            assert!(kept.is_dir());
        }
        remove_leftover(found).unwrap();
        assert!(!dead.exists());
        drop(live);
    }

    /// What is in the folder of a run that is killed while it writes its first record.
    const BEGUN: [&[&str]; 3] = [&[".run.json.7x0.tmp"], &[RECORD], &[RECORD, ".run.json.seal.7x1.tmp"]];

    fn begun(temp: &Path, files: &[&str]) -> PathBuf {
        let path = tempfile::Builder::new().prefix(PREFIX).tempdir_in(temp).unwrap().keep();
        for name in [LOCK].iter().chain(files) {
            std::fs::write(path.join(name), "{}").unwrap();
        }
        path
    }

    #[test]
    fn a_folder_that_a_killed_run_had_only_begun_is_left_over() {
        for files in BEGUN {
            let temp = tempfile::tempdir().unwrap();
            let path = begun(temp.path(), files);
            let found = leftovers_in(temp.path());
            assert_eq!(found.len(), 1, "{files:?}");
            assert!(found[0].projects.is_empty());
            until(|| remove_leftover(&found[0]).is_ok());
            assert!(!path.exists(), "{files:?}");
        }
    }

    #[test]
    fn a_begun_folder_of_a_live_run_or_with_anything_else_stays() {
        let temp = tempfile::tempdir().unwrap();
        let live = begun(temp.path(), BEGUN[2]);
        let lock = File::options().write(true).open(live.join(LOCK)).unwrap();
        lock.try_lock().unwrap();
        // A run that is just starting may not have taken its lock.
        begun(temp.path(), &[]);
        std::fs::create_dir(temp.path().join(format!("{PREFIX}empty"))).unwrap();
        begun(temp.path(), &[RECORD, "notes.txt"]);
        begun(temp.path(), &[RECORD, "run.json.seal"]);
        std::fs::create_dir(begun(temp.path(), &[RECORD]).join("patch-x")).unwrap();
        std::fs::remove_file(begun(temp.path(), &[RECORD]).join(LOCK)).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(live.join(RECORD), begun(temp.path(), &[]).join(RECORD)).unwrap();

        assert!(paths(temp.path()).is_empty(), "{:?}", paths(temp.path()));
        let leftover = Leftover { path: live.clone(), projects: Vec::new(), bytes: 0 };
        assert!(remove_leftover(&leftover).is_err());
        drop(lock);
        until(|| !paths(temp.path()).is_empty());
        assert_eq!(paths(temp.path()), [live]);
    }

    #[cfg(unix)]
    #[test]
    fn a_copy_replaces_a_link_at_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        std::fs::write(at("made"), "new").unwrap();
        std::fs::write(at("victim"), "kept").unwrap();
        std::fs::create_dir(at("project")).unwrap();
        std::os::unix::fs::symlink(at("victim"), at("project/app.atom")).unwrap();
        copy_over(&at("made"), &at("project/app.atom")).unwrap();
        assert_eq!(std::fs::read_to_string(at("victim")).unwrap(), "kept");
        assert_eq!(std::fs::read_to_string(at("project/app.atom")).unwrap(), "new");
        assert_eq!(std::fs::read_dir(at("project")).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_folder_of_a_run_is_not_followed() {
        let (temp, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let dead = left_over(elsewhere.path());
        let link = temp.path().join(dead.file_name().unwrap());
        std::os::unix::fs::symlink(&dead, &link).unwrap();
        assert!(paths(temp.path()).is_empty());
        assert!(remove_leftover(&Leftover { path: link, projects: Vec::new(), bytes: 0 }).is_err());
        assert!(dead.join("patch-x").join("copy").is_file());

        // A link inside of a leftover goes, and what it names stays.
        std::fs::write(elsewhere.path().join("kept"), "x").unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), dead.join("patch-x").join("out")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), dead.join("out")).unwrap();
        remove_leftover(&leftovers_in(elsewhere.path())[0]).unwrap();
        assert!(!dead.exists() && elsewhere.path().join("kept").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn the_folder_of_a_run_is_for_its_user_only() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let folder = new_folder(temp.path()).unwrap();
        assert_eq!(folder.path.metadata().unwrap().permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn a_folder_beside_a_target_goes_with_the_leftover() {
        let (temp, target) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let dead = left_over(temp.path());
        let beside = target.path().join(".chennai-tmp-x");
        let other = target.path().join("kept");
        for (number, path) in [&beside, &other].into_iter().enumerate() {
            std::fs::create_dir(path).unwrap();
            let note = json!({ "path": path }).to_string();
            seal::write(&dead.join(format!("beside-{number}.json")), &note).unwrap();
        }
        remove_leftover(&leftovers_in(temp.path())[0]).unwrap();
        assert!(!beside.exists() && other.is_dir());
    }

    #[test]
    fn temp_folders_and_files_lie_in_the_folder_of_the_run() {
        let dir = temp_dir("test").unwrap();
        let file = temp_file("test").unwrap();
        let run = folder().unwrap();
        assert!(dir.path().starts_with(&run) && file.path().starts_with(&run));
        assert!(container_label().unwrap().starts_with("chennai.run=chennai-run-"));
        assert!(!paths(&std::env::temp_dir()).contains(&run));
    }

    #[cfg(unix)]
    fn runs(process: &str) -> bool {
        let state = Command::new("/bin/sh")
            .args(["-c", &format!("kill -0 {process} 2>/dev/null")])
            .status()
            .unwrap();
        state.success()
    }

    /// A shell that starts another program and waits for it.
    #[cfg(unix)]
    fn family(dir: &Path) -> (Running, String) {
        let pid = dir.join("grandchild");
        let script = format!("sleep 60 & echo $! > '{}.new'; mv '{0}.new' '{0}'; wait", pid.display());
        let running = Launch::new(Tool::Tests, Path::new("/bin/sh")).args(["-c", &script]).spawn().unwrap();
        let start = Instant::now();
        while !pid.is_file() && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        (running, std::fs::read_to_string(pid).unwrap().trim().to_string())
    }

    #[cfg(unix)]
    fn gone_soon(process: &str) -> bool {
        let start = Instant::now();
        while runs(process) && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        !runs(process)
    }

    #[cfg(unix)]
    #[test]
    fn ending_a_scope_ends_its_programs_and_no_others() {
        let dir = tempfile::tempdir().unwrap();
        let [mine, theirs] = ["mine", "theirs"].map(|name| {
            let dir = dir.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            dir
        });
        let scope = Scope::default();
        let inside = scope.clone();
        let (mine, other) = std::thread::spawn(move || {
            ProjectContext::user().enter();
            let other = family(&theirs);
            inside.enter();
            (std::thread::spawn(scoped(move || family(&mine))).join().unwrap(), other)
        })
        .join()
        .unwrap();
        scope.end();
        assert!(gone_soon(&mine.1) && gone_soon(&mine.0.id().to_string()));
        assert!(runs(&other.1));
        let refused = std::thread::spawn(move || {
            ProjectContext::user().enter();
            scope.enter();
            Launch::new(Tool::Tests, Path::new("/bin/sh")).args(["-c", "true"]).spawn().map(drop)
        });
        assert!(refused.join().unwrap().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn dropping_a_program_ends_what_it_started() {
        let dir = tempfile::tempdir().unwrap();
        let (running, grandchild) = family(dir.path());
        let child = running.id().to_string();
        assert!(runs(&child) && runs(&grandchild));
        drop(running);
        assert!(gone_soon(&grandchild));
        assert!(!runs(&child));
    }

    #[cfg(unix)]
    #[test]
    fn a_noted_group_is_ended_only_while_its_leader_is_the_same() {
        let dir = tempfile::tempdir().unwrap();
        let (running, grandchild) = family(dir.path());
        let note: Value = serde_json::from_str(&seal::read(running.note.as_deref().unwrap()).unwrap()).unwrap();
        assert_eq!(orphan(&note), Some(running.id()));
        for (key, value) in [("start", "another time"), ("command", "another program")] {
            let mut other = note.clone();
            other[key] = value.into();
            other["args"] = "other arguments".into();
            assert_eq!(orphan(&other), None, "{key}");
        }
        end_orphans(std::iter::once(&note));
        assert!(gone_soon(&grandchild));
    }

    /// The run is killed after its program has started and before the leader of the group is noted.
    #[cfg(unix)]
    #[test]
    fn a_program_that_had_only_begun_goes_with_the_leftover() {
        let dir = tempfile::tempdir().unwrap();
        let (running, grandchild) = family(dir.path());
        let begun = running._begun.0.clone().unwrap();
        let note: Value = serde_json::from_str(&seal::read(&begun).unwrap()).unwrap();
        let process = std::fs::read_to_string(begun.with_extension(PROCESS)).unwrap();
        assert_eq!(process, running.id().to_string());

        let sweep = |change: &dyn Fn(&mut Value)| {
            let temp = tempfile::tempdir().unwrap();
            let dead = left_over(temp.path());
            let mut note = note.clone();
            change(&mut note);
            let path = dead.join(begun.file_name().unwrap());
            seal::write(&path, &note.to_string()).unwrap();
            std::fs::write(path.with_extension(PROCESS), &process).unwrap();
            remove_leftover(&leftovers_in(temp.path())[0]).unwrap();
            assert!(!dead.exists());
        };
        // Another program that has the number by now is left alone.
        let time = note["begun"].as_i64().unwrap();
        sweep(&|note| note["args"] = "other arguments".into());
        sweep(&|note| note["args"] = "".into());
        sweep(&|note| note["begun"] = (time - 60).into());
        sweep(&|note| note["begun"] = (time + 60).into());
        assert!(runs(&grandchild));
        sweep(&|_| ());
        assert!(gone_soon(&grandchild));
        drop(running);
        assert!(!begun.exists() && !begun.with_extension(PROCESS).exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_temp_files_of_atom_and_cdxgen_lie_in_the_folder_of_the_run() {
        let seen = |tool| {
            let output = Launch::new(tool, Path::new("/bin/sh")).args(["-c", "printf %s \"$TMPDIR\""]).output();
            PathBuf::from(String::from_utf8_lossy(&output.unwrap().stdout).into_owned())
        };
        assert_eq!(seen(Tool::Atom), folder().unwrap().join("tools"));
        assert!(!seen(Tool::Git).starts_with(folder().unwrap()));
    }

    #[cfg(unix)]
    #[test]
    fn output_is_collected_and_the_input_is_empty() {
        let output = Launch::new(Tool::Tests, Path::new("/bin/sh"))
            .args(["-c", "cat; echo out; echo err >&2"])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!((output.stdout.as_slice(), output.stderr.as_slice()), (&b"out\n"[..], &b"err\n"[..]));
    }

    /// Runs real containers, from an image that is already present: `cargo test labelled -- --ignored`.
    #[test]
    #[ignore = "needs a running docker or podman and a local image"]
    fn only_labelled_containers_of_a_dead_run_are_removed() {
        let Some(runtime) = ["docker", "podman"].iter().find_map(|name| crate::shared::programs::on_path(name)) else {
            eprintln!("skipped: neither docker nor podman is here");
            return;
        };
        let Ok(images) = quietly(&runtime, &["image", "ls", "--format", "{{.Repository}}:{{.Tag}}"]) else {
            eprintln!("skipped: the runtime does not answer");
            return;
        };
        let Some(image) = images.lines().find(|i| i.starts_with("debian:") || i.starts_with("alpine:")) else {
            eprintln!("skipped: no small image is present");
            return;
        };
        let temp = tempfile::tempdir().unwrap();
        let dead = left_over(temp.path());
        let note = json!({ "runtime": runtime }).to_string();
        seal::write(&dead.join(CONTAINERS), &note).unwrap();
        let label = format!("{LABEL}={}", dead.file_name().unwrap().to_string_lossy());
        let create = |args: &[&str]| {
            let args: Vec<&str> = ["create", "--pull=never"].iter().chain(args).chain(&[image, "true"]).copied().collect();
            quietly(&runtime, &args).unwrap().trim().to_string()
        };
        let labelled = create(&["--label", &label]);
        let other = create(&[]);
        let there = |id: &str| quietly(&runtime, &["container", "inspect", "--format", "{{.Id}}", id]).is_ok();

        remove_leftover(&leftovers_in(temp.path())[0]).unwrap();
        let (kept, removed) = (there(&other), !there(&labelled));
        let _ = quietly(&runtime, &["rm", "--force", &other]);
        assert!(removed && kept && !dead.exists());
    }

    #[cfg(windows)]
    #[test]
    fn the_unfinished_files_of_a_program_are_noted_and_go_with_the_leftover() {
        let (temp, target) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let half = target.path().join("report.json");
        let running = Launch::new(Tool::Tests, Path::new("cmd"))
            .args(["/D", "/C", "ping -n 30 127.0.0.1 >nul"])
            .unfinished(&half)
            .spawn()
            .unwrap();
        let note: Value = serde_json::from_str(&seal::read(running._begun.0.as_deref().unwrap()).unwrap()).unwrap();
        drop(running);

        std::fs::write(&half, "{").unwrap();
        let dead = left_over(temp.path());
        seal::write(&dead.join("group-1.json"), &note.to_string()).unwrap();
        remove_leftover(&leftovers_in(temp.path())[0]).unwrap();
        assert!(!dead.exists() && !half.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_program_finds_its_unfinished_files_already_noted() {
        let target = tempfile::tempdir().unwrap();
        let half = target.path().join("report.json");
        let notes = folder().unwrap();
        let begun = || {
            let files = std::fs::read_dir(&notes).unwrap().flatten().map(|e| e.path());
            files
                .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("group-begun-"))
                .filter(|p| std::fs::read_to_string(p).is_ok_and(|n| n.contains(half.to_str().unwrap())))
                .count()
        };
        let mut launch = Launch::new(Tool::Tests, Path::new("/bin/sh"));
        launch.args(["-c", "cat \"$1\"/group-begun-*.json", "sh", notes.to_str().unwrap()]);
        let said = launch.unfinished(&half).output().unwrap();
        assert!(String::from_utf8_lossy(&said.stdout).contains(half.to_str().unwrap()), "{said:?}");
        assert_eq!(begun(), 0);

        let missing = Launch::new(Tool::Tests, &target.path().join("missing")).unfinished(&half).spawn();
        assert!(missing.is_err());
        assert_eq!(begun(), 0);
    }

    /// The part of the test below that runs with an interface open.
    #[cfg(unix)]
    fn started_while_an_interface_is_open() {
        crate::shared::keep_screen_clean();
        let shell = |script: &str| {
            let mut launch = Launch::new(Tool::Tests, Path::new("/bin/sh"));
            launch.args(["-c", script]);
            launch
        };
        let noise = "echo noise-$((1+1)); echo noise-$((2+2)) >&2";
        // With nothing said, with what a runner says, and with what was meant for the terminal.
        shell(noise).status().unwrap();
        shell(noise).stderr(Errors::Inherit).status().unwrap();
        shell(noise).stdout(crate::shared::messages()).stderr(crate::shared::messages()).status().unwrap();
        shell(noise).spawn().unwrap().wait().unwrap();
        let script = format!("{noise}; printf '\\033[31mMadeUpError: no luck\\033[0m\\n  at x\\n' >&2; exit 3");
        let (status, complaint) = shell(&script).status_and_complaint().unwrap();
        println!("told {:?} {complaint:?}", status.code());
    }

    #[test]
    #[cfg(unix)]
    fn no_program_started_while_an_interface_is_open_writes_to_the_terminal() {
        const INSIDE: &str = "CHENNAI_TEST_INTERFACE_IS_OPEN";
        if std::env::var_os(INSIDE).is_some() {
            return started_while_an_interface_is_open();
        }
        // In a process of its own, whose terminal can be read and whose setting stays its own.
        let name = "shared::run::tests::no_program_started_while_an_interface_is_open_writes_to_the_terminal";
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact", "--nocapture"])
            .env(INSIDE, "1")
            .output()
            .unwrap();
        let said = [output.stdout, output.stderr].map(|b| String::from_utf8_lossy(&b).into_owned()).concat();
        assert!(said.contains("told Some(3) Some(\"MadeUpError: no luck\")"), "{said}");
        assert!(!said.contains("noise-"), "{said}");
    }

    #[cfg(windows)]
    #[test]
    fn a_file_that_is_locked_for_a_moment_is_removed() {
        use std::os::windows::fs::OpenOptionsExt;
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("held");
        std::fs::write(&file, "x").unwrap();
        let held = File::options().read(true).share_mode(0).open(&file).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
        });
        patiently(|| std::fs::remove_file(&file)).unwrap();
        release.join().unwrap();
        assert!(!file.exists());
    }

    #[cfg(windows)]
    #[test]
    fn the_files_of_a_program_behind_a_batch_file_are_free_when_it_has_been_ended() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let held = dir.path().join("held");
        let script = dir.path().join("hold.cmd");
        std::fs::write(&script, format!("@ping -n 30 127.0.0.1 >\"{}\"\r\n", held.display())).unwrap();
        for _ in 0..5 {
            let running = Launch::new(Tool::Tests, &script).spawn().unwrap();
            let start = Instant::now();
            while !held.metadata().is_ok_and(|m| m.len() > 0) && start.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(running);
            File::options().read(true).share_mode(0).open(&held).expect("the program still holds its file");
            std::fs::remove_file(&held).unwrap();
        }
    }

    /// What a batch file starts must not outlive it.
    #[cfg(windows)]
    #[test]
    fn a_program_behind_a_batch_file_is_ended_too() {
        let dir = tempfile::tempdir().unwrap();
        let late = dir.path().join("late");
        let inner = dir.path().join("inner.cmd");
        std::fs::write(&inner, format!("@ping -n 4 127.0.0.1 >nul\r\n@echo x>\"{}\"\r\n", late.display())).unwrap();
        let outer = dir.path().join("outer.cmd");
        std::fs::write(&outer, format!("@cmd /D /C \"{}\"\r\n", inner.display())).unwrap();
        let running = Launch::new(Tool::Tests, &outer).stdout(Stdio::null()).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(700));
        drop(running);
        std::thread::sleep(Duration::from_secs(4));
        assert!(!late.exists());
    }
}
