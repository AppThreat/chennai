//! Where targets and runs are kept: `.chen/fuzz/<target>/` of the project.
//!
//! | name | what it is |
//! |---|---|
//! | `target.toml`, `harness/`, `generator/`, `seeds/`, `cases/` | the target, which a person can edit |
//! | `build/` | the copy of the source and what was built of it, only if the user has no cache folder outside of the project |
//! | `runs/<id>/` | `run.json`, and the inputs that fail |
//!
//! A project can have targets in its repository, in `.chennai/fuzz/<target>/`. Those come first.

use super::spec::{FILE, Spec, is_name};
use super::{Run, SCHEMA};
use crate::agent::seal;
use crate::shared::places;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const FOLDER: &str = "fuzz";
pub const BUILD: &str = "build";
pub const RUNS: &str = "runs";
/// Where untrusted input goes, as the last analysis of it said.
pub const REACH: &str = "reach.json";
/// A run holds it from its build to its end.
pub const LOCK: &str = "build.lock";
/// How many seconds a run has until it takes the lock.
const QUIET: i64 = 10;
const RUN: &str = "run.json";
/// Says who wrote the harness and that a person let it run, each with the digest of its files.
const ACCEPTED: &str = "accepted.json";
/// The parts of a target that are its own.
const PARTS: [&str; 4] = ["harness", "generator", "seeds", "cases"];
/// What the builds of all targets of a project take before the oldest go.
const MOST_BUILDS: u64 = 3 << 30;
const MOST_FILES: usize = 2000;
const MOST_BYTES: u64 = 64 << 20;

/// Who wrote a target, which decides whether it may run without being looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Writer {
    /// A template of chennai.
    Chennai,
    Model,
    /// Written or changed by hand.
    Person,
    /// In the repository of the project.
    Project,
}

impl Writer {
    pub fn name(self) -> &'static str {
        match self {
            Writer::Chennai => "chennai",
            Writer::Model => "model",
            Writer::Person => "person",
            Writer::Project => "project",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Target {
    pub spec: Spec,
    /// Where its files are.
    pub folder: PathBuf,
    /// Where its build and its runs go.
    pub state: PathBuf,
    pub writer: Writer,
    /// Over the files of the target.
    pub digest: String,
    /// A person has to look at it before it runs.
    pub unseen: bool,
}

pub fn folder(project: &Path) -> PathBuf {
    places::state(project).join(FOLDER)
}

/// The folder of targets that a project has in its repository.
pub fn committed(project: &Path) -> PathBuf {
    project.join(".chennai").join(FOLDER)
}

/// The regular files below `folder`, relative to it and in order. Links are left out.
pub fn files(folder: &Path) -> Result<Vec<(String, u64)>, String> {
    let mut out = Vec::new();
    let mut open = vec![folder.to_path_buf()];
    while let Some(at) = open.pop() {
        for entry in std::fs::read_dir(&at).into_iter().flatten().flatten() {
            let Ok(kind) = entry.file_type() else { continue };
            let path = entry.path();
            if kind.is_dir() {
                open.push(path);
            } else if kind.is_file()
                && let Ok(name) = path.strip_prefix(folder)
                && let Some(name) = name.to_str()
            {
                out.push((name.replace('\\', "/"), entry.metadata().map_or(0, |m| m.len())));
            }
            if out.len() > MOST_FILES {
                return Err(format!("{} has more than {MOST_FILES} files", folder.display()));
            }
        }
    }
    if out.iter().map(|f| f.1).sum::<u64>() > MOST_BYTES {
        return Err(format!("{} is larger than {} MB", folder.display(), MOST_BYTES >> 20));
    }
    out.sort();
    Ok(out)
}

/// The files of a target, without its build and its runs.
pub fn own_files(folder: &Path) -> Result<Vec<String>, String> {
    let mut out = vec![FILE.to_string()];
    for part in PARTS {
        out.extend(files(&folder.join(part))?.into_iter().map(|(name, _)| format!("{part}/{name}")));
    }
    Ok(out)
}

fn digest(folder: &Path) -> Result<String, String> {
    let mut all = Sha256::new();
    for name in own_files(folder)? {
        let bytes = read_back(&folder.join(&name), MOST_BYTES)?;
        all.update(format!("{name}\0{}\0", bytes.len()));
        all.update(&bytes);
    }
    Ok(hex(&all.finalize()))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Read a file that a program of the project can have written. Links and anything but a regular file
/// are refused, and so is more than `most` bytes.
pub fn read_back(path: &Path, most: u64) -> Result<Vec<u8>, String> {
    let wrong = |why: String| format!("{}: {why}", path.display());
    let mut options = std::fs::File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A pipe would be waited for.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    if path.symlink_metadata().map_err(|e| wrong(e.to_string()))?.is_symlink() {
        return Err(wrong("it is a link".into()));
    }
    let file = options.open(path).map_err(|e| wrong(e.to_string()))?;
    let metadata = file.metadata().map_err(|e| wrong(e.to_string()))?;
    if !metadata.is_file() || metadata.len() > most {
        return Err(wrong("it is no regular file, or too large".into()));
    }
    let mut bytes = Vec::new();
    file.take(most).read_to_end(&mut bytes).map_err(|e| wrong(e.to_string()))?;
    Ok(bytes)
}

/// Where the copy of the source and the build of `target` go. Inside the project every analyzer would
/// read that copy as more code of the project.
pub fn build_folder(project: &Path, target: &Target) -> PathBuf {
    let outside = || crate::bom::atom_cache::builds(&places::project(project), &target.spec.name);
    let inside = places::resolved(&target.state).starts_with(places::resolved(project));
    let Some(build) = inside.then(outside).flatten() else { return target.state.join(BUILD) };
    if let Some(all) = build.parent() {
        trim_builds(all, &folder(project), &target.spec.name, MOST_BUILDS);
    }
    build
}

/// Remove the builds in `all` that were used the longest ago, until the rest takes at most `most` bytes. One that
/// a run holds stays, and so does that of `own`. A build that is gone is made again.
fn trim_builds(all: &Path, targets: &Path, own: &str, most: u64) {
    let entries = std::fs::read_dir(all).into_iter().flatten().flatten();
    let mut builds: Vec<_> = entries
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| {
            let (bytes, _) = crate::bom::atom_cache::contents(&e.path());
            // The key is written at the end of a build, and a run leaves its time as it is.
            let used = e.path().metadata().and_then(|m| m.modified()).unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            (used, bytes, e)
        })
        .collect();
    let mut size: u64 = builds.iter().map(|b| b.1).sum();
    builds.sort_by_key(|b| b.0);
    for (_, bytes, entry) in builds {
        if size <= most {
            return;
        }
        let name = entry.file_name();
        let held = std::fs::File::open(targets.join(&name).join(LOCK)).is_ok_and(|lock| lock.try_lock().is_err());
        if name != own && !held && std::fs::remove_dir_all(entry.path()).is_ok() {
            size -= bytes;
        }
    }
}

/// Make the folder at `path` below the state root, and refuse a link on the way.
pub fn make(path: &Path) -> Result<(), String> {
    seal::refuse_links(path)?;
    std::fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn load(project: &Path, name: &str) -> Result<Target, String> {
    if !is_name(name) {
        return Err(format!("'{}' is not the name of a target", crate::agent::markdown::visible(name)));
    }
    let state = folder(project).join(name);
    let in_project = committed(project).join(name);
    let (folder, mut writer) = if in_project.join(FILE).is_file() {
        (in_project, Writer::Project)
    } else {
        (state.clone(), Writer::Person)
    };
    seal::refuse_links(&folder)?;
    if !folder.join(FILE).is_file() {
        return Err(format!("there is no fuzz target '{name}'. Write one with: chennai fuzz prepare {name}"));
    }
    let text = String::from_utf8_lossy(&read_back(&folder.join(FILE), 1 << 20)?).into_owned();
    let mut spec = Spec::read(&text)?;
    // The folder is what every other command names.
    spec.name = name.to_string();
    let digest = digest(&folder)?;
    let mut unseen = false;
    if writer != Writer::Project {
        let note = seal::read(&state.join(ACCEPTED)).and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
        let is = |key: &str| note.as_ref().is_some_and(|n| n[key] == digest.as_str());
        if is("chennai") {
            writer = Writer::Chennai;
        } else if is("model") {
            writer = Writer::Model;
        }
        unseen = writer != Writer::Chennai && !is("seen");
    }
    Ok(Target { spec, folder, state, writer, digest, unseen })
}

/// Note who wrote the files of a target as they are now.
pub fn written(project: &Path, name: &str, by: Writer) -> Result<(), String> {
    let state = folder(project).join(name);
    let note = serde_json::json!({ by.name(): digest(&state)? });
    seal::write(&state.join(ACCEPTED), &note.to_string())
}

/// A person looked at the target and lets it run.
pub fn accept(target: &Target) -> Result<(), String> {
    let path = target.state.join(ACCEPTED);
    let note = seal::read(&path).and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
    let mut note = note.unwrap_or_else(|| serde_json::json!({}));
    note["seen"] = target.digest.clone().into();
    seal::write(&path, &note.to_string())
}

const REQUEST: &str = "request.json";

/// Keep who the attacker is and what was asked for, as the person said it when the target was written. It is
/// not part of the target, whose files can come from the project.
pub fn keep_request(project: &Path, name: &str, attacker: &str, text: &str) -> Result<(), String> {
    let note = serde_json::json!({ "attacker": attacker, "text": text });
    let at = folder(project).join(name);
    // A hunt says it of targets that are not written yet.
    make(&at)?;
    seal::write(&at.join(REQUEST), &note.to_string())
}

/// What [`keep_request`] kept: the attacker and the request.
pub fn request(project: &Path, name: &str) -> (String, String) {
    let note = seal::read(&folder(project).join(name).join(REQUEST)).and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()).unwrap_or_default();
    let text = |key: &str| note[key].as_str().unwrap_or_default().to_string();
    (text("attacker"), text("text"))
}

/// The targets that are ready to run, by name.
pub fn names(project: &Path) -> Vec<String> {
    let mut names: Vec<String> = [committed(project), folder(project)]
        .iter()
        .flat_map(|at| std::fs::read_dir(at).into_iter().flatten().flatten())
        .filter(|e| e.path().join(FILE).is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| is_name(n))
        .collect();
    names.sort();
    names.dedup();
    names
}

// ---------------------------------------------------------------------------
// Runs
// ---------------------------------------------------------------------------

pub fn run_folder(project: &Path, target: &str, id: &str) -> PathBuf {
    folder(project).join(target).join(RUNS).join(id)
}

pub fn write_run(project: &Path, run: &Run) -> Result<(), String> {
    let text = serde_json::to_string_pretty(run).map_err(|e| e.to_string())?;
    seal::write(&run_folder(project, &run.target, &run.id).join(RUN), &text)
}

fn read_run(folder: &Path) -> Option<Run> {
    let mut run: Run = serde_json::from_str(&seal::read(&folder.join(RUN))?).ok()?;
    // Its process can be gone without a word. What it wrote last is enough to go on with.
    if !run.state.is_over() && super::run::now() - run.updated > QUIET {
        let lock = folder.parent().and_then(Path::parent).map(|target| target.join(LOCK));
        let free = lock.and_then(|path| std::fs::File::open(path).ok()).is_none_or(|file| file.try_lock().is_ok());
        if free {
            run.state = super::State::Paused;
            run.ended_by = "it was cut off".into();
        }
    }
    (run.schema == SCHEMA).then_some(run)
}

/// All runs of the project, the latest first. Without a seal of chennai a run does not count: a
/// project could bring one along that says what it likes.
pub fn runs(project: &Path) -> Vec<Run> {
    let mut all: Vec<Run> = Vec::new();
    for target in std::fs::read_dir(folder(project)).into_iter().flatten().flatten() {
        let runs = std::fs::read_dir(target.path().join(RUNS)).into_iter().flatten().flatten();
        all.extend(runs.filter_map(|r| read_run(&r.path())));
    }
    all.sort_by(|a, b| (b.started, &b.id).cmp(&(a.started, &a.id)));
    all
}

/// The run that `name` means: its id, the name of its target, or the latest without a name.
pub fn find_run(project: &Path, name: Option<&str>) -> Result<Run, String> {
    let all = runs(project);
    match name {
        None => all.into_iter().next().ok_or_else(|| "there is no fuzz run yet".into()),
        Some(name) => all
            .into_iter()
            .find(|r| r.id == name || r.target == name)
            .ok_or_else(|| format!("there is no fuzz run '{}'", crate::agent::markdown::visible(name))),
    }
}

/// The failure that `id` means, with its run.
pub fn find_result(project: &Path, id: &str) -> Result<(Run, super::Found), String> {
    let all = runs(project);
    let mut matching = all.into_iter().filter_map(|run| {
        let found = run.results.iter().find(|r| r.id == id || (id.len() >= 6 && r.id.starts_with(id))).cloned()?;
        Some((run, found))
    });
    matching.next().ok_or_else(|| format!("there is no result '{}'", crate::agent::markdown::visible(id)))
}

/// The confirmed failures of earlier runs of a target with their inputs, as they were found and made
/// smaller. Every later run tries them again. Each has the name that it gets as a case.
pub fn earlier(project: &Path, target: &str, most: usize) -> Vec<(String, super::Found, PathBuf)> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for run in runs(project).into_iter().filter(|r| r.target == target) {
        let folder = run_folder(project, target, &run.id);
        for found in run.results.iter().filter(|r| r.verdict == super::Verdict::Confirmed) {
            if !seen.insert(found.id.clone()) {
                continue;
            }
            let first = found.minimized.is_some().then(|| (format!("{}-first", found.id), &found.input));
            for (name, input) in [(found.id.clone(), &found.minimized.clone().unwrap_or_else(|| found.input.clone()))].into_iter().chain(first) {
                let input = folder.join(input);
                if input.is_file() {
                    out.push((name, found.clone(), input));
                }
            }
        }
    }
    out.truncate(most);
    out
}

/// What another chennai asks of a run that goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    Pause,
    Stop,
}

const ASKED: &str = "asked";

pub fn ask(project: &Path, run: &Run, what: Ask) -> Result<(), String> {
    let path = run_folder(project, &run.target, &run.id).join(ASKED);
    seal::refuse_links(&path)?;
    let word = if what == Ask::Pause { "pause" } else { "stop" };
    std::fs::write(&path, word).map_err(|e| format!("{}: {e}", path.display()))
}

/// What was asked, once.
pub fn asked(project: &Path, run: &Run) -> Option<Ask> {
    let path = run_folder(project, &run.target, &run.id).join(ASKED);
    let word = read_back(&path, 16).ok()?;
    let _ = std::fs::remove_file(&path);
    match word.as_slice() {
        b"pause" => Some(Ask::Pause),
        b"stop" => Some(Ask::Stop),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_is_kept_before_there_is_a_target() {
        let dir = tempfile::tempdir().unwrap();
        keep_request(dir.path(), "read", "insider", "can a user of it do harm?").unwrap();
        assert_eq!(request(dir.path(), "read"), ("insider".into(), "can a user of it do harm?".into()));
        assert!(names(dir.path()).is_empty(), "a request alone is no target");
    }

    /// A folder, opened so that its date can be changed.
    fn to_date(folder: &Path) -> std::fs::File {
        let mut options = std::fs::File::options();
        #[cfg(unix)]
        options.read(true);
        // Windows opens a folder only with FILE_FLAG_BACKUP_SEMANTICS, and its
        // date needs FILE_WRITE_ATTRIBUTES.
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::custom_flags(
            std::os::windows::fs::OpenOptionsExt::access_mode(&mut options, 0x100),
            0x0200_0000,
        );
        options.open(folder).unwrap()
    }

    #[test]
    fn old_builds_go_when_they_take_too_much_and_held_ones_stay() {
        let dir = tempfile::tempdir().unwrap();
        let (all, targets) = (dir.path().join("all"), dir.path().join("fuzz"));
        for (at, name) in ["held", "old", "new", "own"].into_iter().enumerate() {
            std::fs::create_dir_all(all.join(name)).unwrap();
            std::fs::create_dir_all(targets.join(name)).unwrap();
            std::fs::write(all.join(name).join("bin"), [0; 100]).unwrap();
            let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000 + at as u64);
            to_date(&all.join(name)).set_modified(time).unwrap();
        }
        let lock = std::fs::File::create(targets.join("held").join(LOCK)).unwrap();
        lock.lock().unwrap();
        trim_builds(&all, &targets, "own", 400);
        assert!(all.join("old").exists());
        trim_builds(&all, &targets, "own", 300);
        let there = |name: &str| all.join(name).exists();
        assert!(there("held") && !there("old") && there("new") && there("own"));
    }
}
