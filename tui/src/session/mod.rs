//! What chennai leaves in a project, and `chennai session`, which shows and removes it.
//!
//! [`layout`] knows the names, [`plan`] decides what an action removes and removes it, and
//! [`archive`] packs what is removed by `session archive`. While a command works in a project it
//! holds a [`Recording`]: a lock that keeps the removal away, and a sealed list of the files that
//! appeared in the reports folders and whose names are not fixed.

pub mod archive;
pub mod layout;
pub mod plan;

use crate::shared::places;
use crate::agent::seal;
use crate::shared::programs::RealPath;
use layout::{LOCK, SESSION};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// A reports folder with more entries than this is not listed, so none of its unknown files can
/// be removed.
const MAX_LISTED: usize = 50_000;
const SCHEMA: &str = "chennai.session.v1";

/// Size and time of a file when chennai listed it. A file that has changed since is not removed
/// under an unknown name.
pub type State = (u64, u64);

/// The list in `.chen/session.json`.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Record {
    schema: String,
    /// Files below `.chen`, by their path from there with `/`.
    #[serde(default)]
    pub files: BTreeMap<String, State>,
    /// Reports folders outside `.chen`, by their full path, with the files that appeared in them.
    #[serde(default)]
    pub folders: BTreeMap<String, BTreeMap<String, State>>,
}

impl Record {
    pub fn path(project: &Path) -> PathBuf {
        places::state(project).join(SESSION)
    }

    /// The list of the project. `None` when there is a file that chennai did not write for this
    /// user, which is then neither used nor replaced.
    pub fn read(project: &Path) -> Option<Record> {
        let path = Record::path(project);
        if path.symlink_metadata().is_err() {
            return Some(Record::default());
        }
        let text = seal::read(&path)?;
        serde_json::from_str::<Record>(&text).ok().filter(|r| r.schema == SCHEMA)
    }

    pub fn write(&mut self, project: &Path) -> Result<(), String> {
        self.schema = SCHEMA.into();
        let text = serde_json::to_string(self).map_err(|e| e.to_string())?;
        seal::write(&Record::path(project), &text)
    }
}

pub fn state_of(metadata: &std::fs::Metadata) -> State {
    let time = metadata.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    (metadata.len(), time.map_or(0, |t| t.as_nanos() as u64))
}

/// The files of a reports folder, by their path from it with `/`. Links are not listed, because
/// chennai makes none. Of a folder outside `.chen` only the folders that chennai makes are
/// entered. `None` when there are too many entries.
pub fn listing(folder: &Path, inside_chen: bool) -> Option<BTreeMap<String, State>> {
    let mut found = BTreeMap::new();
    let mut pending = vec![(folder.to_path_buf(), String::new())];
    let mut seen = 0;
    while let Some((directory, prefix)) = pending.pop() {
        for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
            seen += 1;
            if seen > MAX_LISTED {
                return None;
            }
            let Ok(name) = entry.file_name().into_string() else { continue };
            let Ok(metadata) = entry.path().symlink_metadata() else { continue };
            if metadata.is_dir() {
                if inside_chen || !prefix.is_empty() || layout::REPORT_FOLDERS.contains(&name.as_str()) {
                    pending.push((entry.path(), format!("{prefix}{name}/")));
                }
            } else if metadata.is_file() {
                found.insert(format!("{prefix}{name}"), state_of(&metadata));
            }
        }
    }
    Some(found)
}

// ---------------------------------------------------------------------------
// The lock
// ---------------------------------------------------------------------------

/// The shared locks that this process holds.
static HELD: Mutex<Vec<(u64, PathBuf, File)>> = Mutex::new(Vec::new());
static NEXT: AtomicU64 = AtomicU64::new(1);

fn open_lock(chen: &Path) -> std::io::Result<File> {
    let path = chen.join(LOCK);
    if path.symlink_metadata().is_ok_and(|m| !m.is_file()) {
        return Err(std::io::Error::other("the lock is not a file"));
    }
    std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)
}

/// Whether `file` is still the lock of the folder. A removal takes the lock away with the rest, and
/// who waited for it then holds a file that nobody else sees.
fn is_lock_of(file: &File, chen: &Path) -> bool {
    let path = chen.join(LOCK);
    let Ok(metadata) = path.symlink_metadata() else { return false };
    let named = plan::Ident::at(&path, &metadata);
    plan::Ident::of_open(file).is_ok_and(|held| (held.device, held.node) == (named.device, named.node))
}

fn share(chen: &Path) -> Option<u64> {
    let file = loop {
        let _ = std::fs::create_dir(chen);
        let file = open_lock(chen).ok()?;
        // Waits while a removal is under way.
        file.lock_shared().ok()?;
        if is_lock_of(&file, chen) {
            break file;
        }
    };
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    HELD.lock().unwrap_or_else(|e| e.into_inner()).push((id, chen.to_path_buf(), file));
    Some(id)
}

/// The lock that a removal holds, so that no other chennai works in the project meanwhile.
pub struct Exclusive {
    file: Option<File>,
    /// The shared locks of this process, to take again.
    own: Vec<u64>,
}

impl Exclusive {
    /// Take the lock of the project. The one recording of whoever asks does not count against it.
    pub fn take(project: &Path) -> Result<Exclusive, String> {
        let chen = places::state(project);
        let held = HELD.lock().unwrap_or_else(|e| e.into_inner());
        let own: Vec<u64> = held.iter().filter(|(_, c, _)| *c == chen).map(|(id, ..)| *id).collect();
        // A second one is another session of this process, or a scan of this one that goes on.
        if own.len() > 1 {
            return Err("this chennai is also working in this project elsewhere; end that work first".into());
        }
        for (_, c, file) in held.iter().filter(|(_, c, _)| *c == chen) {
            file.unlock().map_err(|e| format!("{}: {e}", c.join(LOCK).display()))?;
        }
        let mut lock = Exclusive { file: None, own };
        drop(held);
        let file = open_lock(&chen).map_err(|e| format!("{}: {e}", chen.join(LOCK).display()))?;
        // A program that is being started holds a copy of every lock for an instant.
        let mut waits = 0;
        while file.try_lock().is_err() {
            waits += 1;
            if waits > 20 {
                return Err("another chennai is working in this project; end it first".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if !is_lock_of(&file, &chen) {
            return Err("another chennai has just removed the files of this project".into());
        }
        lock.file = Some(file);
        Ok(lock)
    }

    /// Whether a removal would be refused because of other work in the project, without creating
    /// or changing anything.
    pub fn is_taken(project: &Path) -> bool {
        let chen = places::state(project);
        let own = HELD.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|(_, c, _)| *c == chen).count();
        if own > 0 {
            return own > 1;
        }
        let path = chen.join(LOCK);
        if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return false;
        }
        File::open(path).is_ok_and(|f| matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)))
    }
}

impl Drop for Exclusive {
    fn drop(&mut self) {
        drop(self.file.take());
        for (id, _, file) in HELD.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            if self.own.contains(id) {
                let _ = file.lock_shared();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Recording
// ---------------------------------------------------------------------------

struct Watched {
    folder: PathBuf,
    /// The path from `.chen` to the folder, for a folder inside it.
    inside: Option<String>,
    before: BTreeMap<String, State>,
    /// For a folder outside `.chen`, which other projects may write into too.
    claim: Option<Claim>,
}

/// Says that a run of one project writes into a folder, so that a run of another project that
/// writes there at the same time knows it. There is a file for each folder and project, which a run
/// keeps locked and marks when it ends.
struct Claim {
    file: File,
    began: SystemTime,
}

impl Claim {
    fn of(folder: &Path, project: &Path) -> Option<Claim> {
        let path = Claim::name(folder, project)?;
        std::fs::create_dir_all(path.parent()?).ok()?;
        let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(path).ok()?;
        let began = SystemTime::now();
        file.lock_shared().ok()?;
        Some(Claim { file, began })
    }

    /// Whether a run of another project has written into the folder since this one began, so that
    /// it is not known whose the new files are.
    fn contested(&self, folder: &Path, project: &Path) -> bool {
        // Marked before the others are looked at, so that of two that end together one sees the other.
        let _ = self.file.set_modified(SystemTime::now());
        let Some(own) = Claim::name(folder, project) else { return false };
        let others = std::fs::read_dir(own.parent().unwrap_or(&own)).into_iter().flatten().flatten();
        others.filter(|other| other.path() != own).any(|other| {
            let marked = other.metadata().and_then(|m| m.modified()).is_ok_and(|at| at >= self.began);
            marked || File::open(other.path()).is_ok_and(|f| matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)))
        })
    }

    fn name(folder: &Path, project: &Path) -> Option<PathBuf> {
        let name = |path: &Path| {
            let digest = Sha256::digest(path.to_string_lossy().as_bytes());
            digest.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>()
        };
        Some(seal::user_folder("claims")?.join(name(folder)).join(name(project)))
    }
}

struct Working {
    id: u64,
    project: PathBuf,
    watched: Vec<Watched>,
    lock: Option<u64>,
}

static WORKING: Mutex<Vec<Working>> = Mutex::new(Vec::new());

/// Held by a command while it works in a project. When it is dropped, the files that appeared in
/// the reports folders are added to the list of the project.
#[must_use]
pub struct Recording {
    id: u64,
}

impl Recording {
    /// Call before the command writes anything into `reports`. `project` is the folder that gets
    /// the `.chen`, or a file in it.
    pub fn start(project: &Path, reports: &Path) -> Recording {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        // An atom or a binary stands for the folder that it is in, and one that lies in `.chen`
        // for the project around that.
        let (folder, reports) = match project.parent() {
            Some(parent) if project.is_file() => {
                (parent, reports.strip_prefix(project).map_or_else(|_| reports.to_path_buf(), |r| parent.join(r)))
            }
            _ => (project, reports.to_path_buf()),
        };
        let Ok(folder) = folder.real_path() else { return Recording { id } };
        let project = layout::project_around(&folder);
        // A state root outside of the project names it, and is made here.
        if places::place(&project).moved() && places::open(&project).is_err() {
            return Recording { id };
        }
        let chen = places::state(&project);
        if chen.symlink_metadata().is_ok_and(|m| !m.is_dir()) {
            return Recording { id };
        }
        layout::ignore(&project);
        let lock = chen.is_dir().then(|| share(&chen)).flatten();
        let watched = watch(&project, &reports).into_iter().collect();
        let working = Working { id, project, watched, lock };
        // The folder is noted at once, so that it is known even when the run is killed.
        note(&working, false);
        WORKING.lock().unwrap_or_else(|e| e.into_inner()).push(working);
        Recording { id }
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        finish(|w| w.id == self.id);
    }
}

/// Finish every recording. Call before the process exits without dropping them.
pub fn finish_all() {
    finish(|_| true);
}

fn finish(which: impl Fn(&Working) -> bool) {
    let mut all = WORKING.lock().unwrap_or_else(|e| e.into_inner());
    let done: Vec<Working> = all.extract_if(.., |w| which(w)).collect();
    drop(all);
    for working in done {
        note(&working, true);
        if let Some(lock) = working.lock {
            HELD.lock().unwrap_or_else(|e| e.into_inner()).retain(|(id, ..)| *id != lock);
        }
    }
}

/// Add what this process has written so far in `project` to the list, while it still works there.
pub fn note_so_far(project: &Path) {
    let all = WORKING.lock().unwrap_or_else(|e| e.into_inner());
    all.iter().filter(|w| w.project == project).for_each(|w| note(w, true));
}

/// The project that this process works in.
pub fn current_project() -> Option<PathBuf> {
    WORKING.lock().unwrap_or_else(|e| e.into_inner()).first().map(|w| w.project.clone())
}

fn watch(project: &Path, reports: &Path) -> Option<Watched> {
    // The folder may not exist yet, and it is named as it will be once it does.
    let absolute = std::path::absolute(reports).ok()?;
    let mut existing = absolute.as_path();
    let mut rest = Vec::new();
    while existing.symlink_metadata().is_err() {
        rest.push(existing.file_name()?);
        existing = existing.parent()?;
    }
    let mut folder = existing.real_path().ok()?;
    folder.extend(rest.iter().rev());
    let inside = match folder.strip_prefix(places::resolved(&places::state(project))) {
        Ok(path) => {
            let parts: Option<Vec<&str>> = path.components().map(|c| c.as_os_str().to_str()).collect();
            Some(parts?.iter().map(|p| format!("{p}/")).collect())
        }
        Err(_) => None,
    };
    // `.chen` itself also holds the files of a person, so what appears there is not listed.
    if inside.as_deref() == Some("") {
        return None;
    }
    let before = listing(&folder, inside.is_some())?;
    let claim = inside.is_none().then(|| Claim::of(&folder, project)).flatten();
    Some(Watched { folder, inside, before, claim })
}

/// Add to the list what appeared or changed in the watched folders.
fn note(working: &Working, ended: bool) {
    let project = &working.project;
    if !places::state(project).is_dir() || seal::refuse_links(&Record::path(project)).is_err() {
        return;
    }
    let Some(mut record) = Record::read(project) else { return };
    let mut changed = false;
    for watched in &working.watched {
        let outside = watched.inside.is_none().then(|| watched.folder.to_str()).flatten();
        if let Some(folder) = outside
            && !record.folders.contains_key(folder)
        {
            record.folders.insert(folder.to_string(), BTreeMap::new());
            changed = true;
        }
        if !ended || watched.claim.as_ref().is_some_and(|c| c.contested(&watched.folder, project)) {
            continue;
        }
        let Some(after) = listing(&watched.folder, watched.inside.is_some()) else { continue };
        for (name, state) in after {
            let (list, key) = match (&watched.inside, outside) {
                (Some(prefix), _) => (&mut record.files, format!("{prefix}{name}")),
                (None, Some(folder)) => match record.folders.get_mut(folder) {
                    Some(list) => (list, name.clone()),
                    None => continue,
                },
                (None, None) => continue,
            };
            let before = watched.before.get(&name);
            // New in this run, or listed before and written again by it.
            if before.is_none() || (before != Some(&state) && list.contains_key(&key)) {
                // A name that chennai always knows needs no entry inside `.chen`.
                let parts: Vec<&str> = key.split('/').collect();
                if outside.is_none() && layout::classify(&parts) != layout::Class::Person {
                    continue;
                }
                changed |= list.insert(key, state) != Some(state);
            }
        }
    }
    if changed {
        let _ = record.write(project);
    }
}

/// Note files that chennai wrote outside `.chen`, such as an atom in the project folder. Call only
/// for files that were not there before chennai made them.
pub fn made(project: &Path, files: &[PathBuf]) {
    let Ok(project) = project.real_path() else { return };
    layout::ignore(&project);
    let Some(mut record) = Record::read(&project) else { return };
    let mut changed = false;
    for file in files {
        let Ok(metadata) = file.symlink_metadata() else { continue };
        let Some((Ok(folder), Some(name))) = file.parent().map(|p| (p.real_path(), file.file_name())) else {
            continue;
        };
        let (Some(folder), Some(name)) = (folder.to_str(), name.to_str()) else { continue };
        if metadata.is_file() && !Path::new(folder).starts_with(places::resolved(&places::state(&project))) {
            record.folders.entry(folder.to_string()).or_default().insert(name.to_string(), state_of(&metadata));
            changed = true;
        }
    }
    if changed && seal::refuse_links(&Record::path(&project)).is_ok() {
        let _ = record.write(&project);
    }
}

#[cfg(test)]
mod tests;
