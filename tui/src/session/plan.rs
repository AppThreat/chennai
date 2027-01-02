//! What `chennai session` shows, what an action would remove and keep, and the removal itself.
//!
//! Making a plan changes no file but the list of what this process has written. Applying it checks
//! each path again right before it is removed: it lies in `.chen` or in a listed reports folder, no folder on the way is a link, another file
//! system or another owner's, and the file is still the one that was planned. When in doubt a file
//! is kept, with the reason.

use super::archive;
use super::layout::{self, CHEN, Class, IGNORE, LOCK, SESSION};
use super::{Exclusive, Record, state_of};
use crate::bom::atom_cache;
use crate::shared::places;
use crate::agent::seal;
use crate::model::{Cell, ResultTable};
use crate::shared::programs::{self, RealPath};
use crate::shared::run::{self, Launch, Leftover, Tool};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};

/// The most files that a preview names one by one in a group.
const MAX_NAMED: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Clear,
    Archive,
    Delete { decisions: bool },
}

impl Action {
    pub fn name(self) -> &'static str {
        match self {
            Action::Clear => "clear",
            Action::Archive => "archive",
            Action::Delete { .. } => "delete",
        }
    }

    fn removes(self, class: Class) -> bool {
        match self {
            Action::Clear => class == Class::Cache,
            Action::Archive => matches!(class, Class::Cache | Class::Result | Class::State),
            Action::Delete { decisions } => {
                matches!(class, Class::Cache | Class::Result | Class::State) || (decisions && class == Class::Decision)
            }
        }
    }
}

/// What tells one file from another at the same name, and what protects it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ident {
    pub len: u64,
    /// Nanoseconds since 1970.
    pub modified: u64,
    pub device: u64,
    pub node: u64,
    pub names: u64,
    /// Whether it belongs to the user that runs chennai.
    pub mine: bool,
    pub readonly: bool,
    pub link: bool,
}

impl Ident {
    /// The identity of the file, folder or link at `path`, which is not followed.
    pub fn at(path: &Path, metadata: &Metadata) -> Ident {
        #[cfg(windows)]
        let ident = Ident::on_disk(open_itself(path).ok().as_ref(), metadata);
        #[cfg(not(windows))]
        let ident = {
            let _ = path;
            Ident::of(metadata)
        };
        ident
    }

    /// The identity of an open file.
    pub fn of_open(file: &File) -> std::io::Result<Ident> {
        let metadata = file.metadata()?;
        #[cfg(windows)]
        let ident = Ident::on_disk(Some(file), &metadata);
        #[cfg(not(windows))]
        let ident = Ident::of(&metadata);
        Ok(ident)
    }

    /// Windows says which file it is, and how many names it has, only for a file that is open.
    #[cfg(windows)]
    fn on_disk(file: Option<&File>, metadata: &Metadata) -> Ident {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
        let mut ident = Ident::of(metadata);
        let Some(file) = file else { return ident };
        // SAFETY: the handle is open, and the structure is one that all zero is a value of.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: as above, and the call writes only the structure.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0 {
            ident.device = info.dwVolumeSerialNumber.into();
            ident.node = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
            ident.names = info.nNumberOfLinks.into();
        }
        ident
    }

    fn of(metadata: &Metadata) -> Ident {
        let (len, modified) = state_of(metadata);
        let link = metadata.file_type().is_symlink();
        #[cfg(unix)]
        let (device, node, names) = {
            use std::os::unix::fs::MetadataExt;
            (metadata.dev(), metadata.ino(), metadata.nlink())
        };
        #[cfg(not(unix))]
        let (device, node, names) = (0, 0, 1);
        let readonly = !link && metadata.permissions().readonly();
        Ident { len, modified, device, node, names, mine: run::is_mine(metadata), readonly, link }
    }
}

/// Open the file, folder or link at `path` to ask about it, whatever others do with it.
#[cfg(windows)]
fn open_itself(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT};
    File::options().access_mode(0).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(path)
}

/// A file or link below `.chen` or in a reports folder that the list of the session names.
#[derive(Debug, Clone)]
pub struct Found {
    pub path: PathBuf,
    /// The `.chen` folder or the reports folder that the file must not leave.
    pub base: PathBuf,
    /// The path from `base`.
    pub parts: Vec<String>,
    /// The path as it is shown, from the project when it is inside it.
    pub shown: String,
    pub class: Class,
    pub ident: Ident,
    pub outside: bool,
    /// Why no action may remove it.
    held: Option<String>,
}

struct Survey {
    project: PathBuf,
    files: Vec<Found>,
    /// The folders that chennai or its tools make, which are removed when they are empty.
    folders: Vec<(PathBuf, PathBuf, bool)>,
    record: Option<Record>,
    notes: Vec<String>,
}

#[derive(Debug)]
pub struct Plan {
    pub action: Action,
    pub project: PathBuf,
    pub remove: Vec<Found>,
    pub keep: Vec<(Found, String)>,
    /// What `archive` packs before it removes.
    pub pack: Vec<Found>,
    pub leftovers: Vec<(PathBuf, u64)>,
    /// The caches of atom, which are below the cache folder and not in the project.
    pub atom_caches: Vec<(PathBuf, u64)>,
    pub notes: Vec<String>,
    folders: Vec<(PathBuf, PathBuf)>,
    /// Whether nothing but the files of chennai's bookkeeping stays in `.chen`.
    whole: bool,
}

/// What an applied plan did.
#[derive(Debug, Default)]
pub struct Done {
    pub removed: Vec<String>,
    pub bytes: u64,
    /// What was planned and is still there, with the reason.
    pub failed: Vec<(String, String)>,
    pub archive: Option<PathBuf>,
    pub leftovers: usize,
}

/// The project at `path`, without links. A file stands for the folder that it is in.
pub fn project_of(path: &Path) -> Result<PathBuf, String> {
    let real = path.real_path().map_err(|e| format!("{}: {e}", path.display()))?;
    match real.parent() {
        Some(parent) if real.is_file() => Ok(parent.to_path_buf()),
        _ => Ok(real),
    }
    // A folder that chennai keeps the state of a project in stands for that project.
    .map(|folder| places::project_of_state(&folder).unwrap_or(folder))
}

/// Why the `.chen` of a project is not looked into at all.
fn closed(project: &Path) -> Option<String> {
    let chen = places::state(project);
    let metadata = chen.symlink_metadata().ok()?;
    if metadata.file_type().is_symlink() {
        return Some(format!("{} is a link", chen.display()));
    }
    if !metadata.is_dir() {
        return Some(format!("{} is not a folder", chen.display()));
    }
    if !Ident::at(&chen, &metadata).mine {
        return Some(format!("{} belongs to another user", chen.display()));
    }
    if places::place(project).moved() {
        return None;
    }
    // On a file system without case, another spelling of the name leads here too.
    let spelled = std::fs::read_dir(project).into_iter().flatten().flatten().any(|e| e.file_name() == CHEN);
    (!spelled).then(|| format!("the folder is not spelled {CHEN}"))
}

/// Whether two paths name one folder, however they are spelled.
fn same_folder(a: &Path, b: &Path) -> bool {
    if cfg!(unix) {
        let ident = |p: &Path| p.metadata().ok().map(|m| Ident::at(p, &m)).map(|i| (i.device, i.node));
        ident(a).is_some() && ident(a) == ident(b)
    } else {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    }
}

/// Why nothing may be removed from a project.
fn refusal(project: &Path) -> Option<String> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    let home = home.and_then(|h| Path::new(&h).real_path().ok());
    if project.parent().is_none() {
        return Some("the project is the root of the file system".into());
    }
    if home.is_some_and(|home| home.ancestors().any(|a| same_folder(a, project))) {
        return Some("the project is the home folder, or holds it".into());
    }
    closed(project)
}

fn shown(project: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(project).unwrap_or(path);
    crate::agent::markdown::visible(&relative.to_string_lossy().replace('\\', "/"))
}

fn survey(project: &Path) -> Survey {
    let project = project.to_path_buf();
    let mut survey =
        Survey { project: project.clone(), files: Vec::new(), folders: Vec::new(), record: None, notes: Vec::new() };
    if let Some(why) = closed(&project) {
        survey.notes.push(format!("Nothing in it is looked at, because {why}."));
        return survey;
    }
    let chen = places::state(&project);
    let Ok(metadata) = chen.symlink_metadata() else {
        survey.notes.push(match places::place(&project).moved() {
            true => format!("There is no {} folder.", chen.display()),
            false => format!("There is no {CHEN} folder."),
        });
        return survey;
    };
    super::note_so_far(&project);
    survey.record = Record::read(&project);
    if survey.record.is_none() {
        let list = Record::path(&project);
        let list = list.strip_prefix(&project).unwrap_or(&list).display();
        survey.notes.push(format!("{list} was not written by chennai for this user, so its list is not used."));
    }
    walk_chen(&mut survey, &chen, Ident::at(&chen, &metadata).device);
    walk_folders(&mut survey);
    survey.files.sort_by(|a, b| a.path.cmp(&b.path));
    mark_committed(&mut survey);
    survey
}

fn walk_chen(survey: &mut Survey, chen: &Path, device: u64) {
    let listed = survey.record.as_ref().map(|r| r.files.clone()).unwrap_or_default();
    let mut pending: Vec<(PathBuf, Vec<String>)> = vec![(chen.to_path_buf(), Vec::new())];
    while let Some((directory, parts)) = pending.pop() {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(e) => {
                let found = unreadable(&survey.project, chen, &directory, parts, format!("cannot be read: {e}"));
                survey.files.push(found);
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let mut parts = parts.clone();
            let name = entry.file_name();
            parts.push(name.to_string_lossy().into_owned());
            let Ok(metadata) = path.symlink_metadata() else { continue };
            let ident = Ident::at(&path, &metadata);
            if metadata.is_dir() {
                let held = if ident.device != device {
                    Some("is on another file system")
                } else if !ident.mine {
                    Some("belongs to another user")
                } else {
                    None
                };
                match held {
                    Some(why) => survey.files.push(unreadable(&survey.project, chen, &path, parts, why.into())),
                    None => {
                        if is_own_folder(&parts, &listed) {
                            survey.folders.push((chen.to_path_buf(), path.clone(), parts[0] == "facts-memory"));
                        }
                        pending.push((path, parts));
                    }
                }
                continue;
            }
            let names: Vec<&str> = parts.iter().map(String::as_str).collect();
            let mut class = layout::classify(&names);
            let mut held = None;
            if name.to_str().is_none() {
                class = Class::Person;
            } else if ident.link {
                // A link under a name of chennai's own is removed itself, and never what it leads to.
                held = (class == Class::Person).then(|| "is a link".to_string());
            } else if !metadata.is_file() {
                held = Some("is not a file".to_string());
            } else if class == Class::Person
                && names[0] != layout::ROLES
                && let Some(state) = listed.get(&names.join("/"))
            {
                if *state == (ident.len, ident.modified) {
                    class = layout::listed_class(&names);
                } else {
                    held = Some("changed since chennai listed it".to_string());
                }
            }
            if ident.device != device && !ident.link {
                held = Some("is on another file system".into());
            } else if !ident.mine {
                held = Some("belongs to another user".into());
            }
            survey.files.push(Found {
                shown: shown(&survey.project, &path),
                path,
                base: chen.to_path_buf(),
                parts,
                class,
                ident,
                outside: false,
                held,
            });
        }
    }
}

fn unreadable(project: &Path, base: &Path, path: &Path, parts: Vec<String>, why: String) -> Found {
    Found {
        shown: shown(project, path),
        path: path.to_path_buf(),
        base: base.to_path_buf(),
        parts,
        class: Class::Person,
        ident: path.symlink_metadata().map(|m| Ident::at(path, &m)).unwrap_or_default(),
        outside: false,
        held: Some(why),
    }
}

/// Whether a folder below `.chen` is one that chennai or its tools make.
fn is_own_folder(parts: &[String], listed: &BTreeMap<String, super::State>) -> bool {
    let first = parts.first().map(String::as_str).unwrap_or_default();
    let prefix = format!("{}/", parts.join("/"));
    matches!(
        first,
        "chennai-reports" | "agent-state" | "chennai-debug-logs" | "facts-memory" | "cache" | "astgen" | "pydeps"
            | "compilers"
            | places::TOOLS
            | places::TEMP
    ) || listed.keys().any(|k| k.starts_with(&prefix))
}

/// The listed files of the reports folders outside `.chen`.
fn walk_folders(survey: &mut Survey) {
    let folders = survey.record.as_ref().map(|r| r.folders.clone()).unwrap_or_default();
    for (folder, files) in folders {
        let base = PathBuf::from(&folder);
        // The folder has to be where it was: a folder that is a link now leads somewhere else.
        let Ok(metadata) = base.symlink_metadata() else { continue };
        if !base.is_absolute() || !metadata.is_dir() || base.real_path().ok().as_ref() != Some(&base) {
            survey.notes.push(format!("{folder} is not the folder it was, so nothing in it is looked at."));
            continue;
        }
        let device = Ident::at(&base, &metadata).device;
        for (name, state) in files {
            let parts: Vec<String> = name.split('/').map(String::from).collect();
            if parts.iter().any(|p| p.is_empty() || p == "." || p == ".." || p.contains(['\\', ':'])) {
                continue;
            }
            let path = parts.iter().fold(base.clone(), |p, part| p.join(part));
            // A file that a removal reaches only through a link is not there.
            let Ok(metadata) = way(&base, &parts).and_then(|()| path.symlink_metadata().map_err(|e| e.to_string()))
            else {
                continue;
            };
            if metadata.is_dir() || path.starts_with(places::state(&survey.project)) {
                continue;
            }
            let ident = Ident::at(&path, &metadata);
            let names: Vec<&str> = parts.iter().map(String::as_str).collect();
            let held = if ident.link || !metadata.is_file() {
                Some("is not the file that chennai wrote")
            } else if !layout::is_report_name(&names) {
                Some("is outside .chen and has no name that chennai gives")
            } else if state != (ident.len, ident.modified) {
                Some("changed since chennai listed it")
            } else if ident.device != device {
                Some("is on another file system")
            } else if !ident.mine {
                Some("belongs to another user")
            } else {
                None
            };
            for depth in 1..parts.len() {
                let inner = parts[..depth].iter().fold(base.clone(), |p, part| p.join(part));
                if !survey.folders.iter().any(|(_, f, _)| *f == inner) {
                    survey.folders.push((base.clone(), inner, false));
                }
            }
            survey.files.push(Found {
                shown: shown(&survey.project, &path),
                path,
                base: base.clone(),
                class: if held.is_some() { Class::Person } else { layout::listed_class(&names) },
                parts,
                ident,
                outside: true,
                held: held.map(String::from),
            });
        }
    }
}

/// Keep what git has: a person committed it.
fn mark_committed(survey: &mut Survey) {
    // Each repository that could have the files: the ones around the project and the reports
    // folders, and any that lies below `.chen`.
    let mut places: BTreeSet<PathBuf> = [survey.project.clone()].into();
    for file in &survey.files {
        if file.outside {
            places.insert(file.base.clone());
        }
        if let Some(at) = file.parts.iter().position(|p| p == ".git") {
            places.insert(file.parts[..at].iter().fold(file.base.clone(), |p, part| p.join(part)));
        }
    }
    for place in places {
        if !place.ancestors().any(|a| a.join(".git").symlink_metadata().is_ok()) {
            continue;
        }
        match committed(&place) {
            Ok(tracked) => {
                for file in &mut survey.files {
                    let relative = file.path.strip_prefix(&place).ok().and_then(Path::to_str);
                    if relative.is_some_and(|r| tracked.contains(&r.replace('\\', "/").to_lowercase())) {
                        file.held = Some("is committed to git".into());
                    }
                }
            }
            Err(why) => {
                survey.notes.push(format!("Git could not say what is committed in {}: {why}.", place.display()));
                for file in &mut survey.files {
                    if file.path.starts_with(&place) {
                        file.held = Some("may be committed to git".into());
                    }
                }
            }
        }
    }
}

/// The files that git tracks below `place`, in lower case, since some file systems have no case.
fn committed(place: &Path) -> Result<BTreeSet<String>, String> {
    let git = programs::on_path("git").ok_or("git was not found")?;
    let output = Launch::new(Tool::Git, &git)
        .reads(place)
        .args(["-c", "core.fsmonitor=false", "ls-files", "-z"])
        .current_dir(place)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_NO_LAZY_FETCH", "1")
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).lines().next().unwrap_or("it failed").to_string());
    }
    Ok(output.stdout.split(|b| *b == 0).map(|p| String::from_utf8_lossy(p).to_lowercase()).collect())
}

/// Why `action` keeps a file, or `None` when it removes it.
fn reason(action: Action, file: &Found) -> Option<String> {
    if let Some(why) = &file.held {
        return Some(why.clone());
    }
    if !action.removes(file.class) {
        return Some(match file.class {
            Class::Result => format!("{} keeps reports", action.name()),
            Class::State => format!("{} keeps the audit state", action.name()),
            Class::Decision if matches!(action, Action::Delete { .. }) => {
                "decisions are kept without --with-decisions".into()
            }
            Class::Decision => format!("{} keeps decisions and notes", action.name()),
            Class::Person if file.parts.first().is_some_and(|p| p == layout::ROLES) => "roles of a person".into(),
            Class::Person => "chennai does not know this file".into(),
            Class::Cache | Class::Bookkeeping => "kept".into(),
        });
    }
    if file.class == Class::Decision {
        let sealed = match file.path.extension() {
            Some(e) if e == "seal" => file.path.with_extension(""),
            _ => file.path.clone(),
        };
        if seal::read(&sealed).is_none() {
            return Some("chennai did not write it for this user".into());
        }
    }
    protection(&file.ident)
}

fn protection(ident: &Ident) -> Option<String> {
    if !ident.link && ident.names > 1 {
        return Some("has another name elsewhere (a hard link)".into());
    }
    ident.readonly.then(|| "is read-only".into())
}

fn sealed_name(path: &Path) -> Option<PathBuf> {
    (path.extension()? == "seal").then(|| path.with_extension(""))
}

/// What `action` would do in the project at `path`. Nothing is changed.
pub fn plan(path: &Path, action: Action) -> Result<Plan, String> {
    let project = project_of(path)?;
    if let Some(why) = refusal(&project) {
        return Err(format!("nothing is removed, because {why}"));
    }
    let survey = survey(&project);
    let mut notes = survey.notes;
    if Exclusive::is_taken(&project) {
        notes.push("Another chennai is working in this project, so nothing can be removed until it ends.".into());
    }
    let mut plan = Plan {
        action,
        project: project.clone(),
        remove: Vec::new(),
        keep: Vec::new(),
        pack: Vec::new(),
        leftovers: run::leftovers()
            .into_iter()
            .filter(|l| l.projects.contains(&project))
            .map(|l| (l.path, l.bytes))
            .collect(),
        atom_caches: atom_cache::kept(&project).into_iter().collect(),
        notes,
        folders: survey
            .folders
            .into_iter()
            .filter(|(_, path, facts)| match action {
                Action::Clear => {
                    let top = path.strip_prefix(places::state(&project)).ok().and_then(|p| p.iter().next());
                    top.is_some_and(|t| ["cache", "astgen", "pydeps", "compilers", "chennai-debug-logs", places::TOOLS, places::TEMP].iter().any(|c| t == *c))
                }
                Action::Archive => !facts,
                Action::Delete { .. } => true,
            })
            .map(|(base, path, _)| (base, path))
            .collect(),
        whole: false,
    };
    let (mut books, files): (Vec<Found>, Vec<Found>) =
        survey.files.into_iter().partition(|f| f.class == Class::Bookkeeping);
    for file in files {
        if action == Action::Archive
            && matches!(file.class, Class::Result | Class::State | Class::Decision)
            && !file.ident.link
            && file.held.as_deref().is_none_or(|h| h.contains("git"))
        {
            plan.pack.push(file.clone());
        }
        match reason(action, &file) {
            Some(why) => plan.keep.push((file, why)),
            None => plan.remove.push(file),
        }
    }
    // A file and its seal stay or go together.
    let kept: BTreeSet<PathBuf> = plan
        .keep
        .iter()
        .map(|(f, _)| sealed_name(&f.path).unwrap_or_else(|| f.path.clone()))
        .collect();
    let (stay, go): (Vec<Found>, Vec<Found>) = std::mem::take(&mut plan.remove)
        .into_iter()
        .partition(|f| kept.contains(&sealed_name(&f.path).unwrap_or_else(|| f.path.clone())));
    plan.remove = go;
    plan.keep.extend(stay.into_iter().map(|f| (f, "is kept with the file that it belongs to".into())));

    if matches!(action, Action::Delete { .. }) {
        plan.whole = plan.keep.is_empty();
        let listed_stay = plan.keep.iter().any(|(f, _)| {
            let record = survey.record.as_ref();
            f.outside || record.is_some_and(|r| r.files.contains_key(&f.parts.join("/")))
        });
        books.sort_by_key(|f| f.path.clone());
        for file in books {
            let name = file.parts.join("/");
            let why = match name.as_str() {
                _ if file.held.is_some() => file.held.clone(),
                LOCK => protection(&file.ident),
                places::RECORD if !plan.whole => Some("names the project of the files that stay".into()),
                IGNORE if !plan.whole => Some("stays while other files are in .chen".into()),
                IGNORE => match std::fs::read_to_string(&file.path) {
                    Ok(text) if layout::is_own_ignore(&text) => protection(&file.ident),
                    _ => Some("holds lines of a person".into()),
                },
                _ if survey.record.is_none() => Some("chennai did not write it for this user".into()),
                _ if listed_stay => Some("lists files that stay".into()),
                _ => protection(&file.ident),
            };
            match why {
                Some(why) => plan.keep.push((file, why)),
                None => plan.remove.push(file),
            }
        }
    } else {
        for file in books {
            plan.keep.push((file, "bookkeeping of chennai".into()));
        }
    }
    Ok(plan)
}

/// Whether the folders from `base` to the file at `parts` are still real folders of this user on
/// the file system of `base`.
fn way(base: &Path, parts: &[String]) -> Result<(), String> {
    let mut at = base.to_path_buf();
    let mut device = None;
    for part in std::iter::once(None).chain(parts.iter().take(parts.len().saturating_sub(1)).map(Some)) {
        if let Some(part) = part {
            at.push(part);
        }
        let metadata = at.symlink_metadata().map_err(|e| format!("{}: {e}", at.display()))?;
        let ident = Ident::at(&at, &metadata);
        if ident.link || !metadata.is_dir() {
            return Err(format!("{} is no longer a folder", at.display()));
        }
        if !ident.mine {
            return Err(format!("{} belongs to another user", at.display()));
        }
        if *device.get_or_insert(ident.device) != ident.device {
            return Err(format!("{} is on another file system", at.display()));
        }
    }
    Ok(())
}

/// Remove one planned file, after checking that it is still the one that was planned.
fn remove(file: &Found) -> Result<(), String> {
    way(&file.base, &file.parts)?;
    let metadata = match file.path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    if Ident::at(&file.path, &metadata) != file.ident {
        return Err("changed since the plan was made".into());
    }
    remove_entry(&file.path, &metadata).map_err(|e| e.to_string())
}

fn remove_entry(path: &Path, metadata: &Metadata) -> std::io::Result<()> {
    #[cfg(windows)]
    if metadata.file_type().is_symlink() && std::os::windows::fs::FileTypeExt::is_symlink_dir(&metadata.file_type()) {
        return std::fs::remove_dir(path);
    }
    let _ = metadata;
    std::fs::remove_file(path)
}

/// Do what a plan says. `archives` is the folder for the archive of `archive`.
pub fn apply(plan: &Plan, archives: Option<&Path>) -> Result<Done, String> {
    let mut done = Done::default();
    if let Some(why) = refusal(&plan.project) {
        return Err(format!("nothing is removed, because {why}"));
    }
    let chen = places::state(&plan.project);
    let had_lock = chen.join(LOCK).symlink_metadata().is_ok();
    let lock = chen.is_dir().then(|| Exclusive::take(&plan.project)).transpose()?;

    let mut hashes = BTreeMap::new();
    if !plan.pack.is_empty() {
        let directory = archives.ok_or("there is no folder for archives, so nothing was removed")?;
        let packed = archive::pack(&plan.project, directory, &plan.pack)?;
        done.archive = Some(packed.path);
        hashes = packed.hashes;
        done.failed.extend(packed.left.into_iter().map(|(path, why)| (shown(&plan.project, &path), why)));
    }
    let packed: BTreeSet<&Path> = plan.pack.iter().map(|f| f.path.as_path()).collect();

    let (books, files): (Vec<&Found>, Vec<&Found>) =
        plan.remove.iter().partition(|f| f.class == Class::Bookkeeping);
    for file in files {
        // Nothing that was to be archived goes unless the archive holds it as it is now.
        if packed.contains(file.path.as_path())
            && hashes.get(&file.path).is_none_or(|h| archive::hash_of(&file.path).ok().as_ref() != Some(h))
        {
            done.failed.push((file.shown.clone(), "is not in the archive as it is now".into()));
            continue;
        }
        match remove(file) {
            Ok(()) => {
                done.bytes += file.ident.len;
                done.removed.push(file.shown.clone());
            }
            Err(why) => done.failed.push((file.shown.clone(), why)),
        }
    }

    // The folders of the removed files and the empty ones of chennai, the deepest first.
    let mut folders: BTreeSet<(PathBuf, PathBuf)> = plan.folders.iter().cloned().collect();
    for file in &plan.remove {
        let above = file.path.ancestors().skip(1).take(file.parts.len().saturating_sub(1));
        folders.extend(above.map(|p| (file.base.clone(), p.to_path_buf())));
    }
    let mut folders: Vec<_> = folders.into_iter().collect();
    folders.sort_by_key(|(_, p)| std::cmp::Reverse(p.components().count()));
    for (base, folder) in folders {
        let parts: Option<Vec<String>> = folder
            .strip_prefix(&base)
            .ok()
            .map(|p| p.iter().map(|c| c.to_string_lossy().into_owned()).chain([String::new()]).collect());
        // Only an empty folder can be removed.
        if parts.is_some_and(|parts| !parts[0].is_empty() && way(&base, &parts).is_ok()) {
            let _ = std::fs::remove_dir(&folder);
        }
    }

    remove_caches(&plan.atom_caches, &mut done);

    for leftover in run::leftovers() {
        if leftover.projects.contains(&plan.project) {
            remove_leftover(&leftover, &mut done);
        }
    }

    forget_removed(&plan.project);
    // The list, the ignore file and the lock go last, and only as far as nothing else is left.
    let only_books = std::fs::read_dir(&chen).into_iter().flatten().flatten().all(|e| {
        let name = e.file_name().to_string_lossy().into_owned();
        layout::classify(&[&name]) == Class::Bookkeeping
    });
    for file in books {
        if file.parts.join("/") == IGNORE && !(plan.whole && only_books) {
            continue;
        }
        match remove(file) {
            // The list is written again when files were dropped from it.
            Err(why) if why.starts_with("changed") && file.parts[0].starts_with(SESSION) && plan.whole => {
                if let Err(e) = std::fs::remove_file(&file.path) {
                    done.failed.push((file.shown.clone(), e.to_string()));
                }
            }
            Err(why) => done.failed.push((file.shown.clone(), why)),
            Ok(()) => {
                done.bytes += file.ident.len;
                done.removed.push(file.shown.clone());
            }
        }
    }
    drop(lock);
    // The lock that was made for this removal goes again.
    if !had_lock && way(&chen, &[String::new()]).is_ok() {
        let _ = std::fs::remove_file(chen.join(LOCK));
    }
    if matches!(plan.action, Action::Delete { .. }) && way(&chen, &[String::new()]).is_ok() {
        let _ = std::fs::remove_dir(&chen);
    }
    Ok(done)
}

fn remove_caches(caches: &[(PathBuf, u64)], done: &mut Done) {
    for (path, bytes) in caches {
        match atom_cache::remove(path) {
            Ok(()) => {
                done.bytes += bytes;
                done.removed.push(path.display().to_string());
            }
            Err(why) => done.failed.push((path.display().to_string(), why)),
        }
    }
}

fn remove_leftover(leftover: &Leftover, done: &mut Done) {
    match run::remove_leftover(leftover) {
        Ok(()) => {
            done.leftovers += 1;
            done.bytes += leftover.bytes;
        }
        Err(e) => done.failed.push((leftover.path.display().to_string(), e.to_string())),
    }
}

/// Drop from the list the files that are gone.
fn forget_removed(project: &Path) {
    let chen = places::state(project);
    if Record::path(project).symlink_metadata().is_err() || seal::refuse_links(&Record::path(project)).is_err() {
        return;
    }
    let Some(mut record) = Record::read(project) else { return };
    let count = |r: &Record| r.files.len() + r.folders.values().map(|f| f.len() + 1).sum::<usize>();
    let before = count(&record);
    let there = |base: &Path, name: &str| base.join(name).symlink_metadata().is_ok();
    record.files.retain(|name, _| there(&chen, name));
    record.folders.retain(|folder, files| {
        files.retain(|name, _| there(Path::new(folder), name));
        !files.is_empty()
    });
    if count(&record) != before {
        let _ = record.write(project);
    }
}

// ---------------------------------------------------------------------------
// The shared caches and all leftovers
// ---------------------------------------------------------------------------

/// Where chennai keeps what it can make again.
pub fn cache_root() -> Option<PathBuf> {
    let set = |name: &str| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
    let home = || set("HOME").or_else(|| set("USERPROFILE"));
    set("CHENNAI_CACHE_DIR").or_else(|| {
        if cfg!(windows) {
            set("LOCALAPPDATA").or_else(|| Some(home()?.join("AppData").join("Local"))).map(|p| p.join("chennai").join("cache"))
        } else if cfg!(target_os = "macos") {
            Some(home()?.join("Library").join("Caches").join("chennai"))
        } else {
            set("XDG_CACHE_HOME").or_else(|| Some(home()?.join(".cache"))).map(|p| p.join("chennai"))
        }
    })
}

/// Whether a folder of the caches of chennai is one that chennai or its tools make: the copies of the
/// engine in `jvm-engine/<id>/lib`, and what Go builds in the sandbox in `sandbox/go-build/<two digits>`.
fn is_cache_folder(parts: &[&str]) -> bool {
    match parts {
        ["jvm-engine"] | ["sandbox"] | ["sandbox", "go-build"] => true,
        ["jvm-engine", id] | ["jvm-engine", id, "lib"] => is_engine_id(id),
        ["sandbox", "go-build", two] => two.len() == 2 && is_hex(two),
        _ => false,
    }
}

/// Whether a file below those folders has the name of one that chennai or its tools write there.
fn is_cache_file(parts: &[&str]) -> bool {
    match parts {
        ["jvm-engine", id, ".complete"] => is_engine_id(id),
        ["jvm-engine", id, "lib", jar] => is_engine_id(id) && jar.ends_with(".jar"),
        ["sandbox", "go-build", name] => ["README", "trim.txt", "testexpire.txt"].contains(name),
        ["sandbox", "go-build", _, name] => {
            name.strip_suffix("-a").or(name.strip_suffix("-d")).is_some_and(|id| id.len() == 64 && is_hex(id))
        }
        _ => false,
    }
}

fn is_engine_id(id: &str) -> bool {
    id.split('-').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn is_hex(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// What `clear --all-projects` removes: the caches that all projects share, and the leftovers of all
/// runs. `cache` is the folder of the shared caches, which stay while another chennai `runs`.
pub fn plan_all(cache: Option<&Path>, runs: bool) -> Plan {
    let mut plan = Plan {
        action: Action::Clear,
        project: PathBuf::new(),
        remove: Vec::new(),
        keep: Vec::new(),
        pack: Vec::new(),
        leftovers: run::leftovers().into_iter().map(|l| (l.path, l.bytes)).collect(),
        atom_caches: Vec::new(),
        notes: Vec::new(),
        folders: Vec::new(),
        whole: false,
    };
    let Some(cache) = cache else { return plan };
    if runs {
        plan.notes.push(format!("{} is left, because another chennai is running.", cache.display()));
        return plan;
    }
    let Ok(metadata) = cache.symlink_metadata() else { return plan };
    let ident = Ident::at(cache, &metadata);
    if !metadata.is_dir() || !ident.mine {
        plan.notes.push(format!("{} is not a folder of this user, so it is left.", cache.display()));
        return plan;
    }
    let mut pending: Vec<(PathBuf, Vec<String>)> = vec![(cache.to_path_buf(), Vec::new())];
    while let Some((directory, parts)) = pending.pop() {
        for entry in std::fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            let mut parts = parts.clone();
            parts.push(entry.file_name().to_string_lossy().into_owned());
            let Ok(metadata) = path.symlink_metadata() else { continue };
            let ident = Ident::at(&path, &metadata);
            let names: Vec<&str> = parts.iter().map(String::as_str).collect();
            if metadata.is_dir() {
                // The state of projects that cannot be written, which `clear` of each removes.
                if names == [places::PROJECTS] {
                    continue;
                }
                if names == [places::ATOM] {
                    if ident.mine {
                        plan.atom_caches = atom_cache::all(&path);
                    }
                    continue;
                }
                if is_cache_folder(&names) {
                    plan.folders.push((cache.to_path_buf(), path.clone()));
                    pending.push((path, parts));
                } else {
                    plan.notes.push(format!("{} was not made by chennai, so it is left.", path.display()));
                }
                continue;
            }
            let own = metadata.is_file() && is_cache_file(&names);
            let found = Found {
                shown: path.display().to_string(),
                path,
                base: cache.to_path_buf(),
                parts,
                class: Class::Cache,
                ident,
                outside: true,
                held: (!ident.mine).then(|| "belongs to another user".into()),
            };
            match reason(Action::Clear, &found).filter(|_| own) {
                None if own => plan.remove.push(found),
                why => plan.keep.push((found, why.unwrap_or_else(|| "was not made by chennai".into()))),
            }
        }
    }
    plan
}

pub fn apply_all(plan: &Plan) -> Done {
    let mut done = Done::default();
    for file in &plan.remove {
        match remove(file) {
            Ok(()) => {
                done.bytes += file.ident.len;
                done.removed.push(file.shown.clone());
            }
            Err(why) => done.failed.push((file.shown.clone(), why)),
        }
    }
    let mut folders = plan.folders.clone();
    folders.sort_by_key(|(_, p)| std::cmp::Reverse(p.components().count()));
    for (_, folder) in folders {
        let _ = std::fs::remove_dir(folder);
    }
    remove_caches(&plan.atom_caches, &mut done);
    for leftover in run::leftovers() {
        remove_leftover(&leftover, &mut done);
    }
    done
}

// ---------------------------------------------------------------------------
// Words and JSON
// ---------------------------------------------------------------------------

pub fn size(bytes: u64) -> String {
    match bytes {
        0..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{:.1} KB", bytes as f64 / 1024.0),
        1_048_576..1_073_741_824 => format!("{:.1} MB", bytes as f64 / 1_048_576.0),
        _ => format!("{:.1} GB", bytes as f64 / 1_073_741_824.0),
    }
}

fn age(modified: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    match now.saturating_sub(modified / 1_000_000_000) {
        s @ 0..3600 => format!("{} min", s / 60),
        s @ 3600..86_400 => format!("{} h", s / 3600),
        s => format!("{} d", s / 86_400),
    }
}

fn owner(mine: bool) -> &'static str {
    if cfg!(not(unix)) {
        "-"
    } else if mine {
        "you"
    } else {
        "another user"
    }
}

/// One line for each group of files with the same words, and the names of a small group.
fn grouped(files: &[(&Found, String)]) -> String {
    let mut groups: BTreeMap<(String, &str), Vec<&Found>> = BTreeMap::new();
    for (file, why) in files {
        groups.entry((why.clone(), file.class.name())).or_default().push(file);
    }
    let mut out = String::new();
    for ((why, class), files) in groups {
        let bytes: u64 = files.iter().map(|f| f.ident.len).sum();
        let words = if why.is_empty() { String::new() } else { format!(": {why}") };
        out.push_str(&format!("  {class}, {} file(s), {}{words}\n", files.len(), size(bytes)));
        for file in files.iter().take(MAX_NAMED) {
            out.push_str(&format!("    {}\n", file.shown));
        }
        if files.len() > MAX_NAMED {
            out.push_str(&format!("    and {} more\n", files.len() - MAX_NAMED));
        }
    }
    out
}

const NOT_SEALED: &str = "Reports in an archive open as not sealed, because a seal covers the folder of its file.";

impl Plan {
    pub fn total(&self) -> u64 {
        self.remove.iter().map(|f| f.ident.len).sum::<u64>()
            + self.leftovers.iter().chain(&self.atom_caches).map(|l| l.1).sum::<u64>()
    }

    pub fn words(&self) -> String {
        let place = if self.project.as_os_str().is_empty() {
            "all projects".to_string()
        } else {
            self.project.display().to_string()
        };
        let mut out = format!("session {} of {place}\n", self.action.name());
        if self.action == Action::Archive && !self.pack.is_empty() {
            let bytes = self.pack.iter().map(|f| f.ident.len).sum();
            out.push_str(&format!("Archives {} file(s), {}. {NOT_SEALED}\n", self.pack.len(), size(bytes)));
        }
        out.push_str(&format!("Removes {} file(s), {}:\n", self.remove.len(), size(self.total())));
        let removed: Vec<(&Found, String)> = self.remove.iter().map(|f| (f, String::new())).collect();
        out.push_str(&grouped(&removed));
        for (path, bytes) in &self.leftovers {
            out.push_str(&format!("  leftover of an ended run, {}: {}\n", size(*bytes), path.display()));
        }
        for (path, bytes) in &self.atom_caches {
            out.push_str(&format!("  cache of atom and builds of fuzzing, {}: {}\n", size(*bytes), path.display()));
        }
        let kept: Vec<(&Found, String)> = self.keep.iter().map(|(f, why)| (f, why.clone())).collect();
        if !kept.is_empty() {
            out.push_str(&format!("Keeps {} file(s):\n{}", kept.len(), grouped(&kept)));
        }
        for note in &self.notes {
            out.push_str(&format!("{note}\n"));
        }
        out
    }

    pub fn json(&self) -> Value {
        let file = |f: &Found| json!({"path": f.shown, "class": f.class, "bytes": f.ident.len});
        json!({
            "action": self.action.name(),
            "project": (!self.project.as_os_str().is_empty()).then(|| self.project.display().to_string()),
            "remove": self.remove.iter().map(file).collect::<Vec<_>>(),
            "keep": self.keep.iter().map(|(f, why)| {
                let mut value = file(f);
                value["reason"] = json!(why);
                value
            }).collect::<Vec<_>>(),
            "archive": self.pack.iter().map(file).collect::<Vec<_>>(),
            "leftovers": self.leftovers.iter().map(|(p, b)| json!({"path": p, "bytes": b})).collect::<Vec<_>>(),
            "atom_caches": self.atom_caches.iter().map(|(p, b)| json!({"path": p, "bytes": b})).collect::<Vec<_>>(),
            "bytes": self.total(),
            "notes": self.notes,
        })
    }
}

/// The rows of a preview in the interface, at most this many removed and as many kept.
const MAX_ROWS: usize = 400;

fn row(cells: &[&str]) -> Vec<Cell> {
    cells.iter().map(|v| Cell { v: v.to_string(), k: String::new() }).collect()
}

fn result_table(title: String, columns: &[&str], rows: Vec<Vec<Cell>>, total: usize) -> ResultTable {
    let columns = columns.iter().map(|c| c.to_string()).collect();
    ResultTable { title, columns, rows, total: total as i64, offset: 0 }
}

impl Plan {
    /// What the plan does, in one line.
    pub fn summary(&self) -> String {
        let mut text = format!(
            "session {} removes {} file(s), {}, and keeps {}",
            self.action.name(),
            self.remove.len(),
            size(self.total()),
            self.keep.len()
        );
        if self.action == Action::Archive && !self.pack.is_empty() {
            text.push_str(&format!(
                "; {} file(s) are archived first and open as not sealed there",
                self.pack.len()
            ));
        }
        for note in &self.notes {
            text.push_str(&format!(". {note}"));
        }
        text
    }

    pub fn table(&self) -> ResultTable {
        let removed = self.remove.iter().take(MAX_ROWS).map(|f| {
            row(&["remove", f.class.name(), &size(f.ident.len), &f.shown, ""])
        });
        let leftovers = self.leftovers.iter().map(|(path, bytes)| {
            row(&["remove", "leftover", &size(*bytes), &path.display().to_string(), "of an ended run"])
        });
        let kept = self.keep.iter().take(MAX_ROWS).map(|(f, why)| {
            row(&["keep", f.class.name(), &size(f.ident.len), &f.shown, why])
        });
        let caches = self.atom_caches.iter().map(|(path, bytes)| {
            row(&["remove", "cache", &size(*bytes), &path.display().to_string(), "of atom"])
        });
        let rows = removed.chain(leftovers).chain(caches).chain(kept).collect();
        let total = self.remove.len() + self.keep.len() + self.leftovers.len() + self.atom_caches.len();
        result_table(self.summary(), &["fate", "class", "size", "path", "reason"], rows, total)
    }
}

impl Done {
    pub fn words(&self) -> String {
        let mut out = String::new();
        if let Some(path) = &self.archive {
            out.push_str(&format!("Archived to {}\n{NOT_SEALED}\n", path.display()));
        }
        out.push_str(&format!("Removed {} file(s), {}.\n", self.removed.len(), size(self.bytes)));
        if self.leftovers > 0 {
            out.push_str(&format!("Removed {} leftover(s) of ended runs.\n", self.leftovers));
        }
        for (path, why) in &self.failed {
            out.push_str(&format!("Kept {path}: {why}\n"));
        }
        out
    }

    pub fn json(&self) -> Value {
        json!({
            "removed": self.removed,
            "bytes": self.bytes,
            "leftovers": self.leftovers,
            "archive": self.archive,
            "failed": self.failed.iter().map(|(p, why)| json!({"path": p, "reason": why})).collect::<Vec<_>>(),
        })
    }
}

/// What a project holds, for `session list` and `session show`.
pub struct Listing {
    pub project: PathBuf,
    pub files: Vec<Found>,
    pub leftovers: Vec<(PathBuf, u64)>,
    pub atom_caches: Vec<(PathBuf, u64)>,
    pub archives: Vec<(PathBuf, u64)>,
    pub notes: Vec<String>,
}

pub fn list(path: &Path, archives: Option<&Path>) -> Result<Listing, String> {
    let project = project_of(path)?;
    let survey = survey(&project);
    Ok(Listing {
        files: survey.files,
        leftovers: run::leftovers()
            .into_iter()
            .filter(|l| l.projects.contains(&project))
            .map(|l| (l.path, l.bytes))
            .collect(),
        atom_caches: atom_cache::kept(&project).into_iter().collect(),
        archives: archives.map(|a| archive::of_project(a, &project)).unwrap_or_default(),
        notes: survey.notes,
        project,
    })
}

/// A group of `session list`: files of one class in one folder.
struct Group {
    place: String,
    class: Class,
    files: usize,
    bytes: u64,
    newest: u64,
    mine: bool,
}

impl Listing {
    fn groups(&self) -> Vec<Group> {
        let mut groups: BTreeMap<(String, &str, bool), Group> = BTreeMap::new();
        let place = places::place(&self.project);
        // A state root outside of the project is named in full.
        let root = if place.moved() { place.state.display().to_string() } else { CHEN.to_string() };
        for file in &self.files {
            let place = if file.outside {
                file.base.display().to_string()
            } else if file.parts.len() > 1 {
                format!("{root}/{}/", file.parts[0])
            } else if file.class == Class::Cache {
                format!("{root}/*.frag")
            } else {
                file.shown.clone()
            };
            let group = groups.entry((place.clone(), file.class.name(), file.ident.mine)).or_insert(Group {
                place,
                class: file.class,
                files: 0,
                bytes: 0,
                newest: 0,
                mine: file.ident.mine,
            });
            group.files += 1;
            group.bytes += file.ident.len;
            group.newest = group.newest.max(file.ident.modified);
        }
        groups.into_values().collect()
    }

    fn total(&self) -> u64 {
        self.files.iter().map(|f| f.ident.len).sum()
    }

    pub fn words(&self) -> String {
        let mut out = format!(
            "{}: {} file(s), {}\n",
            self.project.display(),
            self.files.len(),
            size(self.total())
        );
        for group in self.groups() {
            out.push_str(&format!(
                "  {:<11} {:>9}  {:>6}  {:<6} {:>5} file(s)  {}\n",
                group.class.name(),
                size(group.bytes),
                age(group.newest),
                owner(group.mine),
                group.files,
                group.place,
            ));
        }
        for (path, bytes) in &self.leftovers {
            out.push_str(&format!("  leftover of an ended run, {}: {}\n", size(*bytes), path.display()));
        }
        for (path, bytes) in &self.atom_caches {
            out.push_str(&format!("  cache of atom and builds of fuzzing, {}: {}\n", size(*bytes), path.display()));
        }
        for (path, bytes) in &self.archives {
            out.push_str(&format!("  archive, {}: {}\n", size(*bytes), path.display()));
        }
        for note in &self.notes {
            out.push_str(&format!("{note}\n"));
        }
        out
    }

    /// Every file with its class.
    pub fn show(&self) -> String {
        let mut out = format!("{}\n", self.project.display());
        for file in &self.files {
            let note = file.held.as_ref().map(|why| format!("  ({why})")).unwrap_or_default();
            out.push_str(&format!(
                "  {:<11} {:>9}  {:>6}  {:<6} {}{note}\n",
                file.class.name(),
                size(file.ident.len),
                age(file.ident.modified),
                owner(file.ident.mine),
                file.shown,
            ));
        }
        for (path, bytes) in &self.atom_caches {
            out.push_str(&format!("  cache of atom and builds of fuzzing, {}: {}\n", size(*bytes), path.display()));
        }
        for note in &self.notes {
            out.push_str(&format!("{note}\n"));
        }
        out
    }

    pub fn summary(&self) -> String {
        format!("chennai keeps {} file(s), {}, for this project", self.files.len(), size(self.total()))
    }

    pub fn table(&self) -> ResultTable {
        let mut rows: Vec<Vec<Cell>> = self
            .groups()
            .iter()
            .map(|g| {
                row(&[g.class.name(), &g.files.to_string(), &size(g.bytes), &age(g.newest), owner(g.mine), &g.place])
            })
            .collect();
        for (what, list) in [("leftover", &self.leftovers), ("cache of atom and builds of fuzzing", &self.atom_caches), ("archive", &self.archives)] {
            rows.extend(list.iter().map(|(p, b)| row(&[what, "1", &size(*b), "", "", &p.display().to_string()])));
        }
        let total = rows.len();
        result_table(self.summary(), &["class", "files", "size", "age", "owner", "where"], rows, total)
    }

    pub fn json(&self, files: bool) -> Value {
        let path_bytes = |list: &[(PathBuf, u64)]| {
            list.iter().map(|(p, b)| json!({"path": p, "bytes": b})).collect::<Vec<_>>()
        };
        let mut value = json!({
            "project": self.project,
            "bytes": self.total(),
            "groups": self.groups().iter().map(|g| json!({
                "place": g.place, "class": g.class, "files": g.files, "bytes": g.bytes,
                "modified": g.newest / 1_000_000_000, "owner": owner(g.mine),
            })).collect::<Vec<_>>(),
            "leftovers": path_bytes(&self.leftovers),
            "atom_caches": path_bytes(&self.atom_caches),
            "archives": path_bytes(&self.archives),
            "notes": self.notes,
        });
        if files {
            value["files"] = self
                .files
                .iter()
                .map(|f| {
                    json!({
                        "path": f.shown, "class": f.class, "bytes": f.ident.len,
                        "modified": f.ident.modified / 1_000_000_000, "owner": owner(f.ident.mine),
                        "held": f.held,
                    })
                })
                .collect();
        }
        value
    }
}
