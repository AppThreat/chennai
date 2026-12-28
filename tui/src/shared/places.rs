//! Where chennai keeps what it makes for a project.
//!
//! That is `<project>/.chen`, the state root of the project. A project that cannot be written, and
//! one for which the user names a work folder, has its state root elsewhere, and nothing is written
//! into it: in the work folder, or in the cache folder of the user, or else in the temp folder.
//! What chennai and its tools write for a project lies below its state root, so every path of that
//! kind is asked for here.

use crate::agent::seal;
use crate::session::layout;
use crate::shared::programs::RealPath;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, RwLock};

/// Names the work folder where no `--work-dir` does.
pub const WORK_DIR_VAR: &str = "CHENNAI_WORK_DIR";
/// The file in a state root outside of its project that names the project. It is sealed, so that
/// only what chennai wrote counts.
pub const RECORD: &str = "chennai-project.json";
/// The folder below the cache folder that holds the state roots of projects that cannot be written.
pub const PROJECTS: &str = "projects";
/// What tools keep between runs, below a state root.
pub const TOOLS: &str = "tool";
/// The temp folder of the tools, below a state root or a work folder.
pub const TEMP: &str = "tmp";

/// The work folder that the user named.
static GIVEN: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Why a state root is where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `.chen` of the project.
    Own,
    /// Below the work folder of the user.
    Given,
    /// The project cannot be written: below the cache folder of the user.
    Cache,
    /// Neither can the cache folder: below the temp folder.
    Temp,
    /// Nothing can be written.
    Nowhere,
}

/// The state root of a project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub project: PathBuf,
    pub state: PathBuf,
    pub kind: Kind,
}

impl Place {
    /// Whether the state root is not `.chen` of the project, so that nothing is written there.
    pub fn moved(&self) -> bool {
        self.kind != Kind::Own
    }
}

/// Take the work folder from `--work-dir`, or else from `CHENNAI_WORK_DIR`, or else from
/// `work_dir` in the config file of the user. No file of a project is asked.
pub fn configure(option: Option<&Path>) -> Result<(), String> {
    let chosen = match option {
        Some(dir) => Some(dir.to_path_buf()),
        None => match std::env::var_os(WORK_DIR_VAR).filter(|d| !d.is_empty()) {
            Some(dir) => Some(dir.into()),
            None => crate::config::Config::work_dir()?,
        },
    };
    let dir = chosen.map(|dir| {
        if dir.as_os_str().is_empty() {
            return Err("--work-dir names no folder".to_string());
        }
        let absolute = std::path::absolute(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(resolved(&absolute))
    });
    *GIVEN.write().unwrap_or_else(PoisonError::into_inner) = dir.transpose()?;
    Ok(())
}

/// The work folder that the user named, without links.
pub fn work_dir() -> Option<PathBuf> {
    GIVEN.read().unwrap_or_else(PoisonError::into_inner).clone()
}

/// The path without links, as far as it exists.
pub fn resolved(path: &Path) -> PathBuf {
    if let Ok(real) = path.real_path() {
        return real;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => resolved(parent).join(name),
        _ => std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()),
    }
}

/// The folder of the project that `source` stands for.
pub fn project(source: &Path) -> PathBuf {
    layout::project_around(source)
}

/// Where the state of the project at `source` goes. Nothing is made.
pub fn place(source: &Path) -> Place {
    let project = project(source);
    place_of(project, work_dir(), crate::session::plan::cache_root(), Some(std::env::temp_dir()))
}

fn place_of(project: PathBuf, work: Option<PathBuf>, cache: Option<PathBuf>, temp: Option<PathBuf>) -> Place {
    let own = project.join(layout::CHEN);
    let at = |state: PathBuf, kind: Kind| Place { project: project.clone(), state, kind };
    if let Some(work) = work {
        return at(work.join(name_of(&project)), Kind::Given);
    }
    // A project that is not there is left to whoever opens it to report.
    if !project.is_dir() || is_writable(&project) {
        return at(own, Kind::Own);
    }
    if let Some(cache) = cache.filter(|c| can_make(c)) {
        return at(cache.join(PROJECTS).join(name_of(&project)), Kind::Cache);
    }
    if let Some(temp) = temp.filter(|t| can_make(t)) {
        return at(temp.join(temp_name()).join(name_of(&project)), Kind::Temp);
    }
    at(own, Kind::Nowhere)
}

/// The name of the folder of a project below a work or cache folder.
pub fn name_of(project: &Path) -> String {
    let project = resolved(project);
    let name = project.file_name().map_or_else(|| "project".into(), |n| n.to_string_lossy().into_owned());
    readable_name(&name, &Sha256::digest(project.as_os_str().as_encoded_bytes()))
}

/// `name` with only plain characters, and the start of `digest`.
fn readable_name(name: &str, digest: &[u8]) -> String {
    let name: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '-' })
        .take(48)
        .collect();
    let hash: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
    format!("{}-{hash}", name.trim_start_matches('.'))
}

fn temp_name() -> String {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            safe fn getuid() -> u32;
        }
        format!("chennai-{}", getuid())
    }
    #[cfg(not(unix))]
    "chennai".into()
}

/// Whether chennai can write the state of a project into the project. Nothing is left there.
fn is_writable(project: &Path) -> bool {
    let chen = project.join(layout::CHEN);
    if chen.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        let reports = chen.join(layout::REPORTS);
        return can_write(&chen) && (!reports.is_dir() || can_write(&reports));
    }
    can_write(project)
}

/// Whether files can be made in the folder at `dir`.
pub fn can_write(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        unsafe extern "C" {
            fn access(path: *const std::ffi::c_char, mode: i32) -> i32;
        }
        /// `W_OK` and `X_OK`.
        const WRITE_AND_ENTER: i32 = 2 | 1;
        let Ok(path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else { return false };
        // SAFETY: `path` is a string that ends with a zero and lives through the call.
        dir.is_dir() && unsafe { access(path.as_ptr(), WRITE_AND_ENTER) } == 0
    }
    #[cfg(not(unix))]
    {
        tempfile::tempfile_in(dir).is_ok()
    }
}

/// Whether the folder at `dir` can be written, or made.
pub fn can_make(dir: &Path) -> bool {
    match dir.ancestors().find(|a| a.symlink_metadata().is_ok()) {
        Some(there) => can_write(there),
        None => false,
    }
}

/// The state root of the project at `source`.
pub fn state(source: &Path) -> PathBuf {
    place(source).state
}

/// Where the reports, atoms and BOMs of the project go unless the user names a folder. A program or a
/// package that is opened by itself has a folder of its own there.
pub fn reports(source: &Path) -> PathBuf {
    reports_of(source, source)
}

/// [`reports`] for `path`, where the user may have named another folder as its source.
pub fn reports_of(path: &Path, source: &Path) -> PathBuf {
    let reports = state(source).join(layout::REPORTS);
    match path.file_name() {
        Some(name) if crate::analysis::is_artifact(path) => reports.join(layout::FILES).join(folder_of_file(name)),
        _ => reports,
    }
}

/// The name of the reports folder of one file. The hash keeps names apart that differ only in
/// characters that are replaced, and the folder of the file has no part in it, so that a project can
/// be moved.
fn folder_of_file(name: &OsStr) -> String {
    let digest = Sha256::digest(name.as_encoded_bytes());
    readable_name(&name.to_string_lossy(), &digest)
}

/// The decisions about findings.
pub fn triage(source: &Path) -> PathBuf {
    state(source).join("triage.json")
}

/// What an audit keeps to resume.
pub fn agent_state(source: &Path) -> PathBuf {
    state(source).join("agent-state")
}

/// What the agent remembers about the project.
pub fn facts(source: &Path) -> PathBuf {
    state(source).join("facts-memory")
}

/// The saved conversations.
pub fn conversations(source: &Path) -> PathBuf {
    state(source).join(crate::app::CONVERSATIONS)
}

/// The logs that `--debug` writes.
pub fn debug_logs(source: &Path) -> PathBuf {
    state(source).join("chennai-debug-logs")
}

/// The folder of the caches of atom for every project, below the cache or work folder.
pub const ATOM: &str = "atom";

/// Where chennai keeps what belongs to the cache of atom for the project at `source`: below the cache
/// folder of the user, or below the work folder that the user named. It is never inside the
/// project or the repository around it, where a clone or a pull could put a cache that hides
/// findings. None where there is no such folder.
pub fn atom_home(source: &Path) -> Option<PathBuf> {
    atom_home_in(&work_dir().or_else(crate::session::plan::cache_root)?, &project(source))
}

/// The folder for the cache of `project` below `base`, unless `base` is inside the project or the
/// repository around it.
pub fn atom_home_in(base: &Path, project: &Path) -> Option<PathBuf> {
    let (base, project) = (resolved(base), resolved(project));
    let home = std::env::home_dir().map(|h| resolved(&h));
    let around = repository_around(&project, home.as_deref()).unwrap_or(&project);
    (!base.starts_with(around)).then(|| base.join(ATOM).join(name_of(&project)))
}

/// The outermost folder with a `.git` that holds `project`, which no program is asked for. A
/// repository of the home folder or above does not count: it is the user's own, and the caches of
/// the user are inside it.
fn repository_around<'a>(project: &'a Path, home: Option<&Path>) -> Option<&'a Path> {
    let folders = project.ancestors().filter(|a| home.is_none_or(|home| !home.starts_with(a)));
    folders.filter(|a| a.join(".git").symlink_metadata().is_ok()).last()
}

/// Whether `path` is below a state root, where the project may have put links.
pub fn holds(path: &Path) -> bool {
    path.ancestors().any(is_root)
}

/// Whether the folder at `path` is a state root.
fn is_root(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n == layout::CHEN) || path.join(RECORD).symlink_metadata().is_ok()
}

/// The project that the state root around `path` is for, where that root is outside of it.
pub fn project_of_state(path: &Path) -> Option<PathBuf> {
    path.ancestors().find_map(|root| {
        let record = root.join(RECORD);
        record.symlink_metadata().is_ok().then(|| seal::read(&record))?.and_then(|text| {
            serde_json::from_str::<serde_json::Value>(&text).ok()?["project"].as_str().map(PathBuf::from)
        })
    })
}

/// What to say about a state root that the user did not name and that is not in the project.
pub fn note(source: &Path) -> Option<String> {
    let place = place(source);
    matches!(place.kind, Kind::Cache | Kind::Temp).then(|| {
        format!(
            "{} cannot be written, so chennai keeps what it makes for it in {}.",
            place.project.display(),
            place.state.display()
        )
    })
}

/// Whether the file at `path` is one that chennai reads and does not write: one of a project whose
/// state root is elsewhere.
pub fn keeps_unchanged(path: &Path) -> bool {
    let path = resolved(path);
    let kept = work_dir().is_some_and(|work| path.starts_with(work)) || project_of_state(&path).is_some();
    !kept && place(&path).moved()
}

/// Get ready to work on the project at `source`: refuse a work folder inside of it, and set up a
/// state root outside of it. That root names its project, and starts with the analyses and the
/// decisions that `.chen` of the project holds. Where it is, is said once.
pub fn open(source: &Path) -> Result<Place, String> {
    let place = place(source);
    check(&place)?;
    if !place.moved() || !place.project.is_dir() {
        return Ok(place);
    }
    make_root(&place)?;
    if let Some(note) = note(source) {
        static SAID: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
        if SAID.lock().unwrap_or_else(PoisonError::into_inner).insert(place.state.clone()) {
            crate::shared::remark(&note);
        }
    }
    Ok(place)
}

fn check(place: &Place) -> Result<(), String> {
    if let Some(work) = work_dir().filter(|_| place.kind == Kind::Given)
        && work.starts_with(resolved(&place.project))
    {
        return Err(format!(
            "the work folder {} is inside the project {}. Name a folder outside of it with --work-dir.",
            work.display(),
            place.project.display()
        ));
    }
    if place.kind == Kind::Nowhere {
        return Err(format!(
            "{} cannot be written, and neither can the cache folder of the user or the temp folder. Name a \
             folder that can be written with --work-dir.",
            place.project.display()
        ));
    }
    Ok(())
}

/// Make a folder that only the user can read, and refuse one that someone else made in its place.
pub fn own_folder(dir: &Path) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("{}: {e}", dir.display());
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).map_err(fail)?;
    let metadata = dir.symlink_metadata().map_err(fail)?;
    if !metadata.is_dir() || !crate::shared::run::is_mine(&metadata) {
        return Err(format!("{} is not a folder of this user, so nothing is written there", dir.display()));
    }
    Ok(())
}

fn make_root(place: &Place) -> Result<(), String> {
    if place.kind == Kind::Temp
        && let Some(parent) = place.state.parent()
    {
        own_folder(parent)?;
    }
    own_folder(&place.state)?;
    let project = resolved(&place.project);
    let record = serde_json::json!({ "project": project }).to_string();
    let path = place.state.join(RECORD);
    if seal::read(&path).as_deref() != Some(record.as_str()) {
        seal::write(&path, &record)?;
    }
    take_over(&place.project.join(layout::CHEN), &place.state);
    Ok(())
}

/// Copy what a state root starts with from `.chen` of its project, which is only read. A file that
/// has a seal of this user there has one in its new place too, and any other file has none, so each
/// is trusted as much as it was.
fn take_over(chen: &Path, state: &Path) {
    let is_folder = |path: &Path| path.symlink_metadata().is_ok_and(|m| m.is_dir());
    if !is_folder(chen) {
        return;
    }
    for name in [layout::REPORTS, "facts-memory"] {
        let (from, to) = (chen.join(name), state.join(name));
        if is_folder(&from) && to.symlink_metadata().is_err() {
            copy_tree(&from, &to, 0);
        }
    }
    let (from, to) = (chen.join("triage.json"), state.join("triage.json"));
    if to.symlink_metadata().is_err() {
        copy_file(&from, &to);
    }
}

/// The folders of a reports folder that hold what a run did, which stay where they are.
const LEFT: [&str; 3] = ["runs", "patches", "reproducers"];

fn copy_tree(from: &Path, to: &Path, depth: u8) {
    if depth > 4 || std::fs::create_dir_all(to).is_err() {
        return;
    }
    let mut entries: Vec<_> = std::fs::read_dir(from).into_iter().flatten().flatten().collect();
    // The stamp of an analysis goes last, so that a copy that was stopped does not count.
    entries.sort_by_key(|e| e.file_name() == "scan-stamp");
    for entry in entries {
        let (name, path) = (entry.file_name(), entry.path());
        let Ok(kind) = entry.file_type() else { continue };
        let skipped = name.to_str().is_none_or(|n| depth == 0 && LEFT.contains(&n));
        if kind.is_dir() && !skipped {
            copy_tree(&path, &to.join(name), depth + 1);
        } else if kind.is_file() {
            copy_file(&path, &to.join(name));
        }
    }
}

/// Copy a plain file with its time, which the stamp of an analysis goes by.
fn copy_file(from: &Path, to: &Path) {
    let Ok(metadata) = from.symlink_metadata() else { return };
    if !metadata.is_file() || from.extension().is_some_and(|e| e == "seal") {
        return;
    }
    let mut seal_name = from.as_os_str().to_os_string();
    seal_name.push(".seal");
    let sealed = Path::new(&seal_name).is_file().then(|| seal::read(from)).flatten();
    let copied = match sealed {
        Some(content) => seal::write(to, &content).is_ok(),
        None => std::fs::copy(from, to).is_ok(),
    };
    if copied
        && let Ok(time) = metadata.modified()
        && let Ok(file) = std::fs::File::options().write(true).open(to)
    {
        let _ = file.set_modified(time);
    }
}

/// Where the key of the seals goes when the home folder cannot be written: the work folder, or a
/// folder of this user in the temp folder.
pub fn key_folder() -> Option<PathBuf> {
    if let Some(work) = work_dir() {
        return Some(work);
    }
    let folder = std::env::temp_dir().join(temp_name());
    own_folder(&folder).ok().map(|()| folder)
}

/// The folder in which chennai makes the temp folder of a run: that of the system, or one that can
/// be written.
pub fn run_temp() -> PathBuf {
    let system = std::env::temp_dir();
    if let Some(work) = work_dir() {
        return work.join(TEMP);
    }
    if can_write(&system) {
        return system;
    }
    match crate::session::plan::cache_root().filter(|c| can_make(c)) {
        Some(cache) => cache.join(TEMP),
        None => system,
    }
}

/// What the programs that chennai starts for a project are told about where to write.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tools {
    /// The temp folder, where the one of the system is not to be used.
    pub temp: Option<PathBuf>,
    /// The build cache of Go.
    pub go_cache: Option<PathBuf>,
    /// The build folder of Cargo.
    pub cargo_target: Option<PathBuf>,
    /// Whether the JavaScript frontend of atom is given an empty folder for what its parser writes.
    pub fresh_astgen: bool,
}

/// The folders of the tools for `source`. A project whose state is in `.chen` leaves them where the
/// user has them, except where those cannot be written.
pub fn tools(source: &Path) -> Tools {
    let place = place(source);
    // A state root outside of the project is made by `open`, which looks at whose it is.
    if place.moved() && !place.state.is_dir() {
        return Tools::default();
    }
    let below = |name: &str| place.state.join(TOOLS).join(name);
    let moved = place.moved() && place.project.is_dir();
    Tools {
        temp: (moved || !can_write(&std::env::temp_dir())).then(|| place.state.join(TEMP)),
        go_cache: (moved || !default_go_cache_can_be_made()).then(|| below("go-build")),
        cargo_target: moved.then(|| below("cargo-target")),
        fresh_astgen: moved,
    }
}

fn default_go_cache_can_be_made() -> bool {
    let set = |name: &str| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
    let default = set("GOCACHE").or_else(|| {
        let home = set("HOME").or_else(|| set("USERPROFILE"));
        if cfg!(windows) {
            set("LOCALAPPDATA").map(|p| p.join("go-build"))
        } else if cfg!(target_os = "macos") {
            Some(home?.join("Library/Caches/go-build"))
        } else {
            set("XDG_CACHE_HOME").or_else(|| Some(home?.join(".cache"))).map(|p| p.join("go-build"))
        }
    });
    // Without a home folder Go cannot tell where its cache is.
    default.is_some_and(|dir| can_make(&dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cache_folder_in_the_repository_around_a_project_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        for folder in ["repo/.git", "repo/sub", "repo/inner/.git", "repo/inner/app"] {
            std::fs::create_dir_all(dir.path().join(folder)).unwrap();
        }
        for project in ["sub", "inner/app"] {
            assert_eq!(atom_home_in(&repo.join("uc"), &repo.join(project)), None, "{project}");
            assert!(atom_home_in(&dir.path().join("uc"), &repo.join(project)).is_some(), "{project}");
        }
    }

    #[test]
    fn a_repository_of_the_home_folder_is_not_one_around_a_project() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let project = home.join("code/app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir(home.join(".git")).unwrap();
        assert_eq!(repository_around(&project, Some(&home)), None);
        assert_eq!(repository_around(&project, None), Some(home.as_path()));
    }

    #[test]
    fn a_project_that_can_be_written_keeps_its_state_in_chen() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        std::fs::create_dir(&project).unwrap();
        let place = place_of(project.clone(), None, Some(dir.path().join("cache")), None);
        assert_eq!((place.kind, place.state), (Kind::Own, project.join(".chen")));
        assert!(std::fs::read_dir(&project).unwrap().next().is_none(), "asking leaves nothing behind");
    }

    #[test]
    fn a_work_folder_holds_one_folder_for_each_project() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a/app"), dir.path().join("b/app"));
        for project in [&a, &b] {
            std::fs::create_dir_all(project).unwrap();
        }
        let of = |p: &Path| place_of(p.to_path_buf(), Some(dir.path().join("work")), None, None);
        assert_eq!(of(&a).kind, Kind::Given);
        assert!(of(&a).state.file_name().unwrap().to_string_lossy().starts_with("app-"));
        assert_ne!(of(&a).state, of(&b).state);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&a, dir.path().join("link")).unwrap();
            assert_eq!(of(&dir.path().join("link")).state.file_name(), of(&dir.path().join("link")).state.file_name());
            assert_eq!(name_of(&dir.path().join("link")), name_of(&a));
        }
    }

    #[test]
    fn a_program_or_a_package_has_a_reports_folder_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let root = resolved(dir.path());
        let put = |name: &str, bytes: &[u8]| {
            let path = root.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let shared = root.join(".chen/chennai-reports");
        assert_eq!(reports(&root), shared);
        // An atom stands for its project.
        assert_eq!(reports(&put("app.atom", b"")), shared);
        assert_eq!(reports(&put("notes.txt", b"text")), shared);

        let files = [put("app.apk", b""), put("app b.jar", b""), put("app-b.jar", b""), put("tool", b"\x7fELF")];
        let own: BTreeSet<PathBuf> = files.iter().map(|f| reports(f)).collect();
        assert_eq!(own.len(), files.len());
        assert!(own.iter().all(|folder| folder.parent() == Some(shared.join("files").as_path())), "{own:?}");

        // With a source of its own, the folder is in the state of that.
        let source = root.join("src");
        std::fs::create_dir(&source).unwrap();
        let beside = reports_of(&files[0], &source);
        assert_eq!(beside.file_name(), reports(&files[0]).file_name());
        assert!(beside.starts_with(source.join(".chen/chennai-reports/files")));
    }

    #[cfg(unix)]
    #[test]
    fn a_project_that_cannot_be_written_uses_the_cache_folder_and_then_the_temp_folder() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (project, locked) = (dir.path().join("p"), dir.path().join("locked"));
        for folder in [&project, &locked] {
            std::fs::create_dir(folder).unwrap();
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        if std::fs::write(project.join("x"), "").is_ok() {
            return; // Root writes everywhere.
        }
        let of = |cache: PathBuf, temp: Option<PathBuf>| place_of(project.clone(), None, Some(cache), temp);
        let cache = of(dir.path().join("cache"), None);
        assert_eq!(cache.kind, Kind::Cache);
        assert!(cache.state.starts_with(dir.path().join("cache").join(PROJECTS)));
        assert_eq!(of(locked.join("cache"), Some(dir.path().to_path_buf())).kind, Kind::Temp);
        let nowhere = of(locked.join("cache"), Some(locked.clone()));
        assert_eq!(nowhere.kind, Kind::Nowhere);
        assert!(check(&nowhere).unwrap_err().contains("--work-dir"));
        for folder in [&project, &locked] {
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn a_state_root_outside_of_the_project_starts_with_what_chen_holds_and_names_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        let reports = project.join(".chen/chennai-reports");
        std::fs::create_dir_all(reports.join("runs/1")).unwrap();
        std::fs::write(reports.join("app.atom"), "atom").unwrap();
        std::fs::write(reports.join("runs/1/events.jsonl"), "").unwrap();
        seal::write(&reports.join("scan-stamp"), "stamp").unwrap();
        std::fs::write(project.join(".chen/triage.json"), "{}").unwrap();

        let place = place_of(project.clone(), Some(dir.path().join("work")), None, None);
        make_root(&place).unwrap();
        let taken = place.state.join("chennai-reports");
        assert_eq!(std::fs::read_to_string(taken.join("app.atom")).unwrap(), "atom");
        assert_eq!(seal::read(&taken.join("scan-stamp")).as_deref(), Some("stamp"));
        assert!(!taken.join("runs").exists());
        assert!(seal::is_foreign(&place.state.join("triage.json")), "what had no seal has none");
        let time = |p: &Path| p.join("app.atom").metadata().unwrap().modified().unwrap();
        assert_eq!(time(&taken), time(&reports));
        assert_eq!(project_of_state(&taken.join("app.atom")), Some(resolved(&project)));
        assert!(holds(&taken));
    }
}
