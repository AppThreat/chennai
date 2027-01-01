//! The folder of atom's caches, which every atom command of a project gets with `--cache-dir`.
//!
//! It is below the cache folder of the user, never in the project: atom takes what is in it for its
//! own work, so a project that shipped it could hide findings. Each project has a folder
//! `atom/<name>`, with the caches in `cache` and a sealed file that names the project. Only a folder
//! with that file is read, listed or removed. A cache over 1 GB loses its oldest entries when it is
//! used, and a whole cache goes when its project is gone or it was not used for 30 days.

use crate::agent::seal;
use crate::shared::places;
use crate::shared::run::{self, Launch};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// The sealed file that names the project of a cache folder. Its time is that of the last use.
const MARKER: &str = "chennai-atom-cache.json";
/// The folder that atom writes, beside the marker.
const FILES: &str = "cache";
/// What `chennai fuzz` builds, beside the caches of atom: below the project atom would read the copies
/// of the source again.
const BUILDS: &str = "fuzz";
/// The file whose time says when the unused caches were last looked for.
const PRUNED: &str = "pruned";
/// A cache that was not used for this long is removed.
const UNUSED: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// atom keeps an entry for each version of a source file that it parsed and removes none. Above
/// this size the oldest entries of a project go, until half of it is left.
const MAX_BYTES: u64 = 1024 * 1024 * 1024;
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// The cache of one run of atom.
pub struct Cache {
    pub dir: PathBuf,
    /// The folder of a run that cannot keep a cache, removed with this value.
    _own: Option<tempfile::TempDir>,
}

/// Give `command` the caches of the project at `source`, and keep the value until atom has ended.
pub fn give(command: &mut Launch, source: &Path) -> Result<Cache, String> {
    let source = std::path::absolute(source).map_err(|e| format!("{}: {e}", source.display()))?;
    crate::session::layout::ignore(&source);
    let project = places::project(&source);
    let cache = of_then_prune(&project, places::atom_home(&project).as_deref(), prune_now_and_then)?;
    command.arg("--cache-dir").arg(&cache.dir).writes(&cache.dir);
    Ok(cache)
}

/// The cache of a run, with a look for unused caches after it.
fn of_then_prune(project: &Path, home: Option<&Path>, prune: impl FnOnce(PathBuf)) -> Result<Cache, String> {
    // The cache of this run is marked as used first, or it could be taken for an unused one.
    let cache = of(project, home)?;
    if let Some(all) = home.and_then(Path::parent) {
        prune(all.to_path_buf());
    }
    Ok(cache)
}

/// The cache of `project` in `home`, or else a folder of this run.
fn of(project: &Path, home: Option<&Path>) -> Result<Cache, String> {
    let kept = match home {
        Some(home) => keep(project, home),
        None => Err("there is no cache folder outside of the project and its repository".into()),
    };
    match kept {
        Ok(dir) => {
            trim(&dir, MAX_BYTES);
            Ok(Cache { dir, _own: None })
        }
        Err(why) => {
            let own = run::temp_dir("cache").map_err(|e| format!("no folder for the cache of atom: {e}"))?;
            crate::shared::remark(&format!("[atom] The cache of this run is not kept: {why}."));
            Ok(Cache { dir: own.path().to_path_buf(), _own: Some(own) })
        }
    }
}

/// Make the folders of the cache of `project`. Each is a folder of this user and no link.
fn keep(project: &Path, home: &Path) -> Result<PathBuf, String> {
    let all = home.parent().ok_or("the cache folder has no parent")?;
    places::own_folder(all)?;
    places::own_folder(home)?;
    let dir = home.join(FILES);
    let marker = home.join(MARKER);
    let record = serde_json::json!({ "project": places::resolved(project) }).to_string();
    if seal::read(&marker).as_deref() == Some(record.as_str()) {
        if let Ok(file) = std::fs::File::options().write(true).open(&marker) {
            let _ = file.set_modified(SystemTime::now());
        }
    } else {
        // What chennai did not mark for this user is not for atom to read.
        if dir.symlink_metadata().is_ok() {
            remove_files(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        seal::write(&marker, &record)?;
    }
    places::own_folder(&dir)?;
    Ok(dir)
}

/// The folder for the builds of the fuzz target `name`, if there is a cache folder outside of the project.
pub fn builds(project: &Path, name: &str) -> Option<PathBuf> {
    let home = places::atom_home(project)?;
    keep(project, &home).ok()?;
    let dir = home.join(BUILDS);
    places::own_folder(&dir).ok()?;
    Some(dir.join(name))
}

/// Remove the oldest of atom's entries in `dir` when they take more than `most` bytes: its files,
/// and the folder of each key below `astgen`. Only what has a name that atom gives counts. One that
/// is still wanted is made again. No link is followed.
fn trim(dir: &Path, most: u64) {
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    let named = |name: &str| {
        let parsed = name.strip_suffix(".frag").or_else(|| name.strip_suffix(".ast"));
        let graph = name.strip_prefix("cpg-").and_then(|n| n.strip_suffix(".atom"));
        parsed.is_some_and(|n| hex(n, 64)) || graph.is_some_and(|n| hex(n, 16))
    };
    let listed = |dir: &Path| std::fs::read_dir(dir).into_iter().flatten().flatten();
    let astgen = dir.join("astgen");
    let real = astgen.symlink_metadata().is_ok_and(|m| m.is_dir());
    let keys = real.then(|| listed(&astgen)).into_iter().flatten().filter(|e| hex(&e.file_name().to_string_lossy(), 32));
    let files = listed(dir).filter(|e| named(&e.file_name().to_string_lossy()));
    // The time of an entry is that of its newest file.
    let mut entries: Vec<(SystemTime, u64, PathBuf, bool)> = files
        .filter_map(|e| {
            let metadata = e.metadata().ok().filter(|m| m.is_file())?;
            Some((metadata.modified().ok()?, metadata.len(), e.path(), false))
        })
        .collect();
    entries.extend(keys.filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| {
        let (bytes, newest) = contents(&e.path());
        (newest, bytes, e.path(), true)
    }));
    let mut size: u64 = entries.iter().map(|(_, len, ..)| len).sum();
    if size <= most {
        return;
    }
    entries.sort();
    for (_, len, path, folder) in entries {
        if size <= most / 2 {
            return;
        }
        let gone = if folder { std::fs::remove_dir_all(path) } else { std::fs::remove_file(path) };
        if gone.is_ok() {
            size -= len;
        }
    }
}

/// Remove a folder or a link to one, without following links.
fn remove_files(dir: &Path) -> std::io::Result<()> {
    if dir.symlink_metadata()?.is_dir() { std::fs::remove_dir_all(dir) } else { std::fs::remove_file(dir) }
}

/// The project that chennai marked the folder at `home` for. None for any other folder.
fn project_of(home: &Path) -> Option<PathBuf> {
    let metadata = home.symlink_metadata().ok()?;
    if !metadata.is_dir() || !run::is_mine(&metadata) {
        return None;
    }
    let record: serde_json::Value = serde_json::from_str(&seal::read(&home.join(MARKER))?).ok()?;
    let project = PathBuf::from(record["project"].as_str()?);
    (home.file_name()?.to_str()? == places::name_of(&project)).then_some(project)
}

/// The bytes of the files below `dir` and the time of the newest of them. Links are not followed.
pub fn contents(dir: &Path) -> (u64, SystemTime) {
    let mut open = vec![dir.to_path_buf()];
    let (mut total, mut newest) = (0, SystemTime::UNIX_EPOCH);
    while let Some(folder) = open.pop() {
        for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
            match entry.metadata() {
                Ok(metadata) if metadata.is_dir() => open.push(entry.path()),
                Ok(metadata) if metadata.is_file() => {
                    total += metadata.len();
                    newest = newest.max(metadata.modified().unwrap_or(newest));
                }
                _ => {}
            }
        }
    }
    (total, newest)
}

/// The cache that is kept for `project`, with its size.
pub fn kept(project: &Path) -> Option<(PathBuf, u64)> {
    let home = places::atom_home(project)?;
    (project_of(&home)? == places::resolved(project)).then(|| (home.clone(), contents(&home).0))
}

/// The caches of all projects in the folder `atom` of a cache folder, with their sizes.
pub fn all(atom: &Path) -> Vec<(PathBuf, u64)> {
    let entries = std::fs::read_dir(atom).into_iter().flatten().flatten();
    let mut found: Vec<_> =
        entries.map(|e| e.path()).filter(|p| project_of(p).is_some()).map(|p| (p.clone(), contents(&p).0)).collect();
    found.sort();
    found
}

/// Remove the cache in `home`, if chennai marked it. The marker goes last, so that a removal that
/// stops in the middle can be done again. Anything else in the folder stays, and so does the folder.
pub fn remove(home: &Path) -> Result<(), String> {
    if project_of(home).is_none() {
        return Err(format!("{} is not a cache that chennai marked", home.display()));
    }
    let failed = |e: std::io::Error| format!("{}: {e}", home.display());
    for dir in [FILES, BUILDS].map(|name| home.join(name)) {
        if dir.symlink_metadata().is_ok() {
            remove_files(&dir).map_err(failed)?;
        }
    }
    let marker = home.join(MARKER);
    let _ = std::fs::remove_file(format!("{}.seal", marker.display()));
    std::fs::remove_file(&marker).map_err(failed)?;
    let _ = std::fs::remove_dir(home);
    Ok(())
}

/// Remove the caches of projects that are gone, and those that were not used for 30 days.
fn prune(atom: &Path, now: SystemTime) {
    for entry in std::fs::read_dir(atom).into_iter().flatten().flatten() {
        let home = entry.path();
        let Some(project) = project_of(&home) else { continue };
        let used = home.join(MARKER).metadata().and_then(|m| m.modified()).unwrap_or(now);
        let old = now.duration_since(used).is_ok_and(|age| age > UNUSED);
        if (old || !project.is_dir()) && let Err(why) = remove(&home) {
            crate::shared::remark(&format!("[atom] A cache that is no longer used stays: {why}."));
        }
    }
}

/// Once a day, look for unused caches beside the analysis, which nobody waits for. A run that ends
/// before this is done leaves the rest to a later one.
fn prune_now_and_then(atom: PathBuf) {
    static DONE: std::sync::Once = std::sync::Once::new();
    DONE.call_once(|| {
        let stamp = atom.join(PRUNED);
        let recent = stamp.symlink_metadata().and_then(|m| m.modified());
        if recent.is_ok_and(|at| SystemTime::now().duration_since(at).is_ok_and(|age| age < DAY)) {
            return;
        }
        if places::own_folder(&atom).is_ok() && !stamp.is_symlink() && std::fs::write(&stamp, "").is_ok() {
            std::thread::spawn(move || prune(&atom, SystemTime::now()));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::programs::RealPath;

    /// A temp folder with a project in it, and the cache folder of the project outside of it.
    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().real_path().unwrap();
        let project = root.join("project");
        std::fs::create_dir(&project).unwrap();
        let home = places::atom_home_in(&root.join("caches"), &project).unwrap();
        (dir, project, home)
    }

    #[test]
    fn what_a_project_ships_as_its_cache_is_not_used() {
        let (_dir, project, home) = setup();
        std::fs::create_dir_all(project.join(".chen/cache/compilers")).unwrap();
        let cache = of(&project, Some(&home)).unwrap();
        assert!(!cache.dir.starts_with(&project) && cache._own.is_none(), "{}", cache.dir.display());
        assert_eq!(cache.dir, home.join(FILES));
        assert_eq!(places::atom_home_in(&project.join(".cache"), &project), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(home.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
    }

    #[test]
    fn two_projects_never_share_a_cache() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("caches");
        let of = |p: &str| places::atom_home_in(&base, &dir.path().join(p)).unwrap();
        assert_ne!(of("a/app"), of("b/app"));
    }

    #[test]
    fn only_what_chennai_marked_is_read() {
        let (_dir, project, home) = setup();
        let cache = of(&project, Some(&home)).unwrap();
        std::fs::write(cache.dir.join("kept"), "x").unwrap();
        assert!(of(&project, Some(&home)).unwrap().dir.join("kept").is_file());
        std::fs::remove_file(home.join(MARKER)).unwrap();
        assert!(!of(&project, Some(&home)).unwrap().dir.join("kept").exists());
    }

    #[test]
    fn the_oldest_entries_of_atom_go_when_they_take_too_much() {
        let dir = tempfile::tempdir().unwrap();
        let entry = |n: u64| dir.path().join(format!("{n:064x}.frag"));
        let start = std::time::SystemTime::now() - std::time::Duration::from_secs(100);
        for n in 0..6 {
            std::fs::write(entry(n), [0; 100]).unwrap();
            let file = std::fs::File::options().write(true).open(entry(n)).unwrap();
            file.set_modified(start + std::time::Duration::from_secs(n)).unwrap();
        }
        std::fs::write(dir.path().join("notes.txt"), [0; 1000]).unwrap();
        trim(dir.path(), 600);
        assert!(entry(0).is_file(), "within the bound nothing goes");
        trim(dir.path(), 500);
        assert_eq!((0..6).map(|n| entry(n).is_file()).collect::<Vec<_>>(), [false, false, false, false, true, true]);
        assert!(dir.path().join("notes.txt").is_file());
    }

    #[test]
    fn whole_folders_of_the_javascript_parser_count_and_go_with_the_oldest() {
        let dir = tempfile::tempdir().unwrap();
        let start = SystemTime::now() - Duration::from_secs(100);
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("kept"), [0; 1000]).unwrap();
        let cache = dir.path().join("cache");
        let key = |n: u64| cache.join("astgen").join(format!("{n:032x}"));
        for n in 0..4 {
            std::fs::create_dir_all(key(n).join("src")).unwrap();
            let file = key(n).join("src").join("a.js.json");
            std::fs::write(&file, [0; 100]).unwrap();
            let file = std::fs::File::options().write(true).open(file).unwrap();
            file.set_modified(start + Duration::from_secs(n)).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, key(0).join("link")).unwrap();
        trim(&cache, 300);
        assert_eq!((0..4).map(|n| key(n).exists()).collect::<Vec<_>>(), [false, false, false, true]);
        assert!(outside.join("kept").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn a_cache_behind_a_link_is_not_used() {
        for link in ["atom", "home", "cache"] {
            let (dir, project, home) = setup();
            let elsewhere = dir.path().join("elsewhere");
            std::fs::create_dir(&elsewhere).unwrap();
            let at = match link {
                "atom" => home.parent().unwrap().to_path_buf(),
                "home" => home.clone(),
                _ => home.join(FILES),
            };
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&elsewhere, &at).unwrap();
            let cache = of(&project, Some(&home)).unwrap();
            if link == "cache" {
                // The link was not marked, so it goes and what it leads to stays.
                assert!(cache.dir.symlink_metadata().unwrap().is_dir(), "{link}");
            } else {
                assert!(cache._own.is_some() && !cache.dir.starts_with(&home), "{link}");
            }
            assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0, "{link}");
        }
    }

    #[test]
    fn a_scan_marks_its_cache_as_used_before_unused_ones_are_looked_for() {
        let (_dir, project, home) = setup();
        let cache = of(&project, Some(&home)).unwrap();
        std::fs::write(cache.dir.join("kept"), "x").unwrap();
        let marker = std::fs::File::options().write(true).open(home.join(MARKER)).unwrap();
        marker.set_modified(SystemTime::now() - UNUSED - DAY).unwrap();
        drop(marker);
        let prune_at_once = |all: PathBuf| prune(&all, SystemTime::now());
        let cache = of_then_prune(&project, Some(&home), prune_at_once).unwrap();
        assert!(cache.dir.join("kept").is_file());
    }

    #[test]
    fn caches_that_are_unused_or_of_a_project_that_is_gone_are_removed() {
        let (dir, project, home) = setup();
        let atom = home.parent().unwrap();
        let gone = dir.path().real_path().unwrap().join("gone");
        std::fs::create_dir(&gone).unwrap();
        let other = places::atom_home_in(atom.parent().unwrap(), &gone).unwrap();
        drop(of(&project, Some(&home)).unwrap());
        drop(of(&gone, Some(&other)).unwrap());
        let unmarked = atom.join("unmarked");
        std::fs::create_dir(&unmarked).unwrap();
        std::fs::remove_dir(&gone).unwrap();
        prune(atom, SystemTime::now());
        assert!(home.is_dir() && !other.exists() && unmarked.is_dir());
        assert_eq!(all(atom).len(), 1);
        prune(atom, SystemTime::now() + UNUSED + DAY);
        assert!(!home.exists() && unmarked.is_dir());
        assert!(remove(&unmarked).is_err());
    }
}
