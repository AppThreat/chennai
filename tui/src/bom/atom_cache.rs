//! The folder of atom's caches, which every atom command of a project gets with `--cache-dir`: the
//! parsed files of every language and the flow summaries.

use crate::shared::places;
use crate::shared::run::{self, Launch};
use std::path::{Path, PathBuf};

/// The most entries of a cache that are looked at for links. A larger one is not used.
const MAX_ENTRIES: usize = 500_000;

/// The cache of one run of atom.
pub struct Cache {
    pub dir: PathBuf,
    /// The folder of a run that cannot use the one of the project, removed with this value.
    _own: Option<tempfile::TempDir>,
}

/// Give `command` the caches of the project at `source`, and keep the value until atom has ended.
///
/// They are below the state root of the project, which is outside of a project that cannot be
/// written. A project can ship a `.chen` with symbolic links in it, and atom would write where
/// they lead, so such a cache is not used: the run gets a folder of its own.
pub fn give(command: &mut Launch, source: &Path) -> Result<Cache, String> {
    let cache = of(source)?;
    command.arg("--cache-dir").arg(&cache.dir).writes(&cache.dir);
    Ok(cache)
}

fn of(source: &Path) -> Result<Cache, String> {
    let source = std::path::absolute(source).map_err(|e| format!("{}: {e}", source.display()))?;
    crate::session::layout::ignore(&source);
    let state = places::state(&source);
    let dir = places::cache(&source);
    if !is_link(&state) && !holds_link(&dir) && std::fs::create_dir_all(&dir).is_ok() {
        return Ok(Cache { dir, _own: None });
    }
    let own = run::temp_dir("cache").map_err(|e| format!("no folder for the cache of atom: {e}"))?;
    crate::shared::remark(&format!(
        "[atom] {} holds a symbolic link or cannot be made, so the cache of this run is not kept.",
        dir.display()
    ));
    Ok(Cache { dir: own.path().to_path_buf(), _own: Some(own) })
}

fn is_link(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink())
}

/// Whether `dir` or anything below it is a link. What cannot be looked at counts as one.
fn holds_link(dir: &Path) -> bool {
    if dir.symlink_metadata().is_err() {
        return false;
    }
    let mut open = vec![dir.to_path_buf()];
    let mut seen = 0;
    if is_link(dir) {
        return true;
    }
    while let Some(folder) = open.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else { return true };
        for entry in entries {
            let Ok((entry, kind)) = entry.and_then(|e| e.file_type().map(|kind| (e, kind))) else { return true };
            seen += 1;
            if kind.is_symlink() || seen > MAX_ENTRIES {
                return true;
            }
            if kind.is_dir() {
                open.push(entry.path());
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::programs::RealPath;

    #[test]
    fn every_project_keeps_its_cache_below_its_state_root() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().real_path().unwrap();
        let cache = of(&project).unwrap();
        assert_eq!(cache.dir, places::cache(&project));
        assert!(cache.dir.is_dir() && cache._own.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_cache_with_a_link_in_it_is_not_used() {
        for link in [".chen", ".chen/cache", ".chen/cache/astgen/key"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().real_path().unwrap();
            let (project, elsewhere) = (root.join("project"), root.join("elsewhere"));
            let at = project.join(link);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::create_dir_all(&elsewhere).unwrap();
            std::os::unix::fs::symlink(&elsewhere, &at).unwrap();
            let cache = of(&project).unwrap();
            assert!(cache._own.is_some() && !cache.dir.starts_with(&project), "{link}: {}", cache.dir.display());
            assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0, "{link}");
        }
    }
}
