//! The projects that were open when an interface was last left, and those of earlier times. They
//! are offered again; none is opened without being chosen.

use crate::agent::seal;
use crate::config::Config;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The most projects that are remembered of earlier times.
const MOST: usize = 50;

/// What is remembered, without what is no longer there.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recent {
    /// The projects of the sessions when they were last written down, in their order.
    #[serde(default)]
    pub open: Vec<PathBuf>,
    /// Every project that was open lately, the latest first.
    #[serde(default)]
    pub recent: Vec<PathBuf>,
}

fn file() -> PathBuf {
    Config::config_dir().join("sessions.json")
}

pub fn load() -> Recent {
    load_from(&file())
}

/// Write down that these projects are open. What cannot be written is not offered later, which is
/// all that happens.
pub fn save(open: &[PathBuf]) {
    save_to(&file(), open);
}

/// The most of the file that is read.
const MOST_BYTES: u64 = 1 << 20;

/// What is written down, with the projects that are no longer there, which `chennai projects` names.
pub fn load_all(file: &Path) -> Recent {
    let plain = file.metadata().is_ok_and(|m| m.is_file() && m.len() <= MOST_BYTES);
    let text = plain.then(|| std::fs::read_to_string(file).ok()).flatten();
    text.and_then(|text| serde_json::from_str::<Recent>(&text).ok()).unwrap_or_default()
}

/// What is written down, to add to it or take from it. `None` when there is a file that is not
/// understood, which is left as it is and not replaced by a shorter list.
fn to_change(file: &Path) -> Option<Recent> {
    let metadata = match file.metadata() {
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Some(Recent::default()),
        metadata => metadata.ok()?,
    };
    if !metadata.is_file() || metadata.len() > MOST_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(file).ok()?;
    match text.trim().is_empty() {
        true => Some(Recent::default()),
        false => serde_json::from_str(&text).ok(),
    }
}

/// Where the projects are written down.
pub fn path() -> PathBuf {
    file()
}

/// [`load`] from another file than the user's, for an interface that is tried out.
pub fn load_from(file: &Path) -> Recent {
    let mut read = load_all(file);
    read.open.retain(|path| path.exists());
    read.recent.retain(|path| path.exists());
    read
}

/// [`save`] to another file than the user's.
pub fn save_to(file: &Path, open: &[PathBuf]) {
    let mut seen = Vec::new();
    for path in open {
        let path = std::path::absolute(path).unwrap_or_else(|_| path.clone());
        if !seen.contains(&path) {
            seen.push(path);
        }
    }
    let mut recent = seen.clone();
    let _one_writer = seal::lock(file);
    let Some(all) = to_change(file) else { return };
    recent.extend(all.recent.into_iter().filter(|path| !seen.contains(path)));
    recent.truncate(MOST);
    write(file, &Recent { open: seen, recent });
}

fn write(file: &Path, all: &Recent) {
    if let Some(folder) = file.parent() {
        std::fs::create_dir_all(folder).ok();
    }
    if let Ok(text) = serde_json::to_string_pretty(all) {
        crate::agent::report::write_file(file, &text).ok();
    }
}

/// Remember that `project` was worked on, without saying that it is open.
pub fn note_in(file: &Path, project: &Path) {
    let project = std::path::absolute(project).unwrap_or_else(|_| project.to_path_buf());
    let _one_writer = seal::lock(file);
    let Some(mut all) = to_change(file) else { return };
    all.recent.retain(|path| *path != project);
    all.recent.insert(0, project);
    all.recent.truncate(MOST);
    write(file, &all);
}

pub fn note(project: &Path) {
    note_in(&file(), project);
}

/// [`forget_in`] the user's own list.
pub fn forget(project: &Path) -> bool {
    forget_in(&file(), project)
}

/// Take `project` off the list. Returns whether it was on it. A folder that is gone is named by
/// the path that was written down.
pub fn forget_in(file: &Path, project: &Path) -> bool {
    use crate::shared::programs::RealPath;
    let absolute = std::path::absolute(project).unwrap_or_else(|_| project.to_path_buf());
    let real = project.real_path().ok();
    let is_it = |path: &PathBuf| *path == absolute || real.as_ref().is_some_and(|r| path.real_path().is_ok_and(|p| p == *r));
    let _one_writer = seal::lock(file);
    let Some(mut all) = to_change(file) else { return false };
    let before = all.open.len() + all.recent.len();
    all.open.retain(|path| !is_it(path));
    all.recent.retain(|path| !is_it(path));
    let found = before != all.open.len() + all.recent.len();
    if found {
        write(file, &all);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_projects_of_the_last_time_are_offered_and_earlier_ones_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("settings/sessions.json");
        let [a, b, c] = ["a", "b", "c"].map(|name| dir.path().join(name));
        [&a, &b, &c].iter().for_each(|path| std::fs::create_dir(path).unwrap());
        assert_eq!(load_from(&file), Recent::default());
        save_to(&file, &[a.clone(), b.clone()]);
        save_to(&file, std::slice::from_ref(&c));
        assert_eq!(load_from(&file), Recent { open: vec![c.clone()], recent: vec![c.clone(), a.clone(), b.clone()] });
        std::fs::remove_dir(&a).unwrap();
        assert_eq!(load_from(&file).recent, [c.clone(), b.clone()]);
        // What is gone stays written down, until it is forgotten.
        save_to(&file, std::slice::from_ref(&c));
        assert!(load_all(&file).recent.contains(&a));
        note_in(&file, &b);
        assert_eq!(load_all(&file).recent, [b.clone(), c.clone(), a.clone()]);
        assert!(forget_in(&file, &a) && forget_in(&file, &c) && !forget_in(&file, &a));
        assert_eq!(load_all(&file), Recent { open: vec![], recent: vec![b] });
    }

    #[test]
    fn two_that_write_at_once_lose_nothing_and_a_file_that_is_not_understood_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sessions.json");
        std::thread::scope(|scope| {
            for writer in 0..2 {
                let (file, root) = (&file, dir.path());
                scope.spawn(move || (0..10).for_each(|n| note_in(file, &root.join(format!("{writer}-{n}")))));
            }
        });
        assert_eq!(load_all(&file).recent.len(), 20);

        std::fs::write(&file, "not a list").unwrap();
        note_in(&file, dir.path());
        save_to(&file, &[dir.path().to_path_buf()]);
        assert!(!forget_in(&file, dir.path()));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "not a list");
    }
}
