//! The projects that were open when an interface was last left, and those of earlier times. They
//! are offered again; none is opened without being chosen.

use crate::config::Config;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The most projects that are remembered of earlier times.
const MOST: usize = 12;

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

/// [`load`] from another file than the user's, for an interface that is tried out.
pub fn load_from(file: &Path) -> Recent {
    let read = std::fs::read_to_string(file).ok().and_then(|text| serde_json::from_str::<Recent>(&text).ok());
    let mut read = read.unwrap_or_default();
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
    recent.extend(load_from(file).recent.into_iter().filter(|path| !seen.contains(path)));
    recent.truncate(MOST);
    if let Some(folder) = file.parent() {
        std::fs::create_dir_all(folder).ok();
    }
    if let Ok(text) = serde_json::to_string_pretty(&Recent { open: seen, recent }) {
        crate::agent::report::write_file(file, &text).ok();
    }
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
        assert_eq!(load_from(&file).recent, [c, b]);
    }
}
