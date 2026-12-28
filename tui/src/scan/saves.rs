//! Telling when files of a project were saved, by reading their sizes and times at an interval.
//! Saves that follow each other are one: it is told after a quiet moment, and only when something
//! differs from the last time. What chennai writes itself and what a scan leaves out do not count.
//!
//! Looking reads the whole project, so it is for a thread that does nothing else.

use super::files::{self, Files};
use crate::shared::places;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long nothing has to change before the saves are told.
const QUIET: Duration = Duration::from_secs(1);
/// The shortest and the longest time between two looks.
const LEAST: Duration = Duration::from_millis(500);
const MOST: Duration = Duration::from_secs(5);
/// Looking takes at most one part in this many of the time.
const SHARE: u32 = 20;

/// Which of the files that changed count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    /// Those that a scan reads: no hidden file, test, installed package or generated file.
    Scanned,
    /// Every file that an analysis is compared with.
    Compared,
}

pub struct Saves {
    root: PathBuf,
    reports_dir: PathBuf,
    /// Folders of the project that chennai writes into.
    own: Vec<PathBuf>,
    which: Which,
    /// The files when the saves were last told, and at the last look.
    told: Files,
    seen: Files,
    changed: Option<Instant>,
    took: Duration,
}

impl Saves {
    /// The files as they are. `None` when there are too many to look at.
    pub fn new(root: &Path, reports_dir: &Path, which: Which) -> Option<Saves> {
        let own = [Some(places::state(root)), places::work_dir()].into_iter().flatten().collect();
        let start = Instant::now();
        let files = files::files(root, reports_dir)?;
        Some(Saves {
            root: root.to_path_buf(),
            reports_dir: reports_dir.to_path_buf(),
            own,
            which,
            told: files.clone(),
            seen: files,
            changed: None,
            took: start.elapsed(),
        })
    }

    /// How long to wait before the next look.
    pub fn interval(&self) -> Duration {
        (self.took * SHARE).clamp(LEAST, MOST)
    }

    /// Look once. Says whether files were saved since this was last so, and are quiet now.
    pub fn look(&mut self) -> bool {
        let start = Instant::now();
        let files = files::files(&self.root, &self.reports_dir);
        self.took = start.elapsed();
        // A project that grew past what is compared tells nothing more.
        files.is_some_and(|files| self.take(files, start))
    }

    fn take(&mut self, files: Files, now: Instant) -> bool {
        if self.differs(&self.seen, &files) {
            self.changed = Some(now);
            self.seen = files;
            return false;
        }
        if self.changed.is_none_or(|changed| now.duration_since(changed) < QUIET) {
            return false;
        }
        self.changed = None;
        // A file that came and went again, such as one that an editor tries, changes nothing.
        let differs = self.differs(&self.told, &self.seen);
        self.told = self.seen.clone();
        differs
    }

    fn differs(&self, a: &Files, b: &Files) -> bool {
        let one_way = |a: &Files, b: &Files| a.iter().any(|(name, state)| b.get(name) != Some(state) && self.counts(name));
        one_way(a, b) || one_way(b, a)
    }

    fn counts(&self, file: &str) -> bool {
        let path = self.root.join(file);
        if self.own.iter().any(|own| path.starts_with(own)) {
            return false;
        }
        self.which == Which::Compared || files::is_own(self.root.to_str(), file) && !self.is_built(file)
    }

    /// Whether the file is what building or running the project writes.
    fn is_built(&self, file: &str) -> bool {
        let mut folder = self.root.clone();
        for part in file.split('/') {
            if part == "__pycache__" || part == "target" && folder.join("Cargo.toml").is_file() {
                return true;
            }
            folder.push(part);
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn project() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("p");
        let reports = root.join("reports");
        for folder in ["src", "tests", "node_modules/a", "target", "reports", ".git"] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        fs::write(root.join("Cargo.toml"), "").unwrap();
        fs::write(root.join("src/a.py"), "a = 1\n").unwrap();
        (dir, root, reports)
    }

    /// Look at the project `after` the first look.
    fn looked(saves: &mut Saves, start: Instant, after: u64) -> bool {
        let files = files::files(&saves.root, &saves.reports_dir).unwrap();
        saves.take(files, start + Duration::from_millis(after))
    }

    #[test]
    fn saves_that_follow_each_other_are_told_once_after_a_quiet_moment() {
        let (_dir, root, reports) = project();
        let mut saves = Saves::new(&root, &reports, Which::Scanned).unwrap();
        let start = Instant::now();
        assert!(!looked(&mut saves, start, 0));
        fs::write(root.join("src/a.py"), "a = 12\n").unwrap();
        assert!(!looked(&mut saves, start, 500), "just saved");
        fs::write(root.join("src/b.py"), "b = 2\n").unwrap();
        assert!(!looked(&mut saves, start, 1200), "saved again");
        assert!(!looked(&mut saves, start, 1700), "not quiet for long enough");
        assert!(looked(&mut saves, start, 2300));
        assert!(!looked(&mut saves, start, 4000), "told once");

        fs::write(root.join("src/4913"), "").unwrap();
        assert!(!looked(&mut saves, start, 5000));
        fs::remove_file(root.join("src/4913")).unwrap();
        assert!(!looked(&mut saves, start, 5500));
        assert!(!looked(&mut saves, start, 7000), "a file that is gone again changes nothing");

        fs::remove_file(root.join("src/b.py")).unwrap();
        assert!(!looked(&mut saves, start, 8000));
        assert!(looked(&mut saves, start, 9100), "a removed file counts");
    }

    #[test]
    fn what_chennai_writes_and_what_a_scan_leaves_out_do_not_count() {
        let (_dir, root, reports) = project();
        let mut saves = Saves::new(&root, &reports, Which::Scanned).unwrap();
        let start = Instant::now();
        fs::create_dir_all(root.join(".chen")).unwrap();
        for file in [
            "reports/report.json", ".chen/x", ".git/index", ".env", "node_modules/a/i.js", "tests/b.py",
            "src/a.min.js", "target/out.rs",
        ] {
            fs::write(root.join(file), "x").unwrap();
        }
        assert!(!looked(&mut saves, start, 100));
        assert!(!looked(&mut saves, start, 2000));
        assert_eq!(saves.interval(), LEAST);
        saves.took = Duration::from_millis(200);
        assert_eq!(saves.interval(), Duration::from_secs(4));
        saves.took = Duration::from_secs(9);
        assert_eq!(saves.interval(), MOST);
    }
}
