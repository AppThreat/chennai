//! Telling when files of a project were saved, by reading their sizes and times at an interval.
//! Saves that follow each other are one: it is told after a quiet moment, and only when something
//! differs from the last time. What chennai writes itself, what a scan leaves out and what a build
//! writes do not count, and neither does a file that is the program's own standard output or error.
//! A log file that alone started several scans in a row without a difference starts no more. Files
//! that never come to rest are told after a longest wait.
//!
//! Looking reads the whole project, so it is for a thread that does nothing else.

use super::files::{self, Files};
use crate::session::plan::Ident;
use crate::agent::markdown::visible;
use crate::shared::places;
use std::collections::BTreeSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long nothing has to change before the saves are told.
const QUIET: Duration = Duration::from_secs(1);
/// The longest that a save waits for the files to be quiet.
const LONGEST: Duration = Duration::from_secs(8);
/// The shortest and the longest time between two looks.
const LEAST: Duration = Duration::from_millis(500);
const MOST: Duration = Duration::from_secs(5);
/// Looking takes at most one part in this many of the time.
const SHARE: u32 = 20;
/// How many scans in a row without a difference make the files that started them quiet.
const FRUITLESS: u32 = 3;

/// The files that the standard output and error are written to, where they are files.
fn streams() -> Vec<(u64, u64)> {
    #[cfg(unix)]
    let open = {
        use std::os::fd::AsFd;
        [std::io::stdout().as_fd().try_clone_to_owned(), std::io::stderr().as_fd().try_clone_to_owned()]
    };
    #[cfg(windows)]
    let open = {
        use std::os::windows::io::AsHandle;
        [std::io::stdout().as_handle().try_clone_to_owned(), std::io::stderr().as_handle().try_clone_to_owned()]
    };
    open.into_iter().flatten().filter_map(|stream| identity(&File::from(stream))).collect()
}

/// Whether the name says that the file holds what a program said. No rule reads such a file.
fn is_log(file: &str) -> bool {
    let name = file.rsplit('/').next().unwrap_or(file);
    // A log that was rotated has a number after its ending.
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit()).trim_end_matches('.');
    let end = name.rsplit_once('.').map(|(_, end)| end.to_ascii_lowercase());
    end.is_some_and(|end| ["log", "out", "err", "trace", "pid", "tmp"].contains(&end.as_str()))
}

/// Which file on which disk an open regular file is.
fn identity(file: &File) -> Option<(u64, u64)> {
    let ident = file.metadata().ok().filter(|m| m.is_file()).and_then(|_| Ident::of_open(file).ok())?;
    Some((ident.device, ident.node))
}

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
    /// When the first of the changes that are not told yet was seen.
    since: Option<Instant>,
    took: Duration,
    /// Whether the project grew too large to be looked at, and what is to be said of that.
    lost: bool,
    said: Option<String>,
    /// The program's own output, by disk and file.
    streams: Vec<(u64, u64)>,
    /// The files of the saves that were last told.
    started: BTreeSet<String>,
    /// Those that started the last scans without a difference, and how many scans.
    fruitless: (BTreeSet<String>, u32),
    quiet: BTreeSet<String>,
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
            since: None,
            lost: false,
            said: None,
            took: start.elapsed(),
            streams: streams(),
            started: BTreeSet::new(),
            fruitless: Default::default(),
            quiet: BTreeSet::new(),
        })
    }

    /// How long to wait before the next look.
    pub fn interval(&self) -> Duration {
        (self.took * SHARE).clamp(LEAST, MOST)
    }

    /// Say what the scan that the last saves started found. Returns a line for the user when the
    /// files of those saves start no more scans.
    pub fn found(&mut self, no_difference: bool) -> Option<String> {
        let started = std::mem::take(&mut self.started);
        if !no_difference || started.is_empty() {
            self.fruitless = Default::default();
            return None;
        }
        if self.fruitless.0 != started {
            self.fruitless = (started, 0);
        }
        self.fruitless.1 += 1;
        // Code, templates and settings are edited many times without a change of the findings, and
        // the next change can add one.
        if self.fruitless.1 < FRUITLESS || !self.fruitless.0.iter().all(|file| is_log(file)) {
            return None;
        }
        let (quiet, _) = std::mem::take(&mut self.fruitless);
        let named: Vec<String> = quiet.iter().take(3).map(|file| visible(file).replace('\n', " ")).collect();
        let more = if quiet.len() > named.len() { " and others" } else { "" };
        self.quiet.extend(quiet);
        Some(format!("No more scans for saves of {}{more}: {FRUITLESS} in a row found no difference.", named.join(", ")))
    }

    /// Look once. Says whether files were saved since this was last so, and are quiet at `now`.
    pub fn look(&mut self, now: Instant) -> bool {
        let start = Instant::now();
        let files = files::files(&self.root, &self.reports_dir);
        self.took = start.elapsed();
        self.saw(files, now)
    }

    /// What one look found: nothing when the project is too large to look at.
    fn saw(&mut self, files: Option<Files>, now: Instant) -> bool {
        let Some(files) = files else {
            if !std::mem::replace(&mut self.lost, true) {
                self.said = Some("The project has too many files to watch now, so saves are not seen.".into());
            }
            return false;
        };
        self.lost = false;
        self.take(files, now)
    }

    /// What the user has to be told about the looks, once.
    pub fn said(&mut self) -> Option<String> {
        self.said.take()
    }

    fn take(&mut self, files: Files, now: Instant) -> bool {
        let changing = !self.changed_files(&self.seen, &files).is_empty();
        if changing {
            self.changed = Some(now);
            self.since.get_or_insert(now);
            self.seen = files;
        }
        let quiet = !changing && self.changed.is_some_and(|changed| now.duration_since(changed) >= QUIET);
        let long = self.since.is_some_and(|since| now.duration_since(since) >= LONGEST);
        if !quiet && !long {
            return false;
        }
        (self.changed, self.since) = (None, None);
        // A file that came and went again, such as one that an editor tries, changes nothing.
        let changed = self.changed_files(&self.told, &self.seen);
        self.told = self.seen.clone();
        let differs = !changed.is_empty();
        if differs {
            self.started = changed;
        }
        differs
    }

    /// The files that count and are not the same in `a` and `b`.
    fn changed_files(&self, a: &Files, b: &Files) -> BTreeSet<String> {
        let one_way = |a: &Files, b: &Files| {
            let other = a.iter().filter(|(name, state)| b.get(*name) != Some(state) && self.counts(name));
            other.map(|(name, _)| name.clone()).collect::<Vec<_>>()
        };
        one_way(a, b).into_iter().chain(one_way(b, a)).collect()
    }

    /// Whether the file is where the program writes what it says.
    fn is_stream(&self, path: &Path) -> bool {
        !self.streams.is_empty()
            && path.symlink_metadata().is_ok_and(|metadata| {
                let ident = Ident::at(path, &metadata);
                self.streams.contains(&(ident.device, ident.node))
            })
    }

    fn counts(&self, file: &str) -> bool {
        let path = self.root.join(file);
        if self.quiet.contains(file) || self.own.iter().any(|own| path.starts_with(own)) || self.is_stream(&path) {
            return false;
        }
        !self.is_built(file) && (self.which == Which::Compared || files::is_own(self.root.to_str(), file))
    }

    /// Whether the file is what building or running the project writes.
    fn is_built(&self, file: &str) -> bool {
        let mut folder = self.root.clone();
        let beside = |folder: &Path, names: &[&str]| names.iter().any(|name| folder.join(name).is_file());
        const GRADLE: &[&str] = &["build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"];
        for part in file.split('/') {
            if part == "__pycache__"
                || part == "target" && beside(&folder, &["Cargo.toml", "pom.xml"])
                || part == "build" && beside(&folder, GRADLE)
            {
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

    #[test]
    fn the_output_of_the_program_and_files_that_start_scans_for_nothing_are_passed_over() {
        let (_dir, root, reports) = project();
        let mut saves = Saves::new(&root, &reports, Which::Scanned).unwrap();
        // As `2>err.log` has it.
        let log = File::create(root.join("err.log")).unwrap();
        saves.streams = identity(&log).into_iter().collect();
        let start = Instant::now();
        fs::write(root.join("err.log"), "more\n").unwrap();
        assert!(!looked(&mut saves, start, 100));
        assert!(!looked(&mut saves, start, 2000));

        // As `| tee x.log` has it: the file is written because of each scan.
        let save = |saves: &mut Saves, file: &str, round: u64| {
            fs::write(root.join(file), "x".repeat(round as usize)).unwrap();
            assert!(!looked(saves, start, round * 10_000));
            looked(saves, start, round * 10_000 + 2000)
        };
        for round in 1..3 {
            assert!(save(&mut saves, "x.log", round));
            assert_eq!(saves.found(true), None);
        }
        assert!(save(&mut saves, "x.log", 3));
        let said = saves.found(true).unwrap();
        assert!(said.contains("x.log"), "{said}");
        assert!(!save(&mut saves, "x.log", 4), "it starts no more");

        // Source code is never passed over, and a difference starts the count again.
        for round in 5..10 {
            assert!(save(&mut saves, "src/a.py", round));
            assert_eq!(saves.found(true), None);
        }
        for (round, same) in [(10, true), (11, true), (12, false), (13, true), (14, true)] {
            assert!(save(&mut saves, "y.log", round));
            assert_eq!(saves.found(same), None, "{round}");
        }
    }

    /// Change `file` and look until the save is told or not.
    fn saved(saves: &mut Saves, start: Instant, file: &str, round: u64) -> bool {
        fs::write(saves.root.join(file), "x".repeat(round as usize)).unwrap();
        assert!(!looked(saves, start, round * 20_000));
        looked(saves, start, round * 20_000 + 2000)
    }

    #[test]
    fn a_template_or_another_file_that_rules_read_is_never_passed_over() {
        let (_dir, root, reports) = project();
        fs::create_dir_all(root.join("templates")).unwrap();
        let mut saves = Saves::new(&root, &reports, Which::Scanned).unwrap();
        let start = Instant::now();
        let mut round = 0;
        for file in ["templates/index.html", "page.erb", "View.cshtml", "AndroidManifest.xml", "app.properties"] {
            for _ in 0..4 {
                round += 1;
                assert!(saved(&mut saves, start, file, round), "{file} {round}");
                assert_eq!(saves.found(true), None, "{file}");
            }
        }
    }

    #[test]
    fn a_file_that_is_written_all_the_time_holds_no_save_up() {
        let (_dir, root, reports) = project();
        let mut saves = Saves::new(&root, &reports, Which::Scanned).unwrap();
        let start = Instant::now();
        fs::write(root.join("src/a.py"), "a = 12345\n").unwrap();
        // A server that appends to its log every 400 ms.
        let told = (1..40u64).find(|&n| {
            fs::write(root.join("server.log"), "x".repeat(n as usize)).unwrap();
            looked(&mut saves, start, n * 400)
        });
        assert!(told.is_some_and(|n| n * 400 <= 10_000), "{told:?}");
    }

    #[cfg(unix)]
    #[test]
    fn what_a_link_leads_to_is_not_followed() {
        let (dir, root, reports) = project();
        let elsewhere = dir.path().join("elsewhere");
        fs::write(&elsewhere, "a\n").unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("x.py")).unwrap();
        let mut saves = Saves::new(&root, &reports, Which::Scanned).unwrap();
        let start = Instant::now();
        fs::write(&elsewhere, "longer than before\n").unwrap();
        assert!(!looked(&mut saves, start, 100));
        assert!(!looked(&mut saves, start, 2000), "the link is as it was");
    }

    #[test]
    fn what_a_build_of_maven_or_gradle_writes_does_not_count() {
        let (_dir, root, reports) = project();
        for (marker, folder) in [("maven/pom.xml", "maven/target/classes"), ("gradle/build.gradle", "gradle/build/classes"), ("kts/build.gradle.kts", "kts/build")] {
            fs::create_dir_all(root.join(folder)).unwrap();
            fs::write(root.join(marker), "x").unwrap();
        }
        for which in [Which::Scanned, Which::Compared] {
            let mut saves = Saves::new(&root, &reports, which).unwrap();
            let start = Instant::now();
            for (round, file) in ["maven/target/classes/A.class", "gradle/build/classes/A.class", "kts/build/B.class"].iter().enumerate() {
                assert!(!saved(&mut saves, start, file, round as u64 + 2 + which as u64 * 10), "{file}");
            }
        }
    }

    #[test]
    fn a_project_that_grew_too_large_to_look_at_is_said_once() {
        let (_dir, root, reports) = project();
        let mut saves = Saves::new(&root, &reports, Which::Scanned).unwrap();
        assert!(!saves.saw(None, Instant::now()));
        assert!(saves.said().is_some_and(|said| said.contains("too many files")));
        assert!(!saves.saw(None, Instant::now()));
        assert_eq!(saves.said(), None);
    }
}
