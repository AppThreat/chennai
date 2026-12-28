//! All the projects that chennai knows on this machine, and what there is to see about each without
//! opening it: the last saved scan, the findings that nobody has decided about, whether the code
//! changed since, and whether an interface runs with it. `chennai projects` and the start pages of
//! the two interfaces show the same.
//!
//! The projects are those that the interfaces and `chennai scan` wrote down, and those of the
//! interfaces that run in tmux and Rex. Reports and project folders are untrusted: only a report
//! with the user's seal is counted, and reading is bounded.

mod page;
mod read;

pub use page::{Page, Said};

use crate::agent::finding::{Finding, Severity};
use crate::hub::recent;
use crate::shared::programs::RealPath;
use crate::terminals::{self, Kind, Record};
use serde::Serialize;
use std::cmp::Reverse;
use std::path::{Path, PathBuf};

/// The most projects that are looked at.
pub const MOST: usize = 100;

/// The undecided findings of a report by severity.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl Counts {
    pub fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low
    }

    /// The asserted findings of a report that have no decision. Those of information only are left
    /// out, as in the lists of severities.
    pub fn of(findings: &[Finding]) -> Counts {
        let mut counts = Counts::default();
        for finding in findings.iter().filter(|f| f.asserted && f.triage.is_none()) {
            match finding.severity {
                Severity::Critical => counts.critical += 1,
                Severity::High => counts.high += 1,
                Severity::Medium => counts.medium += 1,
                Severity::Low => counts.low += 1,
                Severity::Info => {}
            }
        }
        counts
    }

    /// `2 critical, 1 medium`, or `no undecided findings`.
    pub fn words(&self) -> String {
        let named = [(self.critical, "critical"), (self.high, "high"), (self.medium, "medium"), (self.low, "low")];
        let said: Vec<String> = named.iter().filter(|(n, _)| *n > 0).map(|(n, w)| format!("{n} {w}")).collect();
        match said.is_empty() {
            true => "no undecided findings".into(),
            false => said.join(", "),
        }
    }
}

/// What the newest report with the user's seal says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    /// Seconds since 1970 of when the report was written.
    pub at: u64,
    /// Without what a decision of the user takes off the list.
    /// `None` when the scan assessed nothing.
    pub undecided: Option<Counts>,
    /// The report does not cover all of the project.
    pub partial: bool,
}

/// An interface that has the project open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Running {
    pub terminal: &'static str,
    /// What it works on, in a few words.
    pub working: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    pub path: PathBuf,
    pub name: String,
    /// The folder or file is no longer there.
    pub gone: bool,
    /// Whether the fields below have been read.
    pub read: bool,
    pub scan: Option<Scan>,
    /// The newest report was not written by chennai for this user, so it is not counted.
    pub foreign: bool,
    /// Why a report of chennai could not be counted.
    pub problem: Option<String>,
    /// Whether files were saved after the scan. `None` when that was not told.
    pub changed: Option<bool>,
    pub running: Vec<Running>,
    /// It was open when an interface was last left.
    pub last_open: bool,
}

impl Project {
    fn new(path: PathBuf) -> Project {
        let gone = !path.exists();
        Project { gone, ..Project::unread(path) }
    }

    /// A project of which only the path is known yet. It looks at no file, so a screen may call it.
    pub fn unread(path: PathBuf) -> Project {
        let name = path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned());
        Project {
            gone: false,
            name,
            path,
            read: false,
            scan: None,
            foreign: false,
            problem: None,
            changed: None,
            running: Vec::new(),
            last_open: false,
        }
    }

    /// A project named `name` that is read and was never scanned, for a test.
    #[cfg(test)]
    pub(crate) fn of_test(name: &str) -> Project {
        Project { read: true, name: name.into(), ..Project::new(PathBuf::from(name)) }
    }

    /// Read what there is to say about the project. It reads files, so it runs beside a screen.
    pub fn fill(&mut self) {
        read::fill(self);
        self.read = true;
    }

    /// What is said about the last scan, for a list: the counts, or why there are none.
    pub fn findings_words(&self) -> String {
        if self.gone {
            return "the folder is gone".into();
        }
        if !self.read {
            return "reading\u{2026}".into();
        }
        match &self.scan {
            Some(scan) => scan.undecided.map_or_else(|| "nothing was assessed".into(), |c| c.words()),
            None if self.problem.is_some() => "the report cannot be read".into(),
            None if self.foreign => "report not by chennai".into(),
            None => "no saved scan".into(),
        }
    }

    /// What follows the counts: the date of the scan and what to know about it.
    pub fn facts(&self) -> Vec<String> {
        let mut facts = Vec::new();
        if let Some(scan) = &self.scan {
            let assessed = scan.undecided.is_some();
            facts.push(format!("{} {}", if assessed { "scanned" } else { "tried" }, when(scan.at)));
            if scan.partial && assessed {
                facts.push("the scan was not of the whole project".into());
            }
        }
        if self.changed == Some(true) {
            facts.push("code changed since".into());
        }
        if self.foreign && self.scan.is_some() {
            facts.push("a newer report is not by chennai".into());
        }
        if self.problem.is_some() && self.scan.is_some() {
            facts.push("a newer report cannot be read".into());
        }
        for running in &self.running {
            facts.push(match &running.working {
                Some(what) => format!("open in {} ({what})", running.terminal),
                None => format!("open in {}", running.terminal),
            });
        }
        if self.last_open && self.running.is_empty() {
            facts.push("open last time".into());
        }
        facts
    }

    /// Smaller comes first: what has severe findings, then what changed, then what has other
    /// findings or nothing to show, and what is gone at the end.
    fn attention(&self) -> impl Ord + use<'_> {
        let counts = self.scan.as_ref().and_then(|s| s.undecided).unwrap_or_default();
        (
            self.gone,
            Reverse((counts.critical, counts.high)),
            self.changed != Some(true),
            Reverse((counts.medium, counts.low)),
            self.scan.is_some(),
            Reverse(self.scan.as_ref().map_or(0, |s| s.at)),
            self.name.to_lowercase(),
            &self.path,
        )
    }

    /// Whether all words of `search`, which is in lower case, are in the name or the path.
    pub fn matches(&self, search: &str) -> bool {
        let text = format!("{} {}", self.name, self.path.display()).to_lowercase();
        search.split_whitespace().all(|word| text.contains(word))
    }
}

/// Put what needs attention first.
pub fn sort(projects: &mut [Project]) {
    projects.sort_by(|a, b| a.attention().cmp(&b.attention()));
}

/// Where `chennai projects` looks.
#[derive(Debug, Clone)]
pub struct Places {
    /// The list of the projects that were worked on.
    pub list: PathBuf,
}

impl Places {
    pub fn of_user() -> Places {
        Places { list: recent::path() }
    }

    /// The projects, with what is known without reading them.
    pub fn known(&self) -> Vec<Project> {
        self.known_with(&[])
    }

    /// [`Places::known`] with `more` projects after those of the list, such as those that an
    /// interface keeps in settings of its own.
    fn known_with(&self, more: &[PathBuf]) -> Vec<Project> {
        let mut list = recent::load_all(&self.list);
        list.recent.extend(more.iter().cloned());
        known(list, terminals::records())
    }

    /// [`Places::known`], read and sorted.
    pub fn all(&self) -> Vec<Project> {
        self.all_with(&[])
    }

    /// [`Places::all`] with `more` projects.
    pub fn all_with(&self, more: &[PathBuf]) -> Vec<Project> {
        let mut all = self.known_with(more);
        all.iter_mut().for_each(Project::fill);
        sort(&mut all);
        all
    }
}

fn known(list: recent::Recent, running: Vec<Record>) -> Vec<Project> {
    let real = |p: &Path| p.real_path().unwrap_or_else(|_| p.to_path_buf());
    let mut all: Vec<Project> = Vec::new();
    let at = |all: &mut Vec<Project>, path: &Path| {
        let path = real(path);
        all.iter().position(|p| p.path == path).or_else(|| {
            (all.len() < MOST && !path.as_os_str().is_empty()).then(|| {
                all.push(Project::new(path));
                all.len() - 1
            })
        })
    };
    for record in &running {
        let terminal = match record.terminal {
            Kind::Tmux => "tmux",
            Kind::Rex => "Rex",
            Kind::Ghostty => "Ghostty",
        };
        for open in &record.projects {
            if let Some(i) = at(&mut all, &open.path) {
                let working = open.working.as_deref().map(|w| crate::views::one_line(w).to_string());
                all[i].running.push(Running { terminal, working });
            }
        }
    }
    for path in &list.open {
        if let Some(i) = at(&mut all, path) {
            all[i].last_open = true;
        }
    }
    for path in &list.recent {
        at(&mut all, path);
    }
    all
}

/// A time as a list says it, in the time of the user: `today 14:03` or `2026-12-20`.
pub fn when(seconds: u64) -> String {
    let Some(time) = chrono::DateTime::from_timestamp(seconds as i64, 0) else { return "at an unknown time".into() };
    let time = time.with_timezone(&chrono::Local);
    let today = chrono::Local::now().date_naive();
    match (today - time.date_naive()).num_days() {
        0 => format!("today {}", time.format("%H:%M")),
        1 => format!("yesterday {}", time.format("%H:%M")),
        _ => time.format("%Y-%m-%d").to_string(),
    }
}

/// The document of `chennai projects --json`.
pub fn json(projects: &[Project]) -> serde_json::Value {
    let one = |p: &Project| {
        let time = p.scan.as_ref().and_then(|s| chrono::DateTime::from_timestamp(s.at as i64, 0));
        serde_json::json!({
            "path": p.path.to_string_lossy(),
            "name": p.name,
            "gone": p.gone,
            "lastScan": time.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            "partial": p.scan.as_ref().map(|s| s.partial),
            "undecided": p.scan.as_ref().and_then(|s| s.undecided),
            "codeChangedSince": p.changed,
            "foreignReport": p.foreign,
            "problem": p.problem,
            "running": p.running,
        })
    };
    serde_json::Value::Array(projects.iter().map(one).collect())
}

/// Whether there is anything in `folder` to analyze, so that a start there without a path opens it
/// and does not show the list. It looks at the folder and the folders in it.
pub fn is_project(folder: &Path) -> bool {
    if folder.parent().is_none() || crate::config::Config::config_dir().starts_with(folder) {
        return false;
    }
    if folder.join(".chen").is_dir() || folder.join(".git").exists() || crate::bom::atom_gen::detect_language(folder).is_some() {
        return true;
    }
    const MOST_ENTRIES: usize = 2_000;
    let mut seen = 0;
    let mut folders = vec![(folder.to_path_buf(), 0)];
    while let Some((dir, depth)) = folders.pop() {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            seen += 1;
            if seen > MOST_ENTRIES {
                return false;
            }
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') {
                continue;
            }
            match entry.file_type() {
                Ok(kind) if kind.is_file() && crate::scan::files::is_source(&name.to_string_lossy()) => return true,
                Ok(kind) if kind.is_dir() && depth == 0 => folders.push((entry.path(), 1)),
                _ => {}
            }
        }
    }
    false
}

#[cfg(test)]
mod tests;
