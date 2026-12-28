//! Comparing the report of a run with that of another, for both interfaces: which runs have a
//! report, which one is taken when none is chosen, and what of the comparison is listed. What
//! differs is worked out by [`crate::agent::diff`]. Everything here that looks at files is for a
//! thread.

mod page;
#[cfg(test)]
pub(crate) mod tests;

pub use page::{Chosen, Line, Page, Picker, SEVERITIES};

use crate::agent::diff::{Diff, Entry, NO_LONGER_REPORTED, NOT_SEEN, diff};
use crate::agent::finding::Severity;
use crate::agent::report::Report;
use crate::hub::when;
use std::path::{Path, PathBuf};

/// A report that can be compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Side {
    /// What it is, as it is listed.
    pub words: String,
    pub report: PathBuf,
    /// The folder that the report must be inside of. A file that the user chose has none.
    folder: Option<PathBuf>,
}

/// The file `path`, when it is a file inside `folder`, however links lead there.
pub fn inside(folder: &Path, path: &Path) -> Option<PathBuf> {
    let (root, real) = (folder.canonicalize().ok()?, path.canonicalize().ok()?);
    (real.starts_with(root) && real.is_file()).then_some(real)
}

impl Side {
    /// The report of the run of `kind` in `folder`, when it is a run whose report can be compared.
    pub fn of_folder(kind: &str, folder: &Path) -> Option<Side> {
        Run::new(kind, folder).map(|run| Side::of_run(&run))
    }

    pub fn of_run(run: &Run) -> Side {
        Side { words: run.words.clone(), report: run.folder.join("report.json"), folder: Some(run.folder.clone()) }
    }

    /// The report of the reports folder, which `chennai scan` writes.
    pub fn saved(reports_dir: &Path) -> Side {
        Side {
            words: "The report.json of the reports folder".into(),
            report: reports_dir.join("report.json"),
            folder: Some(reports_dir.to_path_buf()),
        }
    }

    /// A file that the user chose.
    pub fn file(path: PathBuf) -> Side {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let words = crate::views::one_line(&format!("The file {name}")).to_string();
        Side { words, report: path, folder: None }
    }

    pub fn is_there(&self) -> bool {
        match &self.folder {
            Some(folder) => inside(folder, &self.report).is_some(),
            None => self.report.is_file(),
        }
    }

    pub fn read(&self) -> Result<Report, String> {
        if !self.is_there() {
            return Err(format!("{}: there is no report.", self.words));
        }
        Report::read(&self.report).map(|(report, _)| report).map_err(|why| crate::views::one_line(&why).to_string())
    }
}

/// A run whose report says what it found: a scan or an audit that is over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub kind: String,
    pub words: String,
    pub folder: PathBuf,
    /// When it started, and its number among those of the same second.
    order: (String, u64),
}

impl Run {
    pub fn new(kind: &str, folder: &Path) -> Option<Run> {
        if !matches!(kind, "scan" | "audit") {
            return None;
        }
        let name = folder.file_name()?.to_string_lossy();
        let started: String = name.chars().take(15).collect();
        let number = name.rsplit('-').next().and_then(|n| n.parse().ok()).unwrap_or(0);
        let mut title = kind.to_string();
        title[..1].make_ascii_uppercase();
        let words = format!("{title}, {}", when(&name, chrono::Local::now().date_naive()));
        let words = crate::views::one_line(&words).to_string();
        Some(Run { kind: kind.into(), words, folder: folder.into(), order: (started, number) })
    }
}

/// The newest of `runs` of the same kind as `run` that started before it and has a report.
pub fn before<'a>(run: &Run, runs: &'a [Run]) -> Option<&'a Run> {
    let earlier = runs.iter().filter(|r| r.kind == run.kind && r.order < run.order);
    earlier.filter(|r| Side::of_run(r).is_there()).max_by(|a, b| a.order.cmp(&b.order))
}

/// The newest of `runs` that has a report.
pub fn newest(runs: &[Run]) -> Option<&Run> {
    runs.iter().filter(|r| Side::of_run(r).is_there()).max_by(|a, b| a.order.cmp(&b.order))
}

/// The reports that `new` can be compared with: the other runs, the latest first, and then the
/// report of the reports folder.
pub fn others(mut runs: Vec<Run>, reports_dir: Option<&Path>, new: &Side) -> Vec<Side> {
    runs.sort_by(|a, b| b.order.cmp(&a.order));
    let all = runs.iter().map(Side::of_run).chain(reports_dir.map(Side::saved));
    all.filter(|s| s.report != new.report && s.is_there()).collect()
}

/// What `new` differs from `old` in.
pub fn compare(old: &Side, new: &Side) -> Result<Diff, String> {
    Ok(diff(&old.read()?, &new.read()?))
}

/// `diff` for a file, which says in its notes what was compared.
pub fn noted(diff: &Diff, old: &Side, new: &Side) -> Diff {
    let mut diff = diff.clone();
    diff.notes.insert(0, format!("{} compared with {}.", new.words, old.words));
    diff
}

/// The sections that are listed, with their places among [`Diff::sections`]. Of the two words for
/// a finding that is gone, only the one that applies is shown.
pub fn listed_sections(diff: &Diff) -> impl Iterator<Item = (usize, &'static str, &[Entry])> {
    let both_gone_empty = diff.no_longer_reported.is_empty() && diff.not_seen.is_empty();
    let shown = move |name: &str, empty: bool| match name {
        "No longer reported" => !empty || both_gone_empty,
        "Not seen" => !empty,
        _ => true,
    };
    let sections = diff.sections().into_iter().enumerate();
    sections.filter_map(move |(at, (name, entries))| shown(name, entries.is_empty()).then_some((at, name, entries)))
}

/// What the name of a section means, where that needs saying.
pub fn meaning(name: &str) -> Option<&'static str> {
    match name {
        "No longer reported" => Some(NO_LONGER_REPORTED),
        "Not seen" => Some(NOT_SEEN),
        _ => None,
    }
}

/// Whether the filter lists a finding of `severity`. No severity chosen lists all.
pub fn lists(severities: &[Severity], severity: &Severity) -> bool {
    severities.is_empty() || severities.contains(severity)
}

/// List only `severity` as well, or no longer.
pub fn toggle(severities: &mut Vec<Severity>, severity: Severity) {
    match severities.iter().position(|s| *s == severity) {
        Some(at) => drop(severities.remove(at)),
        None => severities.push(severity),
    }
}
