//! How the number of findings of a project moved over the finished scans and audits that are kept
//! for it, one point for each run. Runs of another kind or scope are not comparable, so each has a
//! series of its own, and nothing joins one series to another. It reads files, so an interface
//! calls [`read`] beside its screen.

use crate::agent::finding::Finding;
use crate::agent::report::Report;
use crate::agent::seal;
use crate::findings::per_file::severities;
use crate::hub::{Past, read_past, when};
use crate::views::one_line;
use std::path::{Path, PathBuf};

/// The most reports that are read, the newest first, and the most scan and audit folders that are
/// looked at for them.
const MOST_READ: usize = 20;
const MOST_LOOKED_AT: usize = 3 * MOST_READ;
/// The largest report that is read, and the most of all of them together.
const MOST_BYTES: u64 = 16 * 1024 * 1024;
const MOST_TOTAL: u64 = 64 * 1024 * 1024;
/// The most characters of the objective or the base of a change in the name of a series.
const SCOPE: usize = 48;
/// The bars of a sparkline, the lowest first.
const BARS: [char; 8] = ['\u{2581}', '\u{2582}', '\u{2583}', '\u{2584}', '\u{2585}', '\u{2586}', '\u{2587}', '\u{2588}'];

/// One finished run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Point {
    /// The folder of the run.
    pub folder: PathBuf,
    /// When it started, in the words of a list.
    pub when: String,
    /// The reported findings that no decision set aside, of each of
    /// [`crate::findings::per_file::SEVERITIES`].
    pub counts: [usize; 5],
    /// Whether the run looked at all that it set out to. Without that, fewer findings say little.
    pub complete: bool,
}

impl Point {
    pub fn total(&self) -> usize {
        self.counts.iter().sum()
    }
}

/// The runs of one kind and scope, the oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Series {
    /// `scan` or `audit`.
    pub kind: &'static str,
    /// What the runs were limited to, or nothing for the whole project.
    pub scope: String,
    pub points: Vec<Point>,
}

impl Series {
    /// Such as "Scans" or "Audits of the change since main".
    pub fn title(&self) -> String {
        let kind = if self.kind == "audit" { "Audits" } else { "Scans" };
        match self.scope.is_empty() {
            true => kind.into(),
            false => format!("{kind} {}", self.scope),
        }
    }
}

/// The series of a project, the one with the newest run first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Trend {
    pub series: Vec<Series>,
}

impl Trend {
    /// The newest series as one line of at most about `width` columns: a sparkline and the counts.
    pub fn line(&self, width: usize) -> Option<String> {
        let series = self.series.first()?;
        let title = series.title();
        if let [only] = series.points.as_slice() {
            let not = if only.complete { "" } else { " (not complete)" };
            return Some(format!("{title}: {} open findings in the one kept{not}", only.total()));
        }
        // Fewer of the newest runs where the line is narrow.
        let mut shown = series.points.len();
        loop {
            let points = &series.points[series.points.len() - shown..];
            let most = points.iter().map(Point::total).max().unwrap_or(0).max(1);
            let bars: String = points.iter().map(|p| BARS[(p.total() * (BARS.len() - 1)).div_ceil(most)]).collect();
            let counts: Vec<String> =
                points.iter().map(|p| format!("{}{}", p.total(), if p.complete { "" } else { "*" })).collect();
            let note = if points.iter().all(|p| p.complete) { "" } else { "  * not complete" };
            let line = format!("{title}: {bars} {} open{note}", counts.join(", "));
            if shown <= 2 || line.chars().count() <= width {
                return Some(line);
            }
            shown -= 1;
        }
    }
}

/// What a report says it was limited to.
fn scope(report: &Report) -> String {
    let short = |text: &str| one_line(text).chars().take(SCOPE).collect::<String>();
    let mut parts = Vec::new();
    if let Some(change) = &report.change {
        parts.push(format!("of the change since {}", short(&change.since)));
    }
    if let Some(objective) = &report.objective {
        parts.push(format!("with the objective \"{}\"", short(objective)));
    }
    parts.join(" ")
}

/// The report of a run and its size, when this user's chennai wrote it there and it is not too
/// large.
fn report_of(folder: &Path, room: u64) -> Option<(Report, u64)> {
    let file = folder.join("report.json");
    let metadata = file.symlink_metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MOST_BYTES.min(room) {
        return None;
    }
    seal::refuse_links(&file).ok()?;
    let report = serde_json::from_str(&seal::read(&file)?).ok()?;
    Some((Report::parse(report).ok()?, metadata.len()))
}

/// The series of the runs that are kept in `runs`, the `runs` folder of a reports directory. Only
/// runs whose record and report this chennai sealed there count.
pub fn read(runs: &Path) -> Trend {
    let today = chrono::Local::now().date_naive();
    let mut past = read_past(runs, MOST_LOOKED_AT, |name| {
        // The time has a dash of its own, and the kind comes after it.
        matches!(name.split('-').nth(2), Some("scan" | "audit"))
    });
    // The time, and the number among those of the same second.
    let order = |p: &Past| {
        let number: u64 = p.name.rsplit('-').next().and_then(|n| n.parse().ok()).unwrap_or(0);
        (p.name.chars().take(15).collect::<String>(), number)
    };
    past.sort_by_key(|p| std::cmp::Reverse(order(p)));
    let (mut trend, mut room, mut read) = (Trend::default(), MOST_TOTAL, 0);
    for run in &past {
        let kind = match run.kind() {
            "scan" => "scan",
            "audit" => "audit",
            _ => continue,
        };
        if run.running || !matches!(run.status(), "done" | "partial") || read == MOST_READ {
            continue;
        }
        let Some((report, size)) = report_of(&run.folder, room) else { continue };
        (room, read) = (room - size, read + 1);
        let scope = scope(&report);
        let complete = run.status() == "done" && report.coverage.complete;
        let asserted: Vec<Finding> = report.findings.into_iter().filter(|f| f.asserted).collect();
        let point = Point {
            folder: run.folder.clone(),
            when: when(&run.name, today),
            counts: severities(&asserted),
            complete,
        };
        match trend.series.iter_mut().find(|s| s.kind == kind && s.scope == scope) {
            Some(series) => series.points.insert(0, point),
            None => trend.series.push(Series { kind, scope, points: vec![point] }),
        }
    }
    trend
}

#[cfg(test)]
mod tests;
