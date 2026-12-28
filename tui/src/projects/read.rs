//! What a project says about its last scan.

use super::{Counts, Project, Scan};
use crate::agent::audit::report_assessed_nothing;
use crate::agent::report::Report;
use crate::agent::seal;
use crate::agent::triage::Decisions;
use crate::shared::places;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// A larger report is not read for a list.
const MAX_REPORT: u64 = 16 * 1024 * 1024;
/// The most folders of earlier runs that are looked at, and the most reports that are read.
const MOST_RUNS: usize = 1_000;
const MOST_REPORTS: usize = 3;
/// The most files of a project that are looked at to tell whether the code changed.
const MOST_FILES: usize = 20_000;

/// The reports that scans and audits wrote for the project, the newest first.
fn reports(reports_dir: &Path) -> Vec<(SystemTime, PathBuf)> {
    let mut found: Vec<PathBuf> = vec![reports_dir.join("report.json")];
    let runs = reports_dir.join(crate::hub::workflow::RUNS);
    // A link could lead into another project.
    if runs.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        let entries = std::fs::read_dir(&runs).into_iter().flatten().flatten().take(MOST_RUNS);
        let of_findings = |name: &str| name.contains("-scan-") || name.contains("-audit-");
        found.extend(
            entries.filter(|e| of_findings(&e.file_name().to_string_lossy())).map(|e| e.path().join("report.json")),
        );
    }
    let mut dated: Vec<_> = found
        .into_iter()
        .filter_map(|path| {
            let metadata = path.symlink_metadata().ok().filter(|m| m.is_file())?;
            Some((metadata.modified().ok()?, path))
        })
        .collect();
    dated.sort_by_key(|(time, _)| std::cmp::Reverse(*time));
    dated
}

enum Read {
    Report(Box<Report>, bool),
    Foreign,
    Problem(String),
}

fn read(path: &Path) -> Read {
    let small = path.symlink_metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX_REPORT);
    if !small {
        return Read::Problem(format!("the report is larger than {} MiB", MAX_REPORT >> 20));
    }
    if seal::refuse_links(path).is_err() {
        return Read::Foreign;
    }
    let Some(text) = seal::read(path) else { return Read::Foreign };
    let parsed = serde_json::from_str(&text).map_err(|e| format!("not JSON: {e}")).and_then(|document| {
        let nothing = report_assessed_nothing(&document);
        Report::parse(document).map(|report| (report, nothing))
    });
    match parsed {
        Ok((report, nothing)) => Read::Report(Box::new(report), nothing),
        Err(why) => Read::Problem(crate::views::one_line(&why).to_string()),
    }
}

fn counted(mut report: Report, decisions: &Decisions) -> Counts {
    decisions.show_in(&mut report.findings);
    Counts::of(&report.findings)
}

pub(super) fn fill(project: &mut Project) {
    project.scan = None;
    (project.foreign, project.problem, project.changed) = (false, None, None);
    project.gone = !project.path.exists();
    if project.gone {
        return;
    }
    let reports_dir = places::reports(&project.path);
    let decisions = Decisions::stored(&project.path);
    // A scan of a change or of an objective says nothing about the rest, so a whole one before it
    // is taken where there is one.
    let mut partial: Option<(SystemTime, Report, bool)> = None;
    let mut whole = None;
    for (time, path) in reports(&reports_dir).into_iter().take(MOST_REPORTS) {
        match read(&path) {
            Read::Report(report, nothing) if report.change.is_some() || report.objective.is_some() => {
                partial.get_or_insert((time, *report, nothing));
            }
            Read::Report(report, nothing) => {
                whole = Some((time, *report, nothing));
                break;
            }
            // Only what is newer than the report that counts is worth a word.
            Read::Foreign => project.foreign |= partial.is_none(),
            Read::Problem(why) if partial.is_none() => {
                project.problem.get_or_insert(why);
            }
            Read::Problem(_) => {}
        }
    }
    let is_partial = whole.is_none() && partial.is_some();
    let Some((time, report, nothing)) = whole.or(partial) else { return };
    let code = if project.path.is_file() { project.path.clone() } else { places::project(&project.path) };
    project.changed = match code.is_file() {
        true => code.metadata().and_then(|m| m.modified()).ok().map(|saved| saved > time),
        false => crate::scan::files::saved_after(&code, &reports_dir, time, MOST_FILES),
    };
    let partial = is_partial || !report.coverage.complete;
    let at = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    project.scan = Some(Scan { at, undecided: (!nothing).then(|| counted(report, &decisions)), partial });
}
