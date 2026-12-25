//! Reading a report that is there already. It can take longer than the screen may wait, so it is
//! done by a thread of the driver once the screen is there.

use super::atom::in_background;
use crate::analysis::current::{self, Spec};
use crate::analysis::{Analyzer, BackendCtx};
use crate::app::{App, BgStatus, BgTaskInfo};
use crate::blint::BlintReports;
use std::path::{Path, PathBuf};

/// What came of reading.
pub(crate) enum Read {
    /// The backend, or nothing where there was nothing to read.
    Backend(Option<BackendCtx>),
    /// A report that chennai made and can make again cannot be read. The name is the analyzer's.
    Remake(&'static str, Spec),
    /// The name of the program that wrote a report, and why it cannot be read and what to do.
    Damaged(&'static str, String),
}

/// The reading of a report, to be run once.
pub(crate) type ReadJob = Box<dyn FnOnce() -> Read + Send>;

/// The file of the report on this project, when there is one. Nothing is read of it.
pub(super) fn report_file(language: &str, source: &Path, reports_dir: &Path) -> Option<PathBuf> {
    let (name, dirs) = match Analyzer::for_language(language) {
        Some(analyzer) => (analyzer.report.to_string(), [reports_dir, source]),
        None => {
            let artifact = source.file_name()?.to_str()?;
            let beside = source.parent().unwrap_or(Path::new("."));
            (format!("{artifact}-metadata.json"), [beside, reports_dir])
        }
    };
    dirs.into_iter().map(|dir| dir.join(&name)).find(|file| file.is_file())
}

/// Read the report in `file`. `spec` says where the analysis of the code is, for one that has to be
/// made again.
pub(super) fn report(
    spec: Option<Spec>,
    language: String,
    source: PathBuf,
    reports_dir: PathBuf,
    file: PathBuf,
) -> ReadJob {
    Box::new(move || {
        if let Some(backend) = current::existing_report(&language, &source, &reports_dir) {
            return Read::Backend(Some(backend));
        }
        // It is there and could not be loaded. Loading it once more says why.
        let dir = file.parent().unwrap_or(Path::new("."));
        let (name, why) = match Analyzer::for_language(&language) {
            Some(analyzer) => (analyzer.name, analyzer.open_in(dir, &source).err()),
            None => {
                let artifact = source.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                ("blint", BlintReports::load(artifact, dir).err())
            }
        };
        let why = why.unwrap_or_else(|| "it is not a report".into());
        // Only what chennai made itself, which the stamp says, is made again without being asked.
        let own = dir == reports_dir && crate::scan::files::stamped(&reports_dir).is_some();
        let mut barrier = None;
        if let Some(spec) = spec.filter(|_| own) {
            barrier = spec.subject().barrier();
            if barrier.is_none() {
                return Read::Remake(name, spec);
            }
        }
        let remedy = match barrier {
            Some(barrier) => format!("It was not made again, because {barrier}"),
            None => format!("Delete it and start chennai again, after making it anew with {name}"),
        };
        Read::Damaged(name, format!("{} cannot be read: {why}. {remedy}", file.display()))
    })
}

/// Put what was read into the session.
pub(crate) fn take_report(app: &mut App, read: Read) {
    match read {
        Read::Backend(backend) => app.backend = backend.or(app.backend.take()),
        Read::Remake(name, spec) => {
            // What is made now needs no comparison with the code.
            app.analysis.due = false;
            app.status = format!("the {name} report was damaged and is being made again");
            in_background(&app.bg_progress, &app.waker, name, move || spec.subject().analyze());
        }
        Read::Damaged(name, why) => {
            // Nothing was read that could be compared.
            app.analysis.due = false;
            app.status = crate::agent::markdown::visible(&format!("{name} failed: {why}")).to_string();
            if let Ok(mut tasks) = app.bg_progress.lock() {
                tasks.push(BgTaskInfo { name: name.into(), status: BgStatus::Failed(why) });
            }
        }
    }
}
