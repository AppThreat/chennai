//! Reading a report that is there already. It can take longer than the screen may wait, so it is
//! done by a thread of the driver once the screen is there.

use crate::analysis::{self, Analyzer, BackendCtx};
use crate::app::{App, BgStatus, BgTaskInfo};
use crate::blint::BlintReports;
use std::path::{Path, PathBuf};

/// The backend that was read, or nothing, or the name of the program that wrote a report and why
/// the report cannot be read.
pub(crate) type Read = Result<Option<BackendCtx>, (&'static str, String)>;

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

/// Read the report in `file`.
pub(super) fn report(language: String, source: PathBuf, reports_dir: PathBuf, file: PathBuf) -> ReadJob {
    Box::new(move || {
        if let Some(backend) = analysis::load_existing(&language, &source, &reports_dir) {
            return Ok(Some(backend));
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
        Err((name, format!("{} cannot be read: {why}. Delete it and start chennai again, after making it anew with {name}", file.display())))
    })
}

/// Put what was read into the session.
pub(crate) fn take_report(app: &mut App, read: Read) {
    match read {
        Ok(backend) => app.backend = backend.or(app.backend.take()),
        Err((name, why)) => {
            app.status = crate::agent::markdown::visible(&format!("{name} failed: {why}")).to_string();
            if let Ok(mut tasks) = app.bg_progress.lock() {
                tasks.push(BgTaskInfo { name: name.into(), status: BgStatus::Failed(why) });
            }
        }
    }
}
