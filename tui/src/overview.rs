//! The state of a project in one look, as data: what was found, what was not looked at, what
//! analyzed it and what still runs. Nothing is added that the session does not know.

use crate::agent::markdown::visible;
use crate::app::{App, BgStatus, BgTaskInfo};
use crate::findings::per_file::{Kind, Tally, busiest, kinds, severities};
use crate::findings::Progress;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct Overview {
    pub progress: Progress,
    /// Open findings of each severity of [`crate::findings::per_file::SEVERITIES`].
    pub severities: [usize; 5],
    pub open: usize,
    pub set_aside: usize,
    pub kinds: Vec<Kind>,
    /// The files with findings, the busiest first.
    pub files: Vec<(String, Tally)>,
    /// What was not looked at or not reported, in sentences with the reason.
    pub left_out: Vec<String>,
    /// Whether all of the code and all paths were looked at. Only of a finished scan.
    pub complete: bool,
    pub language: String,
    /// The analyzer whose paths were looked at, with its version when it says one.
    pub analyzer: String,
    pub version: Option<String>,
    /// The number of components of the BOM, when one was read.
    pub components: Option<usize>,
    pub tasks: Vec<BgTaskInfo>,
}

/// The name of a language, from what an analyzer or the engine calls it.
fn language_name(id: &str) -> &str {
    match id.to_ascii_lowercase().as_str() {
        "c" | "cpp" | "newc" => "C and C++",
        "dotnet" | "csharpsrc" => "C# and Visual Basic",
        "go" | "golang" => "Go",
        "java" | "javasrc" | "jimple" => "Java",
        "js" | "jssrc" | "ts" | "javascript" => "JavaScript and TypeScript",
        "kotlin" => "Kotlin",
        "php" => "PHP",
        "py" | "pythonsrc" | "python" => "Python",
        "rb" | "ruby" | "rubysrc" => "Ruby",
        "rust" => "Rust",
        "scala" => "Scala",
        _ => id,
    }
}

/// What `app` knows about the project below `root`.
pub fn of(app: &App, root: Option<&Path>) -> Overview {
    let findings = &app.findings;
    let done = findings.progress == Progress::Done;
    let version = findings
        .all
        .iter()
        .filter_map(|f| f.proof.analyzer.as_ref())
        .find(|a| a.name == findings.analyzer)
        .and_then(|a| a.version.clone());
    let language = app.project_language.clone().unwrap_or_else(|| app.summary.language.clone());
    let tasks = app.bg_progress.lock().map(|t| t.clone()).unwrap_or_default();
    let tasks = tasks
        .into_iter()
        .map(|t| BgTaskInfo {
            name: visible(&t.name),
            status: match t.status {
                BgStatus::Failed(why) => BgStatus::Failed(visible(&why)),
                other => other,
            },
        })
        .collect();
    Overview {
        progress: match &findings.progress {
            Progress::Failed(why) => Progress::Failed(visible(why)),
            other => other.clone(),
        },
        severities: severities(&findings.all),
        open: findings.open_count(),
        set_aside: findings.all.len() - findings.open_count(),
        kinds: kinds(&findings.all),
        files: busiest(&findings.all, root),
        left_out: findings.left_out.iter().map(|s| visible(s)).collect(),
        complete: done && findings.complete,
        language: visible(language_name(&language)),
        analyzer: visible(&findings.analyzer),
        version: version.map(|v| visible(&v)),
        components: app.bom_store.as_ref().filter(|b| b.loaded).map(|b| b.total_components),
        tasks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::Outcome;
    use crate::model::Summary;

    #[test]
    fn a_scan_that_has_not_run_is_not_said_to_be_complete() {
        let mut app = App::new(None, "x".into(), Summary::default(), None);
        let before = of(&app, None);
        assert_eq!((before.progress, before.complete, before.components), (Progress::Waiting, false, None));
        app.finish_scan(Ok(Outcome { findings: Vec::new(), left_out: vec!["Tests\u{202e}.".into()], complete: true }));
        let after = of(&app, None);
        assert!(after.complete);
        assert_eq!(after.left_out, ["TestsU+202E."]);
    }
}
