use super::*;
use crate::agent::finding::{Finding, Severity};
use crate::agent::report::{self, SchemaVersion};
use crate::agent::{AgentCtx, seal};
use crate::agent::record::{RunRecord, StageStatus};
use crate::app::{App, Panel, Screen};
use crate::findings::tests::finding;
use crate::keys::Action;
use crate::model::Summary;
use std::time::{Duration, Instant};

/// Write the report of a complete scan that found `findings` into `folder`.
pub(crate) fn report_in(folder: &Path, findings: Vec<Finding>) {
    std::fs::create_dir_all(folder).unwrap();
    let ctx = AgentCtx::without_model(None, None, None, folder.to_path_buf(), RunRecord::default());
    findings.into_iter().for_each(|f| {
        ctx.findings.lock().unwrap().add(f);
    });
    let count = ctx.findings.lock().unwrap().findings.len();
    let outcome = crate::scan::run::outcome(StageStatus::Completed, count, count);
    let mut document = report::render(SchemaVersion::V2, &ctx, "scan", Some("p"), Some(&outcome));
    // As of a scan that looked at all of the code.
    document["coverage"]["complete"] = true.into();
    std::fs::write(folder.join("report.json"), document.to_string()).unwrap();
}

/// A run of an earlier time below `reports`, as a session leaves it.
pub(crate) fn run_in(reports: &Path, name: &str, findings: Vec<Finding>) -> PathBuf {
    let folder = reports.join(crate::hub::workflow::RUNS).join(name);
    report_in(&folder, findings);
    let record = crate::hub::workflow::Record { kind: "scan".into(), result: Some("done".into()), ..Default::default() };
    seal::write(&folder.join(crate::hub::workflow::RECORD), &serde_json::to_string(&record).unwrap()).unwrap();
    folder
}

pub(crate) fn a(title: &str, line: u32, severity: Severity) -> Finding {
    let mut finding = finding(title, (&format!("{title}.py"), line), severity, &[]);
    // As a report has it.
    finding.id = format!("F-{}", &finding.fingerprint[3..19]);
    finding
}

fn waited(app: &mut App) {
    let start = Instant::now();
    while app.compare.as_ref().is_some_and(|p| p.is_reading()) {
        app.poll_compare();
        assert!(start.elapsed() < Duration::from_secs(3), "the reports were not read");
        std::thread::yield_now();
    }
}

fn app() -> App {
    let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
    app.focus = Panel::Output;
    app
}

#[test]
fn a_run_is_compared_with_the_one_before_and_a_finding_opens_in_the_list() {
    let dir = tempfile::tempdir().unwrap();
    let reports = dir.path().join("reports");
    let (stays, gone, new) =
        (a("stays", 1, Severity::High), a("gone", 2, Severity::Low), a("came", 3, Severity::Critical));
    run_in(&reports, "20260101-100000-scan-1", vec![stays.clone(), gone]);
    run_in(&reports, "20260102-100000-scan-2", vec![stays.clone(), new.clone()]);
    let mut app = app();
    app.open_findings(dir.path(), vec![stays, new]);

    app.open_compare(&reports, Chosen::Latest);
    waited(&mut app);
    let page = app.compare.as_ref().unwrap();
    let diff = page.diff().expect("compared");
    assert_eq!((diff.new.len(), diff.no_longer_reported.len(), diff.unchanged.len()), (1, 1, 1));
    // The first finding is chosen, and the unchanged ones are folded.
    assert_eq!(page.chosen().unwrap().title, "came");
    assert!(!page.lines().iter().any(|l| matches!(l, Line::Entry { section: 4, .. })));
    assert!(page.lines().contains(&Line::Said(crate::agent::diff::NO_LONGER_REPORTED)));
    assert!(app.compared_markdown().unwrap().contains("compared with Scan"));

    // Only low findings: the new one is critical.
    app.compare_key(Action::Severity, Some(3));
    assert_eq!(app.compare.as_ref().unwrap().chosen().unwrap().title, "gone");
    app.compare_key(Action::Severity, Some(3));
    app.compare_key(Action::Top, None);
    app.compare_key(Action::Unchanged, None);
    assert!(app.compare.as_ref().unwrap().lines().iter().any(|l| matches!(l, Line::Entry { section: 4, .. })));

    app.compare_key(Action::Enter, None);
    assert!(app.compare.is_none());
    assert_eq!(app.screen(), Screen::Findings);
    assert_eq!(app.findings.selected().unwrap().title, "came");
}

#[test]
fn without_a_run_before_the_other_reports_are_offered_and_a_file_can_be_named() {
    let dir = tempfile::tempdir().unwrap();
    let reports = dir.path().join("reports");
    run_in(&reports, "20260101-100000-scan-1", vec![a("one", 1, Severity::High)]);
    report_in(&reports, vec![a("two", 2, Severity::High)]);
    let mut app = app();

    app.open_compare(&reports, Chosen::Latest);
    waited(&mut app);
    let page = app.compare.as_ref().unwrap();
    assert!(page.picker.is_some() && page.result.is_none());
    assert_eq!(page.sides.len(), 1);
    app.compare_key(Action::Enter, None);
    waited(&mut app);
    assert_eq!(app.compare.as_ref().unwrap().diff().unwrap().new.len(), 1);

    let old = dir.path().join("old.json");
    std::fs::copy(reports.join("report.json"), &old).unwrap();
    app.open_compare(&reports, Chosen::File(old));
    waited(&mut app);
    assert_eq!(app.compare.as_ref().unwrap().diff().unwrap().unchanged.len(), 1);

    std::fs::write(dir.path().join("old.json"), "{\"schema\": \"other\"}").unwrap();
    app.open_compare(&reports, Chosen::File(dir.path().join("old.json")));
    waited(&mut app);
    assert!(matches!(&app.compare.as_ref().unwrap().result, Some(Err(why)) if why.contains("schema")));

    app.open_compare(&dir.path().join("nothing"), Chosen::Latest);
    waited(&mut app);
    assert!(matches!(&app.compare.as_ref().unwrap().result, Some(Err(why)) if why.contains("no scan or audit")));
    app.compare_key(Action::Leave, None);
    assert!(app.compare.is_none());
}
