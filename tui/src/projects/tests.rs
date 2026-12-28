use super::*;
use crate::agent::triage::{Decisions, Triage, TriageState};
use crate::agent::finding::Severity;
use crate::agent::proof::ProofState;
use crate::agent::report::Report;
use crate::hub::recent;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::time::{Duration, SystemTime};

/// A project with a report of one high and one medium finding, sealed as chennai writes it.
fn scanned(root: &Path) {
    let reports = crate::shared::places::reports(root);
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::write(root.join("app.py"), "a = input()\nrun(a)\n").unwrap();
    let finding = |line: u32, severity: Severity| {
        let mut f = crate::agent::export::tests::finding("t", "app.py", line, ProofState::Proven);
        f.severity = severity;
        f.proof.witness = None;
        f.code_digest = Some(format!("code{line}"));
        f
    };
    let document = serde_json::json!({
        "schema": crate::agent::report::SCHEMA, "tool": {"version": "0"},
        "findings": [finding(1, Severity::High), finding(2, Severity::Medium)],
    });
    crate::agent::seal::write(&reports.join("report.json"), &document.to_string()).unwrap();
}

fn set_time(path: &Path, seconds_ago: u64) {
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(seconds_ago)).unwrap();
}

fn filled(path: &Path) -> Project {
    let mut project = Project::new(path.to_path_buf());
    project.fill();
    project
}

#[test]
fn a_report_with_the_seal_is_counted_without_what_was_decided() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("shop");
    std::fs::create_dir(&root).unwrap();
    let none = filled(&root);
    assert_eq!((none.scan.as_ref(), none.findings_words().as_str()), (None, "no saved scan"));
    scanned(&root);
    set_time(&root.join("app.py"), 60);
    let read = filled(&root);
    let scan = read.scan.as_ref().unwrap_or_else(|| panic!("{read:?}"));
    assert_eq!((scan.undecided.unwrap(), read.changed), (Counts { high: 1, medium: 1, ..Default::default() }, Some(false)), "{read:?}");

    let report = Report::read(&crate::shared::places::reports(&root).join("report.json")).unwrap().0;
    let mut decisions = Decisions::default();
    let dismissed = Triage { state: TriageState::Dismissed, reason: Some("r".into()), until: None };
    decisions.decide(&report.findings[0], dismissed).unwrap();
    decisions.save(&root).unwrap();
    std::fs::write(root.join("app.py"), "b = 1\n").unwrap();
    let read = filled(&root);
    assert_eq!(read.scan.unwrap().undecided.unwrap(), Counts { medium: 1, ..Default::default() });
    assert_eq!(read.changed, Some(true));
}

#[test]
fn a_report_that_chennai_did_not_write_is_marked_and_not_counted() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("hostile");
    let reports = crate::shared::places::reports(&root);
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::write(reports.join("report.json"), "{\"schema\":\"chennai.audit.v2\",\"findings\":[]}").unwrap();
    let read = filled(&root);
    assert!(read.foreign && read.scan.is_none(), "{read:?}");
    assert_eq!(read.findings_words(), "report not by chennai");

    // An earlier run of chennai's own counts, and the newer report is still told.
    let run = reports.join("runs/20250101-000000-scan-1-1");
    std::fs::create_dir_all(&run).unwrap();
    crate::agent::seal::write(&run.join("report.json"), "{\"schema\":\"chennai.audit.v2\",\"tool\":{\"version\":\"0\"},\"findings\":[]}").unwrap();
    set_time(&run.join("report.json"), 600);
    let read = filled(&root);
    assert!(read.foreign && read.scan.is_some(), "{read:?}");

    #[cfg(unix)]
    {
        // A link, or a pipe, in place of the report is not opened.
        std::fs::remove_file(reports.join("report.json")).unwrap();
        std::os::unix::fs::symlink("/dev/zero", reports.join("report.json")).unwrap();
        assert!(!filled(&root).foreign);
    }
}

#[test]
fn the_known_projects_are_those_of_the_list_and_of_the_interfaces_that_run() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b, gone] = ["a", "b", "gone"].map(|n| dir.path().join(n));
    [&a, &b].iter().for_each(|p| std::fs::create_dir(p).unwrap());
    let real = |p: &Path| p.real_path().unwrap_or_else(|_| p.to_path_buf());
    let list = recent::Recent { open: vec![a.clone()], recent: vec![gone.clone(), a.clone()] };
    let record = Record {
        pid: 1,
        since: 0,
        terminal: Kind::Tmux,
        pane: "%1".into(),
        server: None,
        projects: vec![crate::terminals::OpenProject { path: real(&b), findings: None, working: Some("\u{1b}scan".into()) }],
        current: 0,
    };
    let all = known(list, vec![record]);
    let paths: Vec<_> = all.iter().map(|p| p.path.clone()).collect();
    assert_eq!(paths, [real(&b), real(&a), real(&gone)]);
    assert!(all[1].last_open && all[2].gone && !all[0].running.is_empty());
    assert!(!all[0].facts().concat().contains('\u{1b}'));
    let said = json(&all);
    assert_eq!(said[2]["gone"], true);
    assert_eq!(said[0]["running"][0]["terminal"], "tmux");
    assert_eq!(said[1]["lastScan"], serde_json::Value::Null);
}

fn with_counts(name: &str, counts: Counts, changed: bool) -> Project {
    let mut project = Project::new(PathBuf::from("/x").join(name));
    (project.gone, project.read, project.changed) = (false, true, Some(changed));
    project.scan = Some(Scan { at: 5, undecided: Some(counts), partial: false });
    project
}

#[test]
fn what_needs_attention_comes_first() {
    let high = |n| Counts { high: n, ..Default::default() };
    let mut gone = with_counts("gone", high(9), true);
    gone.gone = true;
    let mut never = with_counts("never", Counts::default(), false);
    never.scan = None;
    let mut all = vec![
        gone,
        with_counts("clean", Counts::default(), false),
        never,
        with_counts("low", Counts { low: 3, ..Default::default() }, false),
        with_counts("changed", Counts::default(), true),
        with_counts("high", high(1), false),
        with_counts("critical", Counts { critical: 1, ..Default::default() }, false),
    ];
    sort(&mut all);
    let names: Vec<_> = all.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["critical", "high", "changed", "low", "never", "clean", "gone"]);
}

#[test]
fn the_page_searches_marks_and_opens() {
    let dir = tempfile::tempdir().unwrap();
    let projects: Vec<Project> = ["shop", "api", "web"]
        .iter()
        .map(|n| {
            let path = dir.path().join(n);
            std::fs::create_dir(&path).unwrap();
            let mut p = Project::new(path);
            p.read = true;
            p.last_open = *n != "web";
            p
        })
        .collect();
    let mut page = Page::of(projects);
    let key = |page: &mut Page, code| page.key(KeyEvent::new(code, KeyModifiers::NONE));
    let ctrl = |page: &mut Page, c| page.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
    "sho".chars().for_each(|c| assert_eq!(key(&mut page, KeyCode::Char(c)), Said::Nothing));
    let Said::Open(paths) = key(&mut page, KeyCode::Enter) else { panic!("nothing opened") };
    assert!(paths.len() == 1 && paths[0].ends_with("shop"), "{paths:?}");
    assert_eq!(key(&mut page, KeyCode::Esc), Said::Nothing);
    assert!(page.search.is_empty());
    ctrl(&mut page, 'a');
    let Said::Open(paths) = key(&mut page, KeyCode::Enter) else { panic!("nothing opened") };
    assert_eq!(paths.len(), 2);
    assert_eq!((key(&mut page, KeyCode::Esc), key(&mut page, KeyCode::Esc)), (Said::Nothing, Said::Leave));
    std::fs::remove_dir(dir.path().join("web")).unwrap();
    page.search = "web".into();
    page.choose(0);
    assert_eq!(key(&mut page, KeyCode::Enter), Said::Nothing);
    assert!(page.note.unwrap().contains("is gone"));
}

#[test]
fn a_folder_with_code_is_a_project_and_an_empty_one_is_not() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!is_project(dir.path()));
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/a.py"), "").unwrap();
    assert!(is_project(dir.path()));
}

#[test]
fn a_scan_that_assessed_nothing_has_no_counts() {
    let dir = tempfile::tempdir().unwrap();
    let reports = crate::shared::places::reports(dir.path());
    std::fs::create_dir_all(&reports).unwrap();
    let stage = serde_json::json!({"role": "scan", "summary": "s", "status": "failed"});
    let document = serde_json::json!({
        "schema": crate::agent::report::SCHEMA, "tool": {"version": "0"}, "findings": [],
        "pipeline": ["scan"], "stages": [stage], "coverage": crate::agent::coverage::Coverage::default(),
    });
    crate::agent::seal::write(&reports.join("report.json"), &document.to_string()).unwrap();
    let read = filled(dir.path());
    assert_eq!(read.findings_words(), "nothing was assessed", "{read:?}");
    assert!(!read.facts().iter().any(|f| f.starts_with("scanned")), "{:?}", read.facts());
    assert_eq!(json(&[read])[0]["undecided"], serde_json::Value::Null);
}

#[test]
fn a_newer_report_that_cannot_be_read_is_told_beside_the_older_counts() {
    let dir = tempfile::tempdir().unwrap();
    scanned(dir.path());
    let reports = crate::shared::places::reports(dir.path());
    let run = reports.join("runs/20250101-000000-scan-1-1");
    std::fs::create_dir_all(&run).unwrap();
    // The seal belongs to the place, so the earlier report is written again where a run keeps it.
    let text = std::fs::read_to_string(reports.join("report.json")).unwrap();
    crate::agent::seal::write(&run.join("report.json"), &text).unwrap();
    set_time(&run.join("report.json"), 600);
    crate::agent::seal::write(&reports.join("report.json"), "{").unwrap();
    let read = filled(dir.path());
    assert_eq!(read.findings_words(), "1 high, 1 medium", "{read:?}");
    assert!(read.facts().contains(&"a newer report cannot be read".to_string()), "{:?}", read.facts());
}

#[test]
fn the_page_finds_and_reads_the_projects_away_from_the_drawing_thread() {
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("sessions.json");
    recent::note_in(&list, dir.path());
    let mut page = Page::new(Places { list });
    // Resolving a path can wait on a mount that no longer answers.
    assert!(page.projects.is_empty() && page.is_reading(), "{:?}", page.projects);
    let begun = std::time::Instant::now();
    while page.is_reading() && begun.elapsed() < Duration::from_secs(2) {
        page.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    let real = dir.path().real_path().unwrap();
    assert!(page.projects.iter().any(|p| p.path == real && p.read), "{:?}", page.projects);
}
