//! dep-scan beside a session, with a stand-in that `DEPSCAN_CMD` names. The variable is that of the
//! process, so everything about it is in one test.
#![cfg(unix)]

#[path = "common/program.rs"]
mod program;

use chennai::app::{App, BgStatus, InitPhase};
use chennai::config::Config;
use chennai::driver::Driver;
use chennai::model::Summary;
use std::path::Path;
use std::time::{Duration, Instant};

const STANDIN: &str = r#"#!/bin/sh
here=$(dirname "$0")
case "$1" in
version) echo "depscan 7.0.1" ;;
doctor) echo '{"capabilities":[{"name":"vulnerabilities","status":"available"},{"name":"crypto","status":"available"},{"name":"memory-safety","status":"unavailable","missing":["tool:atom"]}],"data":{"vulnerabilityDatabase":{"present":true,"stale":false}}}' ;;
scan)
  while [ "$1" != "-o" ]; do shift; done
  if [ -f "$here/hang" ]; then sleep 60; fi
  if [ -f "$here/broken" ]; then echo "ERROR the disk is full" >&2; exit 1; fi
  cp "$here/depscan.findings.json" "$here/depscan.manifest.json" "$2/" ;;
crypto) cat "$here/plan.json" ;;
esac
"#;

/// It writes an SBOM with one package more to where it is told to.
const CDXGEN: &str = r#"#!/bin/sh
while [ "$1" != "--output" ]; do shift; done
echo '{"bomFormat":"CycloneDX","components":[{"type":"library","name":"flask","version":"2.0.1","purl":"pkg:pypi/flask@2.0.1"},{"type":"library","name":"added","version":"1","purl":"pkg:pypi/added@1"}]}' > "$2"
"#;

fn driver(project: &Path, reports: &Path) -> Driver {
    let mut config = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
    config.enabled = false;
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    app.init_phase = InitPhase::Ready;
    app.source_root = Some(project.display().to_string());
    Driver::new(app, config, Some(project.display().to_string()), reports.to_path_buf())
}

fn until(driver: &mut Driver, done: impl Fn(&App) -> bool) {
    let start = Instant::now();
    loop {
        driver.tick();
        if done(&driver.app) {
            return;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "it did not happen: {}", driver.app.status);
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn last(driver: &Driver) -> &str {
    &driver.app.repl.entries.last().unwrap().status
}

#[test]
fn a_run_is_started_shown_stopped_and_found_again() {
    let place = tempfile::tempdir().unwrap();
    let tools = place.path().join("tools");
    let project = place.path().join("project");
    let reports = project.join(".chen/chennai-reports");
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::create_dir(&tools).unwrap();
    program::write(tools.join("depscan"), STANDIN);
    for (name, text) in [
        ("depscan.findings.json", include_str!("../src/depscan/fixtures/depscan-7.0.1.findings.json")),
        ("depscan.manifest.json", include_str!("../src/depscan/fixtures/depscan-7.0.1.manifest.json")),
        ("plan.json", include_str!("../src/depscan/fixtures/depscan-7.0.1.crypto-plan.json")),
    ] {
        std::fs::write(tools.join(name), text).unwrap();
    }
    let bom = r#"{"bomFormat":"CycloneDX","components":[{"type":"library","name":"flask","version":"2.0.1","purl":"pkg:pypi/flask@2.0.1"}]}"#;
    std::fs::write(reports.join("sbom-py-build.cdx.json"), bom).unwrap();
    // SAFETY: this is the only test of the process, and no thread reads the variables yet.
    unsafe {
        std::env::set_var("DEPSCAN_CMD", place.path().join("nothing"));
        std::env::set_var("PATH", "/usr/bin:/bin");
    }
    let context = chennai::shared::context::ProjectContext::open(&project);
    context.enter();

    // Without dep-scan it says how to get it.
    let mut session = driver(&project, &reports);
    session.tick();
    session.app.execute(":depscan");
    assert!(last(&session).contains("no results"));
    session.app.execute(":depscan offline");
    until(&mut session, |a| !a.depscan.is_running());
    let failed = session.app.depscan.failed.clone().expect("a failure");
    assert!(failed.why.contains("pip install owasp-depscan"), "{failed:?}");

    // SAFETY: the threads of the run above have ended.
    unsafe { std::env::set_var("DEPSCAN_CMD", tools.join("depscan")) };
    session.app.execute(":depscan offline");
    assert!(session.app.start_depscan(true, false).unwrap_err().contains("already"));
    until(&mut session, |a| !a.depscan.is_running());
    let found = session.app.depscan.found.clone().expect("results");
    let counts: Vec<String> = found.parts.iter().map(|p| p.count()).collect();
    assert_eq!(counts, ["3, checked in part", "not assessed", "2"], "{:?}", session.app.depscan.failed);
    assert!(session.app.bom_store.is_some(), "the SBOM is there without another start");
    let tasks = || session.app.bg_progress.lock().unwrap().clone();
    assert_eq!(tasks().iter().find(|t| t.name == "dep-scan").map(|t| t.status.clone()), Some(BgStatus::Done));

    // The table, the details of a row, and the vulnerabilities beside the components.
    session.app.execute(":depscan pqc");
    let said = last(&session).to_string();
    assert!(said.contains("by dep-scan 7.0.1") && said.contains("came with the project"), "{said}");
    assert!(!said.contains(":depscan fresh"), "there is no cdxgen: {said}");
    session.app.open_detail_for_selected();
    assert!(session.app.detail.as_ref().unwrap().props.iter().any(|p| p.value.contains("ML-KEM-768")));
    session.app.execute("bom");
    let components = session.app.output.clone().unwrap();
    assert_eq!(components.columns.last().unwrap(), "Vulnerabilities");
    assert_eq!(components.rows[0].last().unwrap().v, "1");

    // The list and the tree that are on the screen while it runs learn of what it found.
    for command in ["bom", "bom tree"] {
        session.app.depscan.found = None;
        session.app.execute(command);
        session.app.start_depscan(true, false).unwrap();
        until(&mut session, |a| !a.depscan.is_running());
        match session.app.tree_page() {
            Some(page) => assert_eq!(page.view.tree.package(0).vulnerabilities[0].id, "CVE-2026-27205"),
            None => assert_eq!(session.app.output.as_ref().unwrap().rows[0].last().unwrap().v, "1"),
        }
        assert_eq!(session.app.tree_page().is_some(), command == "bom tree");
    }

    // With cdxgen an SBOM is made for the scan, and stands in the place of the one of the project.
    program::write(tools.join("cdxgen"), CDXGEN);
    // SAFETY: the threads of the runs above have ended.
    unsafe { std::env::set_var("CDXGEN_CMD", tools.join("cdxgen")) };
    std::fs::remove_file(reports.join("sbom-py-build.cdx.json")).unwrap();
    std::fs::write(project.join("bom.json"), bom).unwrap();
    std::fs::write(project.join("setup.py"), "").unwrap();
    session.app.execute(":depscan offline");
    until(&mut session, |a| !a.depscan.is_running());
    assert!(session.app.depscan.found.as_ref().unwrap().own_sbom);
    assert!(session.app.status.contains("the project's own SBOM"), "{}", session.app.status);
    session.app.execute(":depscan");
    assert!(last(&session).contains("`:depscan fresh`"));
    session.app.execute("bom tree");
    session.app.execute(":depscan fresh offline");
    until(&mut session, |a| !a.depscan.is_running());
    let fresh = session.app.depscan.found.clone().unwrap();
    assert!(!fresh.own_sbom && !fresh.sbom_changed, "{:?}", session.app.depscan.failed);
    assert_eq!(session.app.bom_store.as_ref().unwrap().total_components, 2);
    assert_eq!(session.app.tree_page().unwrap().view.tree.package(1).name, "added");

    // Another SBOM in its place makes the results outdated at once.
    let other = place.path().join("run");
    std::fs::create_dir(&other).unwrap();
    std::fs::write(other.join("bom.json"), bom.replace("flask", "other")).unwrap();
    session.app.set_bom(chennai::bom::find_existing_boms(&other));
    until(&mut session, |a| a.depscan.found.as_ref().is_some_and(|f| f.sbom_changed));
    session.app.set_bom(chennai::startup::existing_bom(&project, &reports));
    until(&mut session, |a| a.depscan.found.as_ref().is_some_and(|f| !f.sbom_changed));
    let found = session.app.depscan.found.clone().unwrap();

    // A run that fails or is stopped leaves the results that are there.
    std::fs::write(tools.join("broken"), "").unwrap();
    session.app.execute(":depscan offline");
    until(&mut session, |a| !a.depscan.is_running());
    assert!(session.app.depscan.failed.as_ref().unwrap().why.contains("the disk is full"));
    assert!(session.app.depscan.found.is_some());
    std::fs::write(tools.join("hang"), "").unwrap();
    session.app.execute(":depscan offline");
    until(&mut session, |a| a.depscan.progress().is_some_and(|p| p.stage == "starting dep-scan"));
    let started = Instant::now();
    session.app.execute(":depscan stop");
    until(&mut session, |a| !a.depscan.is_running());
    assert!(started.elapsed() < Duration::from_secs(20));
    assert!(session.app.status.contains("stopped") && session.app.depscan.failed.is_none());

    // Another session finds them, with when they are from.
    let mut next = driver(&project, &reports);
    until(&mut next, |a| a.depscan.found.is_some());
    assert_eq!(next.app.depscan.found.as_ref().unwrap().parts, found.parts);
    next.app.execute(":depscan nonsense");
    assert!(last(&next).contains(":depscan scan starts it"));
}
