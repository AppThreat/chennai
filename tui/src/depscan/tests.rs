//! Runs with a stand-in for dep-scan that writes what version 7.0.1 wrote about a small project.

use super::assess::{PartKind, State, assess};
use super::kept::{self, Kept, Note};
use super::run::{Failure, Request, scan_with};
use super::{Assessment, table};
use crate::agent::finding::Severity;
use crate::bom::made::Before;
use crate::evidence::{Claim, Evidence, Kind};
use crate::shared::run::Scope;
use std::cell::RefCell;
use std::path::PathBuf;

pub(crate) const FINDINGS: &str = include_str!("fixtures/depscan-7.0.1.findings.json");
pub(crate) const MANIFEST: &str = include_str!("fixtures/depscan-7.0.1.manifest.json");
pub(crate) const PLAN: &str = include_str!("fixtures/depscan-7.0.1.crypto-plan.json");
const SBOM: &str = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"flask","version":"2.0.1","purl":"pkg:pypi/flask@2.0.1","bom-ref":"pkg:pypi/flask@2.0.1"}]}"#;

/// It notes how it was called, and takes what it answers from files beside it.
const STANDIN: &str = r#"#!/bin/sh
here=$(dirname "$0")
echo "$PWD|$*|$DEPSCAN_SOURCE_DIR_IMAGE" >> "$here/calls"
case "$1" in
version) if [ -f "$here/old" ]; then echo "usage" >&2; exit 2; fi; echo "depscan 7.0.1" ;;
--version) cat "$here/old" ;;
doctor) cat "$here/doctor.json" ;;
vdb) if [ -f "$here/no-network" ]; then echo "ERROR: no route to host" >&2; exit 1; fi
  cp "$here/doctor-after.json" "$here/doctor.json" ;;
scan)
  ls "$2" > "$here/given"
  while [ "$1" != "-o" ]; do shift; done
  echo "2026-12-30 16:49:02,479 INFO stage crypto bom completed" >&2
  if [ -f "$here/hang" ]; then sleep 60; fi
  cp "$here/results/"* "$2/"
  echo "ERROR something was wrong" >&2
  exit "$(cat "$here/code")" ;;
crypto) cat "$here/plan.json" ;;
esac
"#;

pub(crate) struct Standin {
    pub folder: tempfile::TempDir,
}

pub(crate) fn doctor(present: bool, stale: bool, atom: bool) -> String {
    let available = |name: &str| serde_json::json!({"name": name, "status": "available", "missing": []});
    let memory = match atom {
        true => available("memory-safety"),
        false => serde_json::json!({"name": "memory-safety", "status": "unavailable", "missing": ["tool:atom"]}),
    };
    let known = [available("vulnerabilities"), available("reachability"), available("crypto"), memory];
    let database = serde_json::json!({"present": present, "directory": "/nowhere/vdb", "flavor": "full", "stale": stale, "ageHours": 123.3});
    serde_json::json!({"capabilities": known, "data": {"vulnerabilityDatabase": database}}).to_string()
}

impl Standin {
    pub fn new() -> Standin {
        let standin = Standin::with_foreign_sbom();
        let reports = standin.request(true).reports;
        let texts = ["sbom-py-build.cdx.json", "python-reachables.slices.json"].map(|n| (n, std::fs::read_to_string(reports.join(n)).unwrap()));
        texts.iter().for_each(|(name, _)| std::fs::remove_file(reports.join(name)).unwrap());
        let before = Before::of(&reports);
        texts.iter().for_each(|(name, text)| std::fs::write(reports.join(name), text).unwrap());
        before.note(&reports);
        standin
    }

    /// With an SBOM and slices that came with the project.
    pub fn with_foreign_sbom() -> Standin {
        let standin = Standin { folder: tempfile::tempdir().unwrap() };
        crate::test_program::write(standin.program(), STANDIN);
        let place = standin.folder.path();
        std::fs::create_dir(place.join("results")).unwrap();
        std::fs::create_dir_all(place.join("project/.chen/chennai-reports")).unwrap();
        standin.put("results/depscan.findings.json", FINDINGS);
        standin.put("results/depscan.manifest.json", MANIFEST);
        standin.put("plan.json", PLAN);
        standin.put("code", "0");
        standin.put("doctor.json", &doctor(true, false, true));
        standin.put("doctor-after.json", &doctor(true, false, true));
        standin.put("project/.chen/chennai-reports/sbom-py-build.cdx.json", SBOM);
        standin.put("project/.chen/chennai-reports/python-reachables.slices.json", "{}");
        standin
    }

    pub fn program(&self) -> PathBuf {
        self.folder.path().join("depscan")
    }

    pub fn put(&self, name: &str, text: &str) {
        std::fs::write(self.folder.path().join(name), text).unwrap();
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.folder.path().join(name)).unwrap_or_default()
    }

    fn request(&self, offline: bool) -> Request {
        let project = self.folder.path().join("project");
        Request { reports: project.join(".chen/chennai-reports"), project, boms: Vec::new(), fresh: false, offline }
    }

    fn scan(&self, offline: bool) -> Result<Vec<String>, Failure> {
        let stages = RefCell::new(Vec::new());
        scan_with(&self.program(), &self.request(offline), &|s| stages.borrow_mut().push(s.to_string()))?;
        Ok(stages.into_inner())
    }

    fn found(&self) -> Assessment {
        let request = self.request(true);
        let kept = kept::open(&request.reports).unwrap().expect("kept results");
        assess(&kept, &kept::digest_of(&kept::current_boms(&request.project, &request.reports)))
    }
}

pub(crate) fn fixture() -> Kept {
    let note = Note { ended: "2026-12-30T16:49:10Z".into(), version: "7.0.1".into(), made: true, ..Default::default() };
    Kept { note, findings: FINDINGS.into(), manifest: MANIFEST.into(), plan: Some(PLAN.into()) }
}

#[test]
fn the_three_parts_are_read_from_what_dep_scan_wrote() {
    let found = assess(&fixture(), "");
    let part = |kind| found.part(kind).unwrap();

    let known = part(PartKind::Vulnerabilities);
    assert_eq!(known.count(), "3, checked in part");
    let worst = &known.rows[0];
    assert_eq!((worst.rule.as_str(), worst.subject.as_str(), &worst.severity), ("CVE-2020-1747", "pyyaml 5.3", &Some(Severity::Critical)));
    let flask = known.rows.iter().find(|r| r.subject.starts_with("flask")).unwrap();
    assert_eq!(flask.advice, "Upgrade pypi/flask from 2.0.1 to 3.1.3 to resolve 2 findings.");
    assert_eq!(flask.reach, "likely");
    assert!(flask.facts.contains(&("Fixed in", "3.1.3".into())));
    assert!(known.notes.iter().any(|n| n.contains("no version") && n.contains("lodash")), "{:?}", known.notes);
    assert_eq!(found.known_of("pkg:pypi/flask@2.0.1"), 1);

    let memory = part(PartKind::MemorySafety);
    assert_eq!(memory.rows.len(), 4);
    let copy = memory.rows.iter().find(|r| r.rule == "MS-BOUND-006").unwrap();
    assert_eq!((copy.place_text().as_str(), copy.reach.as_str(), copy.advice.as_str()), ("copy.c:7", "not assessed", ""));
    assert!(copy.facts.contains(&("In", "handle".into())) && copy.facts.contains(&("Weakness", "CWE-121".into())));

    let quantum = part(PartKind::PostQuantum);
    assert_eq!(quantum.rows.len(), 2);
    assert_eq!((quantum.rows[0].label().as_str(), quantum.rows[0].place_text().as_str()), ("by 2035", "keys.js:2"));
    assert!(quantum.rows[0].title.starts_with("Replace RSA-2048 with ML-KEM-768"));
    assert_eq!(quantum.rows[1].subject, "MD5");
    assert!(quantum.rows[1].title.starts_with("Weak today") && !quantum.rows[1].advice.is_empty());

    assert!(found.origin().contains("by dep-scan 7.0.1, with the database of 2026-12-25"), "{}", found.origin());
}

#[test]
fn what_was_not_looked_at_is_not_nothing_found() {
    let mut kept = fixture();
    kept.note.left_out.insert("memory-safety".into(), "dep-scan needs atom for it, which it did not find.".into());
    kept.findings = r#"{"findings":[]}"#.into();
    kept.plan = None;
    let found = assess(&kept, "");
    let counts: Vec<String> = found.parts.iter().map(|p| p.count()).collect();
    assert_eq!(counts, ["none found, checked in part", "not assessed", "not assessed"]);
    let State::NotAssessed { why, remedy } = &found.parts[1].state else { panic!("assessed") };
    assert!(why.contains("atom") && remedy.contains("npm install -g @appthreat/atom"));

    // A part that failed, and one that the record does not name.
    let mut manifest: serde_json::Value = serde_json::from_str(MANIFEST).unwrap();
    let analyzers = manifest["analyzers"].as_array_mut().unwrap();
    analyzers.retain(|a| a["name"] != "crypto");
    for analyzer in analyzers.iter_mut().filter(|a| a["name"] == "memory-safety") {
        analyzer["status"] = "failed".into();
        analyzer["reason"] = "atom ended early".into();
    }
    let failed = Kept { manifest: manifest.to_string(), findings: r#"{"findings":[]}"#.into(), ..fixture() };
    let found = assess(&failed, "");
    let State::NotAssessed { why, .. } = &found.parts[1].state else { panic!("assessed") };
    assert_eq!(why, "dep-scan failed at it: atom ended early.");
    assert!(matches!(found.parts[2].state, State::NotAssessed { .. }));

    let table = table::table(&found, None);
    let said: Vec<&str> = table.rows.iter().filter(|r| r[0].v.is_empty()).map(|r| r[2].v.as_str()).collect();
    assert_eq!(said, ["none found, checked in part", "not assessed", "not assessed"]);

    // What was found before it failed is there, and not all.
    let found = assess(&Kept { findings: FINDINGS.into(), ..failed }, "");
    assert_eq!(found.parts[1].count(), "4, checked in part");
    assert!(found.parts[1].notes.iter().any(|n| n.contains("atom ended early")));
}

#[test]
fn weak_cryptography_is_shown_without_a_plan() {
    let unplanned = r#"{"outcome":"not-assessed","notAssessed":["no clock"],"steps":[]}"#;
    for plan in [None, Some(unplanned.to_string())] {
        let found = assess(&Kept { plan, ..fixture() }, "");
        let part = found.part(PartKind::PostQuantum).unwrap();
        assert_eq!((part.count().as_str(), part.rows[0].subject.as_str()), ("1, checked in part", "MD5"));
        assert!(part.notes.iter().any(|n| n.starts_with("The transition was not planned: ")), "{:?}", part.notes);
    }
}

#[test]
fn none_found_says_when_not_all_was_checked() {
    let none = || Kept { findings: r#"{"findings":[]}"#.into(), ..fixture() };
    let with = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut manifest: serde_json::Value = serde_json::from_str(MANIFEST).unwrap();
        manifest["database"]["coverage"]["versionlessComponents"] = serde_json::json!([]);
        change(&mut manifest);
        assess(&Kept { manifest: manifest.to_string(), ..none() }, "")
    };
    assert_eq!(with(&|_| {}).parts[0].count(), "none found");
    let uncovered = with(&|m| m["database"]["coverage"]["uncoveredTypes"] = serde_json::json!(["generic"]));
    assert_eq!(uncovered.parts[0].count(), "none found, checked in part");
    assert!(table::table(&uncovered, None).rows[0][6].v.contains("generic") && uncovered.counts().contains("vulnerabilities none found, checked in part"));
    let failed = with(&|m| {
        let half = serde_json::json!({"name": "memory-safety", "status": "failed", "reason": "atom ended early"});
        m["analyzers"].as_array_mut().unwrap().push(half);
    });
    assert_eq!(failed.parts[1].count(), "none found, checked in part");
    let audit = with(&|m| m["analyzers"].as_array_mut().unwrap().retain(|a| a["name"] != "cdx-audit"));
    assert_eq!(audit.parts[2].count(), "1, checked in part");
}

#[test]
fn an_sbom_of_the_project_is_used_and_said_everywhere() {
    let standin = Standin::with_foreign_sbom();
    standin.scan(true).unwrap();
    // Its slices are not, since they would say what the code reaches.
    assert_eq!(standin.read("given"), "sbom-py-build.cdx.json\n");
    let found = standin.found();
    assert!(found.about_sbom().is_some() && found.counts().contains("the project's own SBOM"));
    assert!(table::table(&found, None).title.contains("the project's own SBOM"));

    // Nor is its silence an all-clear.
    standin.put("results/depscan.findings.json", r#"{"findings":[]}"#);
    standin.scan(true).unwrap();
    let found = standin.found();
    assert_eq!(found.parts[0].count(), "none in the project's own SBOM, checked in part");
    assert_eq!(found.parts[1].count(), "none found");
    assert!(found.parts[0].nothing().contains("came with the project"));
    assert!(Assessment::none_known(Some(&found), true).contains("came with the project"));
    let request = standin.request(true);
    assert!(!Evidence::load(Some(&request.project), Some(&request.reports), &[]).packages_are_settled());
}

#[test]
fn what_an_sbom_of_the_project_says_is_the_word_of_the_project() {
    let standin = Standin::with_foreign_sbom();
    standin.scan(true).unwrap();
    let request = standin.request(true);
    let evidence = Evidence::load(Some(&request.project), Some(&request.reports), &[]);
    let kept = || evidence.records.iter().filter(|r| r.producer.starts_with("dep-scan"));
    assert!(kept().any(|r| r.kind == Kind::Package) && kept().any(|r| r.kind == Kind::Memory));
    assert!(kept().all(|r| r.from_project == (r.kind != Kind::Memory)));
}

#[test]
fn results_about_another_sbom_are_no_evidence() {
    let standin = Standin::new();
    standin.scan(true).unwrap();
    let request = standin.request(true);
    let load = || Evidence::load(Some(&request.project), Some(&request.reports), &[]);
    assert!(load().assessed(Kind::Memory));
    std::fs::write(request.reports.join("sbom-py-build.cdx.json"), SBOM.replace("2.0.1", "3.0.0")).unwrap();
    let evidence = load();
    assert!(!evidence.assessed(Kind::Memory) && !evidence.packages_are_settled());
    assert!(!evidence.records.iter().any(|r| r.producer.starts_with("dep-scan")));
    assert!(evidence.gaps().iter().any(|g| g.contains("another SBOM")), "{:?}", evidence.gaps());
}

#[test]
fn results_behind_a_link_are_those_of_another_project() {
    let (theirs, ours) = (Standin::new(), Standin::new());
    theirs.scan(true).unwrap();
    let (from, to) = (theirs.request(true).reports.join(kept::FOLDER), ours.request(true).reports.join(kept::FOLDER));
    std::os::unix::fs::symlink(from, to).unwrap();
    assert!(kept::open(&ours.request(true).reports).unwrap_err().contains("behind a link"));
}

#[test]
fn text_of_the_project_cannot_control_the_screen() {
    let evil = FINDINGS.replace("copy.c", "co\\u001b[2Jpy\\u202e.c").replace("Weak/Deprecated", "\\u202eWeak");
    let found = assess(&Kept { findings: evil, ..fixture() }, "");
    let table = table::table(&found, None);
    assert!(!table.rows.iter().flatten().any(|c| c.v.contains(['\u{1b}', '\u{202e}'])));
}

#[test]
fn a_run_keeps_results_that_the_evidence_has_too() {
    let standin = Standin::new();
    standin.put("project/.chen/chennai-reports/planted.slices.json", "{}");
    let stages = standin.scan(true).unwrap();
    assert!(stages.iter().any(|s| s == "looking at the memory safety"), "{stages:?}");
    let found = standin.found();
    assert_eq!(found.parts.iter().map(|p| p.rows.len()).collect::<Vec<_>>(), [3, 4, 2]);
    assert!(!found.sbom_changed);

    // It got copies of the SBOM and the slices that were made with it, in a folder that is not of the project.
    assert_eq!(standin.read("given"), "python-reachables.slices.json\nsbom-py-build.cdx.json\n");
    let calls = standin.read("calls");
    let project = standin.folder.path().join("project");
    assert!(calls.lines().all(|l| !l.split('|').next().unwrap().contains("project")), "{calls}");
    let call = calls.lines().find(|l| l.contains("|scan ")).unwrap();
    assert!(call.contains("--target-kind bom-dir --offline") && call.contains("--checks vulnerabilities,reachability,crypto,memory-safety"));
    assert!(call.ends_with(&project.display().to_string()) && !calls.contains("vdb download"));

    let reports = standin.request(true).reports;
    let evidence = Evidence::load(Some(&project), Some(&reports), &[]);
    assert!(evidence.assessed(Kind::Memory) && evidence.assessed(Kind::Crypto));
    assert_eq!(evidence.leads(Kind::Memory).count(), 4);
    assert!(evidence.leads(Kind::Memory).all(|r| !r.from_project && r.producer.starts_with("dep-scan")));
    assert!(!evidence.records.iter().any(|r| r.kind == Kind::Memory && r.claim == Claim::Transition));

    // Another SBOM is another subject.
    std::fs::write(reports.join("sbom-js-build.cdx.json"), SBOM.replace("flask", "left-pad")).unwrap();
    assert!(standin.found().outdated().is_some());
}

#[test]
fn an_exit_code_about_the_results_is_no_failure_and_any_other_is() {
    let standin = Standin::new();
    for code in ["3", "4"] {
        standin.put("code", code);
        standin.scan(true).unwrap();
    }
    let before = standin.found();
    for code in ["1", "2"] {
        standin.put("code", code);
        let failure = standin.scan(true).unwrap_err();
        assert!(failure.why.contains(&format!("exit code {code}: ERROR something was wrong")), "{failure:?}");
    }
    assert_eq!(standin.found(), before);
}

#[test]
fn half_of_the_results_do_not_replace_whole_ones() {
    let standin = Standin::new();
    standin.scan(true).unwrap();
    let before = standin.found();
    standin.put("results/depscan.findings.json", &FINDINGS[..FINDINGS.len() / 2]);
    let failure = standin.scan(true).unwrap_err();
    assert!(failure.why.contains("not complete"), "{failure:?}");
    assert_eq!(standin.found(), before);
}

#[test]
fn an_older_version_and_a_missing_database_are_said() {
    let standin = Standin::new();
    standin.put("old", "6.0.0");
    let failure = standin.scan(true).unwrap_err();
    assert!(failure.why.contains("6.0.0 is too old") && failure.why.contains("--upgrade"), "{failure:?}");
    std::fs::remove_file(standin.folder.path().join("old")).unwrap();

    standin.put("doctor.json", &doctor(false, false, true));
    let failure = standin.scan(true).unwrap_err();
    assert!(failure.why.contains("no vulnerability database"), "{failure:?}");
    assert!(!standin.read("calls").contains("|scan "));

    // With the network it is fetched, the small one and without a word about the project.
    standin.scan(false).unwrap();
    let fetched = standin.read("calls").lines().find(|l| l.contains("|vdb ")).unwrap().to_string();
    assert!(fetched.ends_with("|vdb download --flavor app-only|"), "{fetched}");
}

#[test]
fn an_old_database_that_cannot_be_renewed_is_used_and_said() {
    let standin = Standin::new();
    standin.put("doctor.json", &doctor(true, true, false));
    standin.put("no-network", "");
    standin.scan(false).unwrap();
    let found = standin.found();
    assert!(found.remarks[0].contains("5 days old, because") && found.remarks[0].contains("no route to host"), "{:?}", found.remarks);
    assert_eq!(found.parts[1].count(), "not assessed");
    assert!(standin.read("calls").contains("--checks vulnerabilities,reachability,crypto "));
}

#[test]
fn files_that_chennai_did_not_write_are_not_results() {
    let standin = Standin::new();
    let reports = standin.request(true).reports;
    let folder = reports.join(kept::FOLDER);
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join(kept::FINDINGS), FINDINGS).unwrap();
    std::fs::write(folder.join(kept::MANIFEST), MANIFEST).unwrap();
    std::fs::write(folder.join(kept::NOTE), serde_json::to_string(&fixture().note).unwrap()).unwrap();
    assert!(kept::open(&reports).unwrap_err().contains("not written by chennai"));
    assert!(!Evidence::load(None, Some(&reports), &[]).assessed(Kind::Memory));

    // A run replaces them, and a file that is changed after it does not count.
    standin.scan(true).unwrap();
    assert!(kept::open(&reports).unwrap().is_some());
    std::fs::write(folder.join(kept::FINDINGS), r#"{"findings":[]}"#).unwrap();
    assert!(kept::open(&reports).is_err());
}

#[test]
fn a_link_in_the_place_of_the_results_is_replaced_and_not_followed() {
    let standin = Standin::new();
    let reports = standin.request(true).reports;
    let elsewhere = standin.folder.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, reports.join(kept::FOLDER)).unwrap();
    match standin.scan(true) {
        Ok(_) => assert!(reports.join(kept::FOLDER).symlink_metadata().unwrap().is_dir()),
        Err(failure) => assert!(failure.why.contains("link"), "{failure:?}"),
    }
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
}

#[test]
fn a_run_ends_with_its_scope_and_keeps_nothing() {
    let standin = Standin::new();
    standin.put("hang", "");
    let scope = Scope::default();
    let (ends, calls) = (scope.clone(), standin.folder.path().join("calls"));
    std::thread::spawn(move || {
        while !std::fs::read_to_string(&calls).unwrap_or_default().contains("|scan ") {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        ends.end();
    });
    let started = std::time::Instant::now();
    let failure = scope.run(|| standin.scan(true)).unwrap_err();
    assert_eq!(failure.why, "it was stopped");
    assert!(started.elapsed().as_secs() < 30);
    assert!(kept::open(&standin.request(true).reports).unwrap().is_none());
}

#[test]
fn the_details_of_a_row_have_its_code() {
    let standin = Standin::new();
    let project = standin.folder.path().join("project");
    let code: Vec<String> = (1..=30).map(|n| format!("line {n};")).collect();
    std::fs::write(project.join("copy.c"), code.join("\n")).unwrap();
    let found = assess(&fixture(), "");
    let table = table::table(&found, Some(PartKind::MemorySafety));
    let cells = table.rows.iter().find(|r| r[4].v == "copy.c:7").unwrap();
    let detail = table::detail(table::row(&found, cells).unwrap(), Some(&project));
    assert!(detail.code.unwrap().starts_with("line 3;"));
    assert!(detail.props.iter().any(|p| p.label == "Line" && p.value == "7"));
    // A place outside of the project is not read.
    let mut row = found.parts[1].rows[0].clone();
    row.places[0].file = "../calls".into();
    assert!(table::detail(&row, Some(&project)).code.is_none());
}
