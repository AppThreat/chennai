//! The Overview, Files and Components sections over a made-up project.

mod support;

use chennai::bom::BomStore;
use chennai_gui::state::{Project, Section, State};
use rune::{Key, Mods, Runtime};
use std::path::Path;
use support::*;

const BOM: &str = r#"{"bomFormat":"CycloneDX","components":[
    {"type":"library","name":"lodash","version":"4.17.20","bom-ref":"a","purl":"pkg:npm/lodash@4.17.20",
     "licenses":[{"license":{"id":"MIT"}}],"hashes":[{"alg":"SHA-1","content":"abcdef"}],
     "properties":[{"name":"internal:SrcFile","value":"package.json"}]},
    {"type":"framework","name":"express","version":"4.0.0","bom-ref":"b","purl":"pkg:npm/express@4.0.0"}],
  "vulnerabilities":[{"id":"CVE-2021-23337","ratings":[{"severity":"high"}],"affects":[{"ref":"a"}]}]}"#;

/// The findings of [`scanned`], with a few files around them and a BOM.
fn made(root: &Path) -> Project {
    for (file, text) in [("src/util/strings.go", "package util"), ("package.json", "{}"), ("notes.txt", "x"), ("docs/a.md", "x")] {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let mut project = scanned(root);
    let reports = project.driver.reports_dir().to_path_buf();
    std::fs::create_dir_all(&reports).unwrap();
    let bom = reports.join("sbom-x.cdx.json");
    std::fs::write(&bom, BOM).unwrap();
    let uses = r#"{"callsites":[{"file":"app.go","line":30,"module":"lodash","path":"template",
        "purl":"pkg:npm/lodash@4.17.20"}]}"#;
    std::fs::write(reports.join("js-callsites.slices.json"), uses).unwrap();
    let mut store = BomStore::new();
    store.load_path(&bom).unwrap();
    project.driver.app.bom_store = Some(store);
    project
}

fn window(root: &Path, section: Section) -> Runtime<State> {
    let mut rt = start(State::default());
    open(&mut rt, made(root));
    click(&mut rt, &format!("nav-{}", section.title().to_lowercase()));
    rt
}

fn text_key(rt: &mut Runtime<State>, key: &str) {
    press(rt, Key::Text(key.into()), Mods::default());
}

#[test]
fn the_overview_counts_findings_and_says_what_was_left_out() {
    let dir = tempfile::tempdir().unwrap();
    let rt = window(dir.path(), Section::Overview);
    let said = tree(&rt);
    for words in ["1 High findings", "0 Critical findings", "Generated code was not looked at.", "app.go, 3 findings, worst High", "2 in the BOM", "golem"] {
        assert!(said.contains(words), "{words}: {said}");
    }
}

#[test]
fn every_count_of_the_overview_leads_to_what_it_counts() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), Section::Overview);
    click(&mut rt, "severity-Medium");
    assert_eq!(rt.state.section, Section::Findings);
    assert_eq!(rt.state.app().unwrap().findings.visible.len(), 1);
    click(&mut rt, "nav-overview");
    click(&mut rt, "kind-0");
    assert_eq!((rt.state.section, rt.state.findings.filter.text.as_str()), (Section::Findings, "CWE-78"));
    click(&mut rt, "nav-overview");
    text_key(&mut rt, "f");
    assert_eq!(rt.state.app().unwrap().findings.visible.len(), 3);
    click(&mut rt, "nav-overview");
    click(&mut rt, "file-0");
    assert_eq!((rt.state.section, rt.state.files.file.as_deref()), (Section::Files, Some("app.go")));
    click(&mut rt, "nav-overview");
    text_key(&mut rt, "b");
    assert_eq!(rt.state.section, Section::Components);
}

#[test]
fn the_tree_shows_findings_on_folders_and_files_and_can_list_only_those() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), Section::Files);
    wait(&mut rt, |rt| has(rt, "node-app.go"));
    assert!(tree(&rt).contains("app.go, 3 findings, worst High"), "{}", tree(&rt));
    assert!(has(&rt, "node-src") && !has(&rt, "node-src/util"), "a folder starts folded");
    click(&mut rt, "node-src");
    click(&mut rt, "node-src/util");
    assert!(has(&rt, "node-src/util/strings.go"));
    text_key(&mut rt, "o");
    // Rows that leave the list are drawn a little longer.
    wait(&mut rt, |rt| !has(rt, "node-src") && !has(rt, "node-notes.txt"));
    assert!(has(&rt, "node-app.go"));
    text_key(&mut rt, "o");
    text_key(&mut rt, "/");
    text(&mut rt, "strings");
    wait(&mut rt, |rt| has(rt, "node-src/util/strings.go") && !has(rt, "node-app.go"));
}

#[test]
fn a_file_is_shown_with_marks_that_open_its_findings() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), Section::Files);
    wait(&mut rt, |rt| has(rt, "node-app.go"));
    click(&mut rt, "node-app.go");
    wait(&mut rt, |rt| rt.state.files.doc.is_some() && has(rt, "L20"));
    assert_eq!(rt.state.files.line, Some(20), "the first finding of the file");
    let said = tree(&rt);
    assert!(said.contains("U+202E"), "what hides text is written out: {said}");
    text_key(&mut rt, "n");
    assert_eq!(rt.state.files.line, Some(30));
    wait(&mut rt, |rt| has(rt, "L30"));
    text_key(&mut rt, "p");
    assert_eq!(rt.state.files.line, Some(20));
    wait(&mut rt, |rt| has(rt, "L20"));
    click(&mut rt, "L20");
    assert_eq!(rt.state.section, Section::Findings);
    assert_eq!(rt.state.app().unwrap().selected_finding().unwrap().sink.line, Some(20));
}

#[test]
fn another_section_can_ask_for_a_file_at_a_line() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), Section::Overview);
    rt.state.jobs.handle().unwrap().update(|s, _| s.open_code("src/util/strings.go", Some(1)));
    wait(&mut rt, |rt| rt.state.files.doc.is_some() && has(rt, "node-src/util/strings.go"));
    assert_eq!(rt.state.section, Section::Files);
}

#[test]
fn components_are_searched_sorted_and_told_about() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), Section::Components);
    wait(&mut rt, |rt| rt.state.components.uses_listed());
    // By name, so express is first and chosen.
    assert_eq!(rt.state.components.chosen_package().unwrap().name, "express");
    text_key(&mut rt, "j");
    let said = tree(&rt);
    for words in ["pkg:npm/lodash@4.17.20", "MIT", "abcdef", "CVE-2021-23337 high", "package.json", "Open app.go:30 lodash template"] {
        assert!(said.contains(words), "{words}: {said}");
    }
    text_key(&mut rt, "c");
    assert_eq!(rt.state.toasts.last().unwrap().text, "Copied the purl");
    click(&mut rt, "sort-version");
    click(&mut rt, "sort-version");
    assert_eq!(rt.state.components.listed.first(), Some(&0), "the highest version first");
    text_key(&mut rt, "/");
    text(&mut rt, "cve-2021");
    assert_eq!(rt.state.components.listed.len(), 1);
    click(&mut rt, "use-0");
    assert_eq!((rt.state.section, rt.state.files.line), (Section::Files, Some(30)));
}

#[test]
fn a_project_without_a_bom_says_why_there_are_no_components() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, project(dir.path()));
    click(&mut rt, "nav-components");
    assert!(tree(&rt).contains("No BOM was read"));
}
