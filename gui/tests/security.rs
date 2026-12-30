//! What dep-scan found, in the Components and Overview sections, over a made-up project. The results
//! are what version 7.0.1 wrote about a small project.

mod support;

use chennai::depscan::kept::{self, Kept, Note};
use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::state::settings::Theme;
use chennai_gui::state::{Project, Section, State};
use rune::{Key, Mods, Runtime};
use std::path::{Path, PathBuf};
use support::*;

const BOM: &str = r#"{"bomFormat":"CycloneDX","components":[
    {"type":"library","name":"flask","version":"2.0.1","bom-ref":"a","purl":"pkg:pypi/flask@2.0.1"},
    {"type":"library","name":"left-pad","version":"1.0.0","bom-ref":"b","purl":"pkg:npm/left-pad@1.0.0"}]}"#;

/// A project with an SBOM, and with results of dep-scan as `change` leaves them.
fn made(root: &Path, change: Option<&dyn Fn(&mut Kept)>) -> Project {
    let mut project = scanned(root);
    std::fs::write(root.join("copy.c"), "int a;\n".repeat(20)).unwrap();
    let reports = project.driver.reports_dir().to_path_buf();
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::write(reports.join("sbom-x.cdx.json"), BOM).unwrap();
    project.driver.app.set_bom(chennai::startup::existing_bom(root, &reports));
    if let Some(change) = change {
        let boms = kept::digest_of(&kept::current_boms(root, &reports));
        let note = Note { ended: "2026-12-29T16:49:10Z".into(), version: "7.0.1".into(), boms, made: true, ..Default::default() };
        let mut results = Kept {
            note,
            findings: include_str!("../../tui/src/depscan/fixtures/depscan-7.0.1.findings.json").into(),
            manifest: include_str!("../../tui/src/depscan/fixtures/depscan-7.0.1.manifest.json").into(),
            plan: Some(include_str!("../../tui/src/depscan/fixtures/depscan-7.0.1.crypto-plan.json").into()),
        };
        change(&mut results);
        kept::keep(&reports, &mut results).unwrap();
    }
    project
}

fn window(root: &Path, change: Option<&dyn Fn(&mut Kept)>) -> Runtime<State> {
    let mut rt = start(State::default());
    let there = change.is_some();
    open(&mut rt, made(root, change));
    click(&mut rt, "nav-components");
    wait(&mut rt, |rt| rt.state.components.security.found.is_some() == there);
    rt
}

#[test]
fn the_three_parts_are_shown_with_their_advice_and_lead_to_the_code() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), Some(&|_| {}));
    // The packages have what was found for them.
    let flask = rt.state.components.packages.iter().find(|p| p.name == "flask").unwrap().clone();
    assert_eq!(flask.vulnerabilities[0].id, "CVE-2026-27205");
    // So has the tree, which is one of the three pages of the section.
    click(&mut rt, "components-as-1");
    assert!(rt.state.components.tree.shown && !rt.state.components.security.open);
    let known = |rt: &Runtime<State>| rt.state.components.tree.view.as_ref().unwrap().tree.package(0).vulnerabilities.len();
    assert_eq!(known(&rt), 1);

    click(&mut rt, "components-as-2");
    let said = tree(&rt);
    for words in ["Vulnerabilities  3, checked in part", "Memory safety  4", "Post-quantum transition  2", "by dep-scan 7.0.1", "reach likely", "Scan offline", "Fetches a large database"] {
        assert!(said.contains(words), "{words}: {said}");
    }
    press(&mut rt, Key::Right, Mods::default());
    assert!(tree(&rt).contains("dep-scan gives no advice for it."));
    press(&mut rt, Key::Right, Mods::default());
    let said = tree(&rt);
    assert!(said.contains("by 2035") && said.contains("the call sites of RSA-2048 move to ML-KEM-768"), "{said}");
    press(&mut rt, Key::Left, Mods::default());
    for _ in 0..3 {
        press(&mut rt, Key::Down, Mods::default());
    }
    press(&mut rt, Key::Text("o".into()), Mods::default());
    assert_eq!(rt.state.section, Section::Files);
    assert!(tree(&rt).contains("copy.c"));
}

#[test]
fn a_part_that_was_not_looked_at_says_so_and_what_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let without_atom = |kept: &mut Kept| {
        kept.note.left_out.insert("memory-safety".into(), "dep-scan needs atom for it, which it did not find.".into());
        kept.findings = r#"{"findings":[]}"#.into();
    };
    let mut rt = window(dir.path(), Some(&without_atom));
    press(&mut rt, Key::Text("a".into()), Mods::default());
    assert!(has(&rt, "none-found-empty"));
    assert!(tree(&rt).contains("Memory safety  not assessed"));
    click(&mut rt, "security-part-1");
    assert!(has(&rt, "not-assessed-empty"));
    assert!(tree(&rt).contains("npm install -g @appthreat/atom"));
}

#[test]
fn an_sbom_of_the_project_is_said_wherever_there_are_counts() {
    let dir = tempfile::tempdir().unwrap();
    let foreign = |kept: &mut Kept| {
        kept.note.made = false;
        kept.findings = r#"{"findings":[]}"#.into();
    };
    let mut rt = window(dir.path(), Some(&foreign));
    // Also where one component has none.
    assert!(tree(&rt).contains("dep-scan found none for it") && tree(&rt).contains("came with the project"));
    click(&mut rt, "components-as-2");
    let said = tree(&rt);
    assert!(said.contains("Vulnerabilities  none in the project's own SBOM, checked in part"), "{said}");
    assert!(has(&rt, "depscan-own-sbom") && said.contains("Nothing found, checked in part"));
    assert_eq!(has(&rt, "depscan-fresh"), rt.state.app().unwrap().depscan.can_renew);
    click(&mut rt, "nav-overview");
    assert!(tree(&rt).contains("came with the project"));
}

#[test]
fn another_sbom_with_as_many_components_is_another_list() {
    let dir = tempfile::tempdir().unwrap();
    // Without results of dep-scan, which would have the list made again too.
    let mut rt = window(dir.path(), None);
    let run = dir.path().join("run");
    std::fs::create_dir(&run).unwrap();
    std::fs::write(run.join("bom.json"), BOM.replace("flask", "other")).unwrap();
    rt.state.app_mut().unwrap().set_bom(chennai::bom::find_existing_boms(&run));
    // As the end of a workflow does.
    rt.state.refresh();
    wait(&mut rt, |rt| rt.state.components.packages[0].name == "other");
}

#[test]
fn results_about_the_sbom_before_are_said_to_be_outdated() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), Some(&|_| {}));
    let run = dir.path().join("run");
    std::fs::create_dir(&run).unwrap();
    std::fs::write(run.join("bom.json"), BOM.replace("flask", "other")).unwrap();
    rt.state.app_mut().unwrap().set_bom(chennai::bom::find_existing_boms(&run));
    wait(&mut rt, |rt| rt.state.components.security.found.as_ref().is_some_and(|f| f.sbom_changed));
    click(&mut rt, "components-as-2");
    assert!(has(&rt, "depscan-outdated"));
}

#[test]
fn without_results_it_says_what_a_scan_does_before_it_is_started() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), None);
    click(&mut rt, "components-as-2");
    let said = tree(&rt);
    for words in ["has not looked at this project", "several gigabytes", "pip install owasp-depscan"] {
        assert!(said.contains(words), "{words}: {said}");
    }
    assert!(has(&rt, "depscan-scan") && has(&rt, "depscan-offline"));
    click(&mut rt, "nav-overview");
    assert!(tree(&rt).contains("dep-scan has not looked at this project yet"));
}

#[test]
fn a_part_in_overview_opens_its_page() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), Some(&|_| {}));
    click(&mut rt, "nav-overview");
    let handle = rt.state.jobs.handle().unwrap();
    handle.update(|_, tx| tx.scroll_to_instant("overview", 0.0, 4000.0));
    settle(&mut rt);
    click(&mut rt, "depscan-part-2");
    assert_eq!(rt.state.section, Section::Components);
    assert!(rt.state.components.security.open && rt.state.components.security.part == 2);
}

/// Pictures for looking at, made as those of `shots.rs` are when `CHENNAI_GUI_SHOTS` names a folder.
#[test]
#[ignore = "makes pictures; see the top of `shots.rs`"]
fn write_the_screenshots_of_the_security_page() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    std::fs::create_dir_all(&shots).unwrap();
    for (theme, size, tag) in [(Theme::Light, SIZE, "light"), (Theme::Dark, SIZE, "dark"), (Theme::Light, MIN, "light-small"), (Theme::Dark, MIN, "dark-small")] {
        for (results, none) in [(true, false), (true, true), (false, false)] {
            let dir = tempfile::tempdir().unwrap();
            let mut state = State::default();
            state.settings.theme = theme;
            let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();
            macro_rules! frames {
                ($n:expr) => {
                    for _ in 0..$n {
                        stepper.step_frame().unwrap();
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                };
            }
            macro_rules! act {
                ($change:expr) => {{
                    stepper.runtime_mut().state.jobs.handle().unwrap().update($change);
                    frames!(20);
                }};
            }
            macro_rules! shot {
                ($what:expr) => {{
                    act!(|s, _| s.toasts.clear());
                    frames!(60);
                    let picture = stepper.read_rgba_buffer().unwrap();
                    let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
                    std::fs::write(shots.join(format!("security-{}-{tag}.png", $what)), png).unwrap();
                }};
            }
            frames!(5);
            let change = |kept: &mut Kept| {
                kept.note.remarks.push("The vulnerability database is 5 days old. A scan with the network renews it.".into());
                if none {
                    kept.note.made = false;
                    kept.findings = r#"{"findings":[]}"#.into();
                }
                // The narrow window shows a part that was not looked at.
                if size == MIN {
                    kept.note.made = false;
                    kept.note.left_out.insert("memory-safety".into(), "dep-scan needs atom for it, which it did not find.".into());
                }
            };
            let project = made(dir.path(), results.then_some(&change as &dyn Fn(&mut Kept)));
            act!(move |s, tx| s.opened(project, tx));
            act!(|s, _| s.go(Section::Components));
            if !results {
                act!(|s, _| s.show_security(true));
                shot!("nothing");
                continue;
            }
            if none {
                act!(|s, _| s.show_security(true));
                shot!("none-found");
                continue;
            }
            shot!("packages");
            act!(|s, _| s.show_security(true));
            for (i, name) in ["vulnerabilities", "memory", "pqc"].into_iter().enumerate() {
                act!(move |s, tx| s.show_part(i, tx));
                shot!(name);
            }
            act!(|s, _| {
                let app = s.app_mut().unwrap();
                app.depscan.failed = Some(chennai::depscan::run::Failure {
                    why: "dep-scan ended with exit code 1: ERROR The vulnerability database could not be opened.".into(),
                    said: vec!["WARNING The SBOM has no dependencies.".into()],
                });
            });
            shot!("failed");
            // With a program that takes its time, this shows a run.
            if std::env::var_os("DEPSCAN_CMD").is_some() {
                act!(|s, tx| s.start_depscan(true, false, tx));
                frames!(300);
                shot!("running");
                act!(|s, _| s.stop_depscan());
            }
            act!(|s, tx| {
                s.app_mut().unwrap().depscan.failed = None;
                s.go(Section::Overview);
                tx.scroll_to_instant("overview", 0.0, 4000.0);
            });
            shot!("overview");
        }
    }
}
