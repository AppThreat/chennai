//! Pictures of a round of triage and of the findings over time, for looking at. They are only made
//! when asked for, and nothing is written outside of temporary folders:
//!
//! ```text
//! CHENNAI_GUI_SHOTS=/path/for/the/pictures cargo test --test shots triage:: -- --ignored
//! ```

#![cfg(unix)]

use chennai::agent::coverage::Coverage;
use chennai::agent::finding::{Finding, Severity};
use chennai::agent::report::{View, write_files};
use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::state::settings::Theme;
use chennai_gui::state::{Section, State};
use rune::{Key, KeyEvent, Mods};
use std::path::PathBuf;
use crate::support::*;

/// Writes `$0.report` as the report of the run.
const SCRIPT: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
  [ "$1" = --events ] && events=$2
  [ "$1" = --reports-dir ] && out=$2
  shift
done
echo '{"v":1,"event":"started","workflow":"scan","pid":1}' >> "$events"
cp "$0.report" "$out/report.json"
echo '{"v":1,"event":"result","status":"done","summary":""}' >> "$events"
"#;

/// A report with so many findings of each severity, from critical to low.
fn report(counts: [usize; 4], complete: bool) -> String {
    let severities = [Severity::Critical, Severity::High, Severity::Medium, Severity::Low];
    let findings: Vec<Finding> = severities
        .into_iter()
        .zip(counts)
        .flat_map(|(severity, n)| (0..n).map(move |i| (severity.clone(), i)))
        .map(|(severity, i)| {
            let mut f = finding("Untrusted input reaches a shell command", severity, 20, &[]);
            f.sink.file = format!("{:?}{i}.go", f.severity);
            f.source.file = f.sink.file.clone();
            f.fingerprint = chennai::agent::fingerprint::fingerprint(&f, None);
            f.id = format!("F-{}", &f.fingerprint[3..19]);
            f
        })
        .collect();
    let coverage = Coverage { complete, ..Default::default() };
    serde_json::json!({
        "schema": "chennai.audit.v2",
        "tool": {"name": "chennai", "version": "2.0.0"},
        "findings": findings,
        "coverage": coverage,
    })
    .to_string()
}

// The type of the stepper has no public name, so these are macros.
macro_rules! frames {
    ($stepper:ident) => {
        for _ in 0..90 {
            $stepper.step_frame().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    };
}

macro_rules! until {
    ($stepper:ident, $done:expr) => {
        for turn in 0.. {
            frames!($stepper);
            let done = $done;
            if done(&$stepper.runtime_mut().state) {
                break;
            }
            assert!(turn < 100, "it did not happen at line {}", line!());
        }
        frames!($stepper);
    };
}

macro_rules! update {
    ($stepper:ident, $change:expr) => {
        $stepper.runtime_mut().state.jobs.handle().unwrap().update($change);
        frames!($stepper);
    };
}

macro_rules! letter {
    ($stepper:ident, $c:expr) => {
        $stepper.runtime_mut().key(KeyEvent { key: Key::Text($c.into()), mods: Mods::default() });
        frames!($stepper);
    };
}

macro_rules! write {
    ($stepper:ident, $path:expr) => {
        let picture = $stepper.read_rgba_buffer().unwrap();
        let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
        std::fs::write($path, png).unwrap();
    };
}

#[test]
#[ignore = "makes pictures; see the top of the file"]
fn write_the_screenshots_of_triage_and_the_findings_over_time() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    std::fs::create_dir_all(&shots).unwrap();
    for (theme, size, tag) in [
        (Theme::Light, SIZE, "light"),
        (Theme::Dark, SIZE, "dark"),
        (Theme::Light, MIN, "light-small"),
        (Theme::Dark, MIN, "dark-small"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("run.sh");
        crate::support::program::write(&program, SCRIPT);
        let root = dir.path().join("shop");
        std::fs::create_dir(&root).unwrap();
        let mut state = State::default();
        state.settings.theme = theme;
        state.settings_file = Some(dir.path().join("gui.json"));
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();
        frames!(stepper);
        let project = scanned(&root);
        update!(stepper, move |s: &mut State, tx: &mut rune::Tx| {
            s.opened(project, tx);
            s.hub.set_program(program);
            s.hub.limits.workflows = 1;
            s.go(Section::Overview);
        });
        write!(stepper, shots.join(format!("overview-none-{tag}.png")));
        let runs = [([2, 5, 4, 3], true), ([2, 4, 4, 2], true), ([1, 4, 3, 2], false), ([0, 2, 3, 2], true)];
        for (at, (counts, complete)) in runs.into_iter().enumerate() {
            std::fs::write(dir.path().join("run.sh.report"), report(counts, complete)).unwrap();
            update!(stepper, |s: &mut State, tx: &mut rune::Tx| {
                s.start_workflow(chennai::hub::Start::Scan, tx);
            });
            until!(stepper, move |s: &State| {
                s.workflows_here().filter(|w| w.status == chennai::hub::Status::Done).count() == at + 1
            });
            update!(stepper, |s: &mut State, _: &mut rune::Tx| sealed(s));
            until!(stepper, move |s: &State| {
                s.app().is_some_and(|a| a.trend.series.first().is_some_and(|series| series.points.len() == at + 1))
            });
            if at == 0 {
                write!(stepper, shots.join(format!("overview-one-{tag}.png")));
            }
        }
        update!(stepper, |s: &mut State, _: &mut rune::Tx| s.toasts.clear());
        write!(stepper, shots.join(format!("overview-{tag}.png")));
        update!(stepper, |_: &mut State, tx: &mut rune::Tx| tx.scroll_into_view("over-time"));
        write!(stepper, shots.join(format!("over-time-{tag}.png")));
        // The reports of the runs were merged into the findings. A project of its own for triage.
        let other = dir.path().join("web");
        std::fs::create_dir(&other).unwrap();
        let project = scanned(&other);
        update!(stepper, move |s: &mut State, tx: &mut rune::Tx| {
            s.opened(project, tx);
            s.go(Section::Findings);
        });
        until!(stepper, |s: &State| s.findings.doc.is_some());
        update!(stepper, |s: &mut State, _: &mut rune::Tx| s.toasts.clear());
        write!(stepper, shots.join(format!("findings-{tag}.png")));
        letter!(stepper, "T");
        update!(stepper, |s: &mut State, _: &mut rune::Tx| s.toasts.clear());
        write!(stepper, shots.join(format!("triage-{tag}.png")));
        letter!(stepper, "a");
        letter!(stepper, "x");
        write!(stepper, shots.join(format!("triage-reason-{tag}.png")));
        update!(stepper, |s: &mut State, _: &mut rune::Tx| s.findings.reason = None);
        letter!(stepper, "s");
        update!(stepper, |s: &mut State, _: &mut rune::Tx| s.toasts.clear());
        write!(stepper, shots.join(format!("triage-next-{tag}.png")));
        letter!(stepper, "s");
        update!(stepper, |s: &mut State, _: &mut rune::Tx| s.toasts.clear());
        write!(stepper, shots.join(format!("triage-end-{tag}.png")));
    }
}

/// Seal the report of each kept run, as the chennai that writes it does, and count again.
fn sealed(s: &mut State) {
    let Some(project) = s.hub.project(s.shown) else { return };
    let runs = project.driver.reports_dir().join("runs");
    for run in std::fs::read_dir(runs).into_iter().flatten().flatten() {
        let report = run.path().join("report.json");
        let text = std::fs::read_to_string(&report).ok();
        if let Some(document) = text.and_then(|t| serde_json::from_str(&t).ok()) {
            write_files(&document, &run.path(), None, &View::default(), &[]);
        }
    }
    project.driver.load_trend();
}
