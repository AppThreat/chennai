//! Pictures of the comparison of two runs and of the notifications row of the settings, for looking
//! at. They are only made when asked for, and nothing is written outside of temporary folders:
//!
//! ```text
//! CHENNAI_GUI_SHOTS=/path/for/the/pictures cargo test --test shots compare:: -- --ignored
//! ```

#![cfg(unix)]

use chennai::agent::coverage::Coverage;
use chennai::agent::finding::{Finding, Severity};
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

fn found(title: &str, severity: Severity, line: u32, file: &str) -> Finding {
    let mut finding = finding(title, severity, line, &[]);
    finding.sink.file = file.into();
    finding.source.file = file.into();
    finding.fingerprint = chennai::agent::fingerprint::fingerprint(&finding, None);
    // A report is only read with ids of the length that chennai gives them.
    finding.id = format!("F-{}", &finding.fingerprint[3..19]);
    finding
}

fn report(findings: &[Finding]) -> String {
    let coverage = Coverage { complete: true, ..Default::default() };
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
        let done = $done;
        for turn in 0.. {
            $stepper.step_frame().unwrap();
            if done(&$stepper.runtime_mut().state) {
                break;
            }
            assert!(turn < 4000, "it did not happen");
            std::thread::sleep(std::time::Duration::from_millis(5));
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
fn write_the_screenshots_of_the_comparison_and_the_notifications_row() {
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
            s.go(Section::Workflows);
        });
        let kept = found("Untrusted input reaches a shell command", Severity::High, 20, "handlers/run.go");
        let gone = found("A secret in the code", Severity::Low, 7, "config/defaults.go");
        let raised = found("Untrusted input reaches a redirect", Severity::Medium, 30, "web/login.go");
        let added = found("A query is built from the input of a request", Severity::Critical, 44, "store/db.go");
        let second = [kept.clone(), found(&raised.title.clone(), Severity::High, 30, "web/login.go"), added];
        for (runs, findings) in [(1, vec![kept, gone, raised]), (2, second.to_vec())] {
            std::fs::write(dir.path().join("run.sh.report"), report(&findings)).unwrap();
            letter!(stepper, "s");
            until!(stepper, move |s: &State| {
                s.workflows_here().filter(|w| w.status == chennai::hub::Status::Done).count() == runs
            });
        }
        until!(stepper, |s: &State| s.chosen_workflow().is_some_and(|i| s.since_of(&i).is_some()));
        write!(stepper, shots.join(format!("finished-{tag}.png")));
        letter!(stepper, "d");
        until!(stepper, |s: &State| s.workflows.compare.as_ref().is_some_and(|c| c.result.is_some()));
        letter!(stepper, "u");
        write!(stepper, shots.join(format!("comparison-{tag}.png")));
        letter!(stepper, "d");
        until!(stepper, |s: &State| {
            s.workflows.compare.as_ref().is_some_and(|c| c.picker.as_ref().is_some_and(|p| p.sides.is_some()))
        });
        write!(stepper, shots.join(format!("picker-{tag}.png")));
        update!(stepper, |s: &mut State, _: &mut rune::Tx| {
            s.close_comparison();
            s.show_preferences();
        });
        until!(stepper, |s: &State| s.preferences.as_ref().is_some_and(|p| p.read.is_some()));
        update!(stepper, |_: &mut State, tx: &mut rune::Tx| tx.scroll_into_view("notifications-line"));
        write!(stepper, shots.join(format!("settings-{tag}.png")));
    }
}
