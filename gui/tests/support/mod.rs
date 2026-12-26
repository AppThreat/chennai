//! Helpers for headless tests: a window over a made-up project, keys, clicks and the tree of
//! what is on screen.

#![allow(dead_code)]

use chennai::agent::finding::{Confidence, Finding, Location, Severity};
use chennai::agent::fingerprint::fingerprint;
use chennai::agent::proof::{FlowPath, FlowStep, Proof, ProofKind, ProofState};
use chennai::app::App;
use chennai::config::Config;
use chennai::driver::Driver;
use chennai::findings::Outcome;
use chennai::model::Summary;
use chennai_gui::app::{app, app_sized};
use chennai_gui::state::{Project, State};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use std::path::Path;

#[cfg(unix)]
#[path = "../../../tui/tests/common/program.rs"]
pub mod program;

pub const SIZE: (f32, f32) = (1200.0, 760.0);

/// A project with no analysis behind it, whose source folder is `root`.
pub fn project(root: &Path) -> Project {
    let mut core = App::new(None, root.display().to_string(), Summary::default(), None);
    // There is no engine to wait for.
    core.non_atom = true;
    let source = Some(root.display().to_string());
    let mut config = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
    config.enabled = false;
    let driver = Driver::new(core, config, source, root.join(".chen/chennai-reports"));
    Project { driver, name: "demo".into(), path: root.to_path_buf() }
}

pub fn start(state: State) -> Runtime<State> {
    let mut rt = app(state).headless_runtime(SIZE, Env::new(true, 1.0));
    settle(&mut rt);
    rt
}

/// A window of another size.
pub fn start_sized(size: (f32, f32)) -> Runtime<State> {
    let mut rt = app_sized(State::default(), size).headless_runtime(size, Env::new(true, 1.0));
    settle(&mut rt);
    rt
}

pub fn rect(rt: &Runtime<State>, key: &str) -> [f32; 4] {
    let found = rt.elements().into_iter().find(|e| e.key.as_deref() == Some(key));
    found.unwrap_or_else(|| panic!("no element {key}")).rect
}

pub fn settle(rt: &mut Runtime<State>) {
    for _ in 0..6 {
        rt.frame(1.0 / 60.0);
    }
}

/// Open `project` in the window, as the end of a start does.
pub fn open(rt: &mut Runtime<State>, project: Project) {
    let handle = rt.state.jobs.handle().expect("a connected app");
    handle.update(move |s, tx| s.opened(project, tx));
    settle(rt);
}

/// Draw frames until `done`, for up to ten seconds.
pub fn wait(rt: &mut Runtime<State>, done: impl Fn(&Runtime<State>) -> bool) {
    for _ in 0..1000 {
        settle(rt);
        if done(rt) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("it did not happen");
}

pub fn has(rt: &Runtime<State>, key: &str) -> bool {
    rt.elements().iter().any(|e| e.key.as_deref() == Some(key))
}

pub fn click(rt: &mut Runtime<State>, key: &str) {
    let e = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("no element {key}"));
    let [x, y, w, h] = e.rect;
    rt.pointer_move(x + w / 2.0, y + h / 2.0);
    rt.pointer_down(x + w / 2.0, y + h / 2.0);
    rt.pointer_up(x + w / 2.0, y + h / 2.0);
    settle(rt);
}

pub fn press(rt: &mut Runtime<State>, key: Key, mods: Mods) {
    rt.key(KeyEvent { key, mods });
    settle(rt);
}

/// The accessibility tree as text.
pub fn tree(rt: &Runtime<State>) -> String {
    rt.accessibility_json().to_string()
}

/// A finding of a made-up scan, whose path goes through `app.go`.
pub fn finding(title: &str, severity: Severity, sink: u32, steps: &[(u32, &str)]) -> Finding {
    let at = |line| Location { file: "app.go".into(), line: Some(line), tag: None };
    let steps: Vec<FlowStep> = steps
        .iter()
        .map(|(line, code)| FlowStep { file: "app.go".into(), line: Some(*line), method: "handler".into(), code: code.to_string() })
        .collect();
    let mut proof = Proof::without_witness(ProofKind::Dataflow, ProofState::Proven, "", "", None);
    let source = steps.first().map_or(at(sink), |s| at(s.line.unwrap_or(1)));
    proof.witness = (!steps.is_empty()).then_some(FlowPath { id: None, steps });
    let mut finding = Finding {
        id: String::new(),
        fingerprint: String::new(),
        title: title.into(),
        severity,
        cwe: Some("CWE-78".into()),
        confidence: Confidence::Confirmed,
        asserted: true,
        source,
        sink: at(sink),
        other_sources: Vec::new(),
        other_sinks: Vec::new(),
        proof,
        sanitizers_checked: Vec::new(),
        grounded_by: None,
        origin: None,
        remediation: Some("Pass the value as an argument, not as part of a command line.".into()),
        review: None,
        reproduction: None,
        rating: None,
        group: None,
        scope: Default::default(),
        code_digest: Some("code".into()),
        triage: None,
    };
    finding.fingerprint = fingerprint(&finding, None);
    finding.id = format!("F-{}", &finding.fingerprint[3..11]);
    finding
}

/// A project of one file with three findings.
pub fn scanned(root: &Path) -> Project {
    let code: Vec<String> = (1..=60)
        .map(|i| match i {
            4 => "\thost := r.URL.Query().Get(\"host\")".to_string(),
            20 => "\texec.Command(\"sh\", \"-c\", \"ping \" + host).Run() // \u{202e}hidden".to_string(),
            _ => format!("\tcall_{i}(x)"),
        })
        .collect();
    std::fs::write(root.join("app.go"), code.join("\n")).unwrap();
    let mut project = project(root);
    let path = [(4, "r.URL.Query().Get(\"host\")"), (20, "exec.Command(\"sh\", \"-c\", cmd)")];
    let findings = vec![
        finding("Untrusted input reaches a shell command", Severity::High, 20, &path),
        finding("Untrusted input reaches a redirect", Severity::Medium, 30, &[]),
        finding("Untrusted input reaches code that is run", Severity::Low, 40, &[(5, "name := r.FormValue(\"n\")"), (40, "eval(name)")]),
    ];
    let app = &mut project.driver.app;
    app.findings.set_root(root.to_path_buf());
    app.findings.analyzer = "golem".into();
    app.finish_scan(Ok(Outcome { findings, left_out: vec!["Generated code was not looked at.".into()], complete: true }));
    project
}

pub fn text(rt: &mut Runtime<State>, typed: &str) {
    for c in typed.chars() {
        press(rt, Key::Text(c.to_string()), Mods::default());
    }
}

/// A chord with the command key of this system.
pub fn command(rt: &mut Runtime<State>, c: char) {
    let mut mods = Mods::default();
    if cfg!(target_os = "macos") {
        mods.cmd = true;
    } else {
        mods.ctrl = true;
    }
    press(rt, Key::Command(c), mods);
}

/// The chord of the section at `number`, from one: the command key with Option on macOS, Alt
/// elsewhere.
pub fn section(rt: &mut Runtime<State>, number: char) {
    let mut mods = Mods { alt: true, ..Mods::default() };
    mods.cmd = cfg!(target_os = "macos");
    press(rt, Key::Command(number), mods);
}
