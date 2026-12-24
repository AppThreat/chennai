use super::*;
use crate::agent::finding::Confidence;
use crate::agent::fingerprint::fingerprint;
use crate::agent::proof::{FlowPath, FlowStep, Proof, ProofKind, ProofState};
use crate::agent::provider::AgentEvent;
use crate::app::AgentEntry;
use crate::model::Summary;
use crate::ui::{render, theme::Theme};
use ratatui::{Terminal, backend::TestBackend};
use std::time::{Duration, Instant};

pub fn finding(title: &str, sink: (&str, u32), severity: Severity, steps: &[(&str, u32, &str)]) -> Finding {
    let at = |file: &str, line| Location { file: file.into(), line: Some(line), tag: None };
    let steps: Vec<FlowStep> = steps
        .iter()
        .map(|(file, line, code)| FlowStep {
            file: file.to_string(),
            line: Some(*line),
            method: "handler".into(),
            code: code.to_string(),
        })
        .collect();
    let mut proof = Proof::without_witness(ProofKind::Dataflow, ProofState::Proven, "", "", None);
    let source = steps.first().map_or(at(sink.0, 1), |s| at(&s.file, s.line.unwrap()));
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
        sink: at(sink.0, sink.1),
        other_sources: Vec::new(),
        other_sinks: Vec::new(),
        proof,
        sanitizers_checked: Vec::new(),
        grounded_by: None,
        remediation: None,
        review: None,
        reproduction: None,
        rating: None,
        group: None,
        scope: Default::default(),
        code_digest: None,
        triage: None,
    };
    finding.fingerprint = fingerprint(&finding, None);
    finding.id = format!("F-{}", &finding.fingerprint[..4]);
    finding
}

impl App {
    /// Show `findings` as the result of a scan of `root`.
    pub fn open_findings(&mut self, root: &Path, findings: Vec<Finding>) {
        self.findings.root = Some(root.to_path_buf());
        self.finish_scan(Ok(Outcome { findings, complete: true, ..Default::default() }));
    }
}

/// A project with a file of 40 lines, and an app that shows `findings` in it.
fn app_with(findings: Vec<Finding>, left_out: &[&str], complete: bool) -> (tempfile::TempDir, App) {
    let dir = tempfile::tempdir().unwrap();
    let code: Vec<String> = (1..=40).map(|i| format!("\tcall_{i}(x);")).collect();
    std::fs::write(dir.path().join("app.go"), code.join("\n")).unwrap();
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    app.findings.root = Some(dir.path().to_path_buf());
    app.findings.analyzer = "golem".into();
    app.finish_scan(Ok(Outcome {
        findings,
        left_out: left_out.iter().map(|s| s.to_string()).collect(),
        complete,
    }));
    (dir, app)
}

pub fn screen(app: &mut App, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|f| render(f, app, &Theme::dark())).unwrap();
    let cells = terminal.backend().buffer().content();
    let line = |row: &[ratatui::buffer::Cell]| row.iter().map(|c| c.symbol()).collect::<String>();
    cells.chunks(width as usize).map(line).collect::<Vec<_>>().join("\n")
}

#[track_caller]
fn shows(text: &str, expected: &[&str]) {
    for part in expected {
        assert!(text.contains(part), "no {part:?} in\n{text}");
    }
}

fn three() -> Vec<Finding> {
    let path = [("app.go", 4, "query(\"host\")"), ("app.go", 20, "exec(cmd)")];
    let mut first = finding("Untrusted input reaches a shell command", ("app.go", 20), Severity::High, &path);
    first.other_sources = vec![Location { file: "app.go".into(), line: Some(33), tag: None }];
    vec![
        first,
        finding("Untrusted input reaches a redirect", ("app.go", 30), Severity::Medium, &[]),
        finding("Untrusted input reaches code that is run", ("app.go", 20), Severity::Low, &path),
    ]
}

#[test]
fn findings_are_grouped_by_call_with_the_path_and_the_code() {
    let (_dir, mut app) = app_with(three(), &[], true);
    assert_eq!(app.focus, Panel::Output, "nothing was pressed, so the result has the focus");
    for (width, height) in [(80, 24), (100, 40), (200, 50)] {
        let text = screen(&mut app, width, height);
        shows(&text, &[
            "Findings (3): path found, not reviewed",
            "app.go:20  exec(cmd)",
            "HIGH     CWE-78",
            "2 sources",
            "source app.go:4 handler",
            "sink app.go:20 handler",
            ">20 call_20(x);",
        ]);
        assert!(!text.to_lowercase().contains("vulnerab"), "{text}");
        // Both findings at line 20 are under one heading, although another one is between them.
        assert_eq!(text.matches("app.go:20  exec(cmd)").count(), 1, "{text}");
    }
    let titles: Vec<&str> = app.findings.all.iter().map(|f| &f.title[24..]).collect();
    assert_eq!(titles, ["a shell command", "code that is run", "a redirect"]);
    assert_eq!(app.selected_finding().unwrap().sink.line, Some(20));
}

#[test]
fn the_code_follows_the_chosen_step() {
    let (_dir, mut app) = app_with(three(), &[], true);
    app.next_pane();
    assert_eq!(app.findings.pane, Pane::Path);
    app.move_step(false);
    shows(&screen(&mut app, 100, 40), &["Path (1/3)", "> 4 call_4(x);"]);
    app.move_step(true);
    app.move_step(true);
    shows(&screen(&mut app, 100, 40), &["also from app.go:33", ">33 call_33(x);"]);
    app.next_pane();
    app.scroll_code(-500);
    shows(&screen(&mut app, 100, 40), &["  1 call_1(x);"]);
    // The position does not run away beyond the end of the file.
    app.scroll_code(1);
    assert!(!screen(&mut app, 100, 40).contains(" 1 call_1(x);"));
    app.previous_pane();
    app.previous_pane();
    app.findings_list().unwrap().0.down(3);
    app.findings_list().unwrap().0.down(3);
    let text = screen(&mut app, 100, 40);
    shows(&text, &[">30 call_30(x);", "Path (2/2)"]);
}

#[test]
fn what_was_left_out_is_an_entry_of_the_list() {
    let (_dir, mut app) = app_with(three(), &["Two files could not be parsed."], false);
    shows(&screen(&mut app, 80, 24), &["scan not complete"]);
    assert_eq!(app.findings.entries(), 4);
    app.findings_list().unwrap().0.end(4);
    assert!(app.selected_finding().is_none());
    shows(&screen(&mut app, 80, 24), &["What was left out (1), and the scan is not complete", "- Two files could not be parsed."]);
}

#[test]
fn no_findings_do_not_look_like_a_safe_project() {
    let (_dir, mut app) = app_with(vec![], &["The rule sql did not report 1 call."], true);
    shows(&screen(&mut app, 100, 40), &[
        "none reported",
        "does not show that the code is safe",
        "All paths that golem lists were read",
        "- The rule sql did not report 1 call.",
        "a shell command",
    ]);
    let (_dir, mut app) = app_with(vec![], &[], false);
    shows(&screen(&mut app, 80, 24), &["the scan is not complete", "The scan is not complete: some of the code"]);
    app.finish_scan(Err("there is no analysis".into()));
    shows(&screen(&mut app, 80, 24), &["The rules were not applied: there is no analysis. So nothing is known"]);
    // The keys scroll the text when it does not fit.
    app.findings.left_out = (0..60).map(|i| format!("Note {i}.")).collect();
    app.scroll_code(1000);
    let end = screen(&mut app, 80, 24);
    shows(&end, &["Ctrl+P", "- Note 59."]);
}

#[test]
fn a_file_outside_the_project_is_not_read() {
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), "TOP SECRET").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let absolute = outside.path().join("secret.txt").to_string_lossy().into_owned();
    let relative = format!("../{}/secret.txt", outside.path().file_name().unwrap().to_string_lossy());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&absolute, dir.path().join("link.txt")).unwrap();
        assert!(read_code(dir.path(), "link.txt").unwrap_err().contains("outside the project"));
    }
    for file in [&absolute, &relative] {
        let why = read_code(dir.path(), file).unwrap_err();
        assert!(why.contains("outside the project"), "{file}: {why}");
    }
    let steps = [(absolute.as_str(), 1, "x")];
    let (_dir, mut app) = app_with(vec![finding("Untrusted input", (&absolute, 1), Severity::High, &steps)], &[], true);
    let text = screen(&mut app, 100, 40);
    assert!(!text.contains("TOP SECRET"));
    shows(&text, &["The file is outside the project folder"]);
}

#[test]
fn large_and_missing_files_are_explained() {
    let dir = tempfile::tempdir().unwrap();
    let file = std::fs::File::create(dir.path().join("large.js")).unwrap();
    file.set_len(MAX_FILE + 1).unwrap();
    assert!(read_code(dir.path(), "large.js").unwrap_err().contains("larger than 2 MiB"));
    assert!(read_code(dir.path(), "gone.js").unwrap_err().contains("not in the project"));
    assert!(read_code(dir.path(), "").unwrap_err().contains("names no file"));
    assert!(read_code(dir.path(), ".").unwrap_err().contains("not a file"));
    std::fs::write(dir.path().join("min.js"), "x".repeat(100_000)).unwrap();
    assert_eq!(read_code(dir.path(), "min.js").unwrap()[0].chars().count(), MAX_LINE);
}

#[test]
fn control_characters_of_the_project_are_not_drawn() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.py"), "x = 1\r\n\x1b]0;owned\x07print()\u{202e}evil\r\n").unwrap();
    assert_eq!(read_code(dir.path(), "a.py").unwrap(), ["x = 1", "]0;ownedprint()U+202Eevil", ""]);
    let steps = [("app.go", 3, "a\u{1b}[2J\nb")];
    let mut bad = finding("Title\u{1b}[31m", ("app.go", 3), Severity::High, &steps);
    bad.sink.file = "app\u{1b}.go".into();
    let (_dir, mut app) = app_with(vec![bad], &["left\u{1b}[0m out"], true);
    let text = screen(&mut app, 120, 40);
    assert!(!text.chars().any(|c| c.is_control() && c != '\n'), "{text:?}");
    shows(&text, &["Title[31m", "app.go:3  a[2J b"]);
}

/// Wait for the background scan of an app that polls it.
#[track_caller]
fn wait(app: &mut App, root: &Path, done: impl Fn(&App) -> bool) {
    let start = Instant::now();
    while !done(app) {
        assert!(start.elapsed() < Duration::from_secs(20), "nothing came: {:?}", app.findings.progress);
        app.poll_findings(root.to_str(), root);
        app.poll_result();
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_scan_runs_in_the_background_once_a_report_is_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    app.focus = Panel::Repl;
    app.backend = Some(Box::new(crate::views::tests::golem()));
    app.poll_findings(dir.path().to_str(), dir.path());
    assert!(app.scan_is_running());
    // The interface can be used meanwhile, and a view that is open stays open.
    app.show_view(View::Endpoints);
    let shown = app.output.as_ref().unwrap().title.clone();
    wait(&mut app, dir.path(), |app| app.findings.progress == Progress::Done);
    assert_eq!(app.output.as_ref().unwrap().title, shown);
    assert!(!app.showing_findings());
    app.show_findings();
    assert!(app.showing_findings());
    assert_eq!(app.source_root.as_deref(), dir.path().to_str());
}

#[test]
fn whoever_has_pressed_a_key_keeps_the_focus() {
    let (_dir, mut app) = app_with(vec![], &[], true);
    app.focus = Panel::Repl;
    app.touched = true;
    app.finish_scan(Ok(Outcome { findings: three(), ..Default::default() }));
    assert_eq!(app.focus, Panel::Repl);
    assert!(app.showing_findings());
}

#[test]
fn a_binary_opens_with_what_blint_reports() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    app.backend = Some(Box::new(crate::views::tests::binary()));
    wait(&mut app, dir.path(), |app| app.findings.progress == Progress::Done);
    let text = screen(&mut app, 160, 40);
    shows(&text, &["): not reviewed", "Missing Canary Prot", "Path (1/1)", "place "]);
    assert!(!text.contains("path found") && !text.contains("1 source"), "{text}");

    // Without a weakness, the view shows what else blint reports.
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    let mut quiet = crate::views::tests::binary();
    quiet.reports.findings = None;
    app.backend = Some(Box::new(quiet));
    wait(&mut app, dir.path(), |app| app.findings.progress == Progress::Done);
    shows(&screen(&mut app, 160, 40), &["Reported by the analyzer", "the rules have no findings"]);
    app.show_findings();
    shows(&screen(&mut app, 100, 40), &["blint does not follow values through a binary"]);
}

#[test]
fn a_failed_analysis_is_explained_on_the_first_screen() {
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    app.bg_progress.lock().unwrap().push(crate::app::BgTaskInfo {
        name: "golem".into(),
        status: BgStatus::Failed("no go.mod.".into()),
    });
    app.poll_findings(None, Path::new("."));
    assert!(!screen(&mut app, 80, 24).contains("The other views"), "there is no other view");
    shows(&screen(&mut app, 80, 24), &["golem failed: no go.mod. `chennai scan`", "So nothing is known"]);
}

#[test]
fn the_answer_of_the_agent_and_the_findings_can_both_be_seen() {
    let (dir, mut app) = app_with(three(), &[], true);
    app.agent_active = true;
    app.agent_transcript.push(AgentEntry::Text("An answer".into()));
    app.poll_findings(None, dir.path());
    assert!(!app.showing_findings());
    app.show_findings();
    assert!(app.status.contains("still running"));
    let (tx, rx) = mpsc::channel();
    app.agent_rx = Some(rx);
    tx.send(AgentEvent::Done).ok();
    app.drain_agent_events();
    app.agent_active = false;
    shows(&screen(&mut app, 100, 40), &["An answer"]);
    app.show_findings();
    assert!(app.showing_findings());
}

#[test]
fn the_mouse_chooses_findings_and_steps() {
    let (_dir, mut app) = app_with(three(), &["A note."], true);
    screen(&mut app, 100, 40);
    let row_of = |rows: &[(u16, usize)], i| rows.iter().rfind(|(_, x)| *x == i).unwrap().0;
    let y = row_of(&app.findings.list_rows, 2);
    app.on_click(5, y);
    assert_eq!(app.findings.list.selected, 2);
    screen(&mut app, 100, 40);
    let y = row_of(&app.findings.path_rows, 0);
    app.on_click(5, y);
    assert_eq!((app.findings.pane, app.findings.places.selected), (Pane::Path, 0));
    let code = app.findings.code_area.unwrap();
    app.scroll_at(code.x + 2, code.y + 2, true);
    assert_eq!(app.findings.code_offset, 3);
}

/// An engine that answers after a while, as a busy one does.
#[cfg(unix)]
fn slow_engine() -> crate::engine::Engine {
    let mut command = crate::shared::run::Launch::new(crate::shared::run::Tool::Engine, std::path::Path::new("sh"));
    command.arg("-c").arg(
        r#"while read -r line; do sleep 0.3; id=$(printf '%s' "$line" | sed 's/.*"id":\([0-9]*\).*/\1/'); printf '{"id":%s,"ok":true,"data":{"title":"Calls","columns":["Name"],"rows":[[{"v":"f"}]],"total":1,"flows":[]}}\n' "$id"; done"#,
    );
    crate::engine::Engine::start(command).unwrap()
}

#[cfg(unix)]
#[test]
fn a_query_waits_for_the_scan_without_stopping_the_interface() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Arc::new(std::sync::Mutex::new(slow_engine()));
    let mut app = App::new(Some(engine), "x".into(), Summary::default(), None);
    app.poll_findings(dir.path().to_str(), dir.path());
    assert!(app.engine_is_busy());
    let start = Instant::now();
    app.execute("atom.call");
    app.request_completions();
    assert!(start.elapsed() < Duration::from_millis(250), "the interface waited for the engine");
    assert!(app.status.contains("no completions") && app.output.is_none());
    wait(&mut app, dir.path(), |app| app.output.is_some());
    assert_eq!(app.output.as_ref().unwrap().title, "Calls");
    assert!(app.repl.entries[0].ok);
    assert_eq!(app.repl.entries[0].status, "Calls: showing 1 of 1 row(s)");
    // A request can be given up, and its answer does not come later.
    app.execute("atom.method");
    app.cancel_flow();
    assert_eq!(app.repl.entries[1].status, "cancelled");
    assert!(app.result_rx.is_none() && app.pending.is_none());
}
