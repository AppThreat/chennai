use super::code::{MAX_FILE, MAX_LINE, read_code};
use super::*;
use super::markdown_of;
use crate::agent::finding::{Confidence, Location, Origin, Severity};
use crate::agent::record::{Review, Verdict};
use crate::agent::fingerprint::fingerprint;
use crate::agent::proof::{FlowPath, FlowStep, Proof, ProofKind, ProofState};
use crate::agent::provider::AgentEvent;
use crate::app::{AgentEntry, App, BgStatus, Panel};
use crate::model::Summary;
use crate::views::View;
use crate::ui::{render, theme::Theme};
use ratatui::{Terminal, backend::TestBackend};
use std::path::Path;
use std::sync::mpsc;
use std::thread;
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
        origin: None,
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
    // Behind the version of the fingerprint.
    finding.id = format!("F-{}", &finding.fingerprint[3..11]);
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

/// The text with one space where there are several, for what stands in columns.
fn words(text: &str) -> String {
    let lines = text.lines().map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "));
    lines.collect::<Vec<_>>().join("\n")
}

/// The name of the tab that is drawn as the chosen one, of those that a narrow screen has.
pub fn chosen_tab(app: &mut App, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|f| render(f, app, &Theme::dark())).unwrap();
    let buffer = terminal.backend().buffer();
    let raised = Theme::dark().raised;
    let chosen: Vec<String> = app
        .findings
        .tab_areas
        .iter()
        .filter(|(area, _)| buffer[(area.x, area.y)].bg == raised)
        .map(|(area, _)| (area.x..area.right()).map(|x| buffer[(x, area.y)].symbol()).collect())
        .collect();
    assert_eq!(chosen.len(), 1, "one tab is chosen: {chosen:?}");
    chosen[0].trim().to_string()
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
    app.findings.set_grouping(Grouping::Call);
    for (width, height) in [(120, 40), (200, 60)] {
        let text = screen(&mut app, width, height);
        shows(&text, &["Findings 3", "not reviewed", "path found", "app.go:20  exec(cmd)", "2 sources", "\u{258c}\u{25c6}20     call_20(x);"]);
        shows(&words(&text), &[
            "HIGH \u{2192} a shell command 2 sources CWE-78 :20",
            "source app.go:4 handler",
            "sink app.go:20 handler",
        ]);
        assert!(!text.to_lowercase().contains("vulnerab"), "{text}");
        // Both findings at line 20 are under one heading, although another one is between them.
        assert_eq!(text.matches("app.go:20  exec(cmd)").count(), 1, "{text}");
    }
    // A narrow screen has the list and one tab, which is the code until another is chosen.
    let text = screen(&mut app, 80, 24);
    shows(&text, &["app.go:20  exec(cmd)", "Path 2/3 ", "In words", "\u{258c}\u{25c6}20     call_20(x);"]);
    assert_eq!(chosen_tab(&mut app, 80, 24), "Code");
    assert!(!words(&text).contains("source app.go:4 handler"), "{text}");
    app.next_pane();
    assert_eq!(chosen_tab(&mut app, 80, 24), "Path 2/3");
    shows(&words(&screen(&mut app, 80, 24)), &["source app.go:4 handler", "sink app.go:20 handler"]);
    app.previous_pane();
    assert_eq!(app.findings.tab(), Pane::Path, "the tab stays when the keys go back to the list");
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
    shows(&screen(&mut app, 100, 40), &["Path 1/3", "\u{258c}\u{25cf} 4     call_4(x);"]);
    app.move_step(true);
    app.move_step(true);
    shows(&screen(&mut app, 100, 40), &["also from app.go:33", "\u{258c}\u{25cf}33     call_33(x);"]);
    app.next_pane();
    app.scroll_code(-500);
    shows(&screen(&mut app, 100, 40), &["  1     call_1(x);"]);
    // The position does not run away beyond the end of the file.
    app.scroll_code(1);
    assert!(!screen(&mut app, 100, 40).contains(" 1     call_1(x);"));
    app.previous_pane();
    app.previous_pane();
    app.findings_list().unwrap().0.down(3);
    app.findings_list().unwrap().0.down(3);
    app.sync_findings();
    let text = screen(&mut app, 100, 40);
    shows(&text, &["\u{258c}\u{25c6}30     call_30(x);", "Path 2/2"]);
}

#[test]
fn long_lines_of_code_scroll_to_the_side_and_keep_their_indentation() {
    let dir = tempfile::tempdir().unwrap();
    let line = format!("    start();{}end_of_line();", "x".repeat(150));
    std::fs::write(dir.path().join("a.go"), format!("func f() {{\n{line}\n}}\n")).unwrap();
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    let one = finding("Untrusted input reaches SQL", ("a.go", 2), Severity::High, &[("a.go", 2, "start()")]);
    app.open_findings(dir.path(), vec![one]);
    for (width, height) in [(80, 24), (120, 40), (200, 60)] {
        app.findings.pane = Pane::List;
        app.findings.code_column = 0;
        let text = screen(&mut app, width, height);
        shows(&text, &["\u{258c} 2     start();"]);
        assert!(!text.contains("end_of_line"), "{text}");
        app.next_pane();
        app.next_pane();
        assert_eq!(app.findings.pane, Pane::Code);
        (0..40).for_each(|_| app.next_pane());
        shows(&screen(&mut app, width, height), &["end_of_line();"]);
        // The drawing keeps the column within the longest line, so one key already goes back.
        let column = app.findings.code_column;
        assert!(column > 0 && column < line.len());
        app.previous_pane();
        assert!(app.findings.code_column < column && app.findings.pane == Pane::Code);
        (0..40).for_each(|_| app.previous_pane());
        assert_eq!(app.findings.pane, Pane::List);
    }
}

#[test]
fn drawing_reads_no_file() {
    let (dir, mut app) = app_with(three(), &[], true);
    std::fs::write(dir.path().join("app.go"), "changed").unwrap();
    for (width, height) in [(80, 24), (120, 40), (200, 60)] {
        shows(&screen(&mut app, width, height), &["call_20(x);"]);
    }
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
    app.findings.set_grouping(Grouping::Call);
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
    shows(&text, &["Findings 2", "not reviewed", "Missing Canary Prot", "Path 1/1", "place "]);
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
    app.chat.active = true;
    app.chat.transcript.push(AgentEntry::Text("An answer".into()));
    app.poll_findings(None, dir.path());
    assert!(!app.showing_findings());
    app.show_findings();
    assert!(app.status.contains("still running"));
    let (tx, rx) = mpsc::channel();
    app.chat.rx = Some(rx);
    tx.send(AgentEvent::Done).ok();
    app.drain_agent_events();
    app.chat.active = false;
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
    app.on_click(app.findings.path_area.unwrap().x + 2, y);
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
    let engine = std::sync::Arc::new(std::sync::Mutex::new(slow_engine()));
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

#[test]
fn the_mouse_changes_tabs_on_a_narrow_screen() {
    let (_dir, mut app) = app_with(three(), &[], true);
    screen(&mut app, 80, 24);
    for wanted in [Pane::Path, Pane::Explained, Pane::Code] {
        let tab = app.findings.tab_areas.iter().find(|(_, p)| *p == wanted).unwrap().0;
        app.on_click(tab.x + 1, tab.y);
        assert_eq!(app.findings.pane, wanted);
        screen(&mut app, 80, 24);
    }
}

/// Findings in two files, of two severities and two kinds.
fn mixed() -> Vec<Finding> {
    let mut sql = finding("Untrusted input reaches SQL", ("db.go", 5), Severity::Critical, &[("app.go", 4, "id")]);
    sql.cwe = Some("CWE-89".into());
    let mut found = three();
    found.push(sql);
    found
}

fn titles(app: &App) -> Vec<&str> {
    let all = &app.findings.all;
    app.findings.visible.iter().map(|i| all[*i].title.trim_start_matches("Untrusted input reaches ")).collect()
}

#[test]
fn the_filter_lists_the_findings_that_have_all_words() {
    let (_dir, mut app) = app_with(mixed(), &["A note."], true);
    for (filter, found) in [
        ("sql", vec!["SQL"]),
        ("CRIT cwe-89", vec!["SQL"]),
        ("db.go", vec!["SQL"]),
        ("handler exec shell", vec!["a shell command"]),
        ("redirect", vec!["a redirect"]),
        ("sql redirect", vec![]),
    ] {
        app.findings.set_filter(filter);
        assert_eq!(titles(&app), found, "{filter}");
        assert_eq!(app.findings.entries(), found.len(), "what was left out is not a match");
    }
    for (width, height) in [(80, 24), (120, 40), (200, 60)] {
        let text = screen(&mut app, width, height);
        shows(&text, &["Findings 0 / 4", "/sql redirect", "No finding of 4 matches", "No finding is chosen"]);
    }
    app.findings.set_filter("sql");
    let text = screen(&mut app, 120, 40);
    shows(&text, &["Findings 1 / 4", "/sql", "db.go", "Path 1/"]);
    shows(&words(&text), &["CWE-89 :5"]);
}

#[test]
fn the_choice_stays_on_its_finding_through_filter_and_grouping() {
    let (_dir, mut app) = app_with(mixed(), &[], true);
    app.findings_list().unwrap().0.select(2, 4);
    app.sync_findings();
    let id = app.selected_finding().unwrap().id.clone();
    for grouping in [Grouping::Call, Grouping::Cwe, Grouping::Severity, Grouping::File] {
        app.cycle_grouping();
        assert_eq!(app.findings.grouping, grouping);
        assert_eq!(app.selected_finding().unwrap().id, id);
    }
    // A filter that hides it chooses another, and the choice comes back with the finding.
    app.findings.set_filter("sql");
    assert_ne!(app.selected_finding().unwrap().id, id);
    app.findings.set_filter("");
    assert_eq!(app.selected_finding().unwrap().id, id);
    // A choice by hand counts from then on.
    app.findings.set_filter("cwe-78");
    let list = app.findings_list().unwrap().0;
    if list.selected == 0 { list.down(3) } else { list.home() }
    app.sync_findings();
    let other = app.selected_finding().unwrap().id.clone();
    assert_ne!(other, id);
    app.findings.set_filter("");
    assert_eq!(app.selected_finding().unwrap().id, other);
}

#[test]
fn every_grouping_has_its_headings_at_every_size() {
    let (_dir, mut app) = app_with(mixed(), &[], true);
    let groupings = [
        (Grouping::File, vec!["SQL", "a shell command", "code that is run", "a redirect"], "app.go"),
        (Grouping::Cwe, vec!["a shell command", "code that is run", "a redirect", "SQL"], "CWE-78  Untrusted"),
        (Grouping::Severity, vec!["SQL", "a shell command", "a redirect", "code that is run"], "CRITICAL 1"),
        (Grouping::Call, vec!["a shell command", "code that is run", "a redirect", "SQL"], "db.go:5  id"),
    ];
    for (grouping, order, heading) in groupings {
        app.findings.set_grouping(grouping);
        let mut found = titles(&app);
        if grouping == Grouping::File {
            found.sort();
            let mut order = order.clone();
            order.sort();
            assert_eq!(found, order);
        } else {
            assert_eq!(found, order, "{grouping:?}");
        }
        for (width, height) in [(80, 40), (120, 40), (200, 60)] {
            let text = screen(&mut app, width, height);
            // The count of a heading stands at the right of the list.
            let text = if grouping == Grouping::Severity { words(&text) } else { text };
            shows(&text, &[heading]);
        }
    }
}

#[test]
fn an_editor_is_given_the_line_in_its_own_way() {
    use super::editor::command;
    let file = Path::new("/p/a.go");
    let of = |editor: &str, line| {
        // Only a single word, or the one path with spaces, names a program.
        let find = |w: &str| (!w.contains(' ') || w == "/opt/My Editor/vim").then(|| w.into());
        let made = command(editor, file, line, find).unwrap();
        let args: Vec<String> = made.args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
        (args.join(" "), made.in_terminal)
    };
    for editor in ["vi", "vim", "nvim", "nano", "emacs", "micro", "hx", "/usr/bin/vim"] {
        assert_eq!(of(editor, Some(7)), ("+7 /p/a.go".into(), true), "{editor}");
    }
    assert_eq!(of("emacs -nw", Some(7)), ("-nw +7 /p/a.go".into(), true));
    assert_eq!(of("code --wait", Some(7)), ("--wait -g /p/a.go:7".into(), false));
    assert_eq!(of("subl", Some(7)), ("/p/a.go:7".into(), false));
    assert_eq!(of("idea", Some(7)), ("--line 7 /p/a.go".into(), false));
    assert_eq!(of("ed", Some(7)), ("/p/a.go".into(), true));
    assert_eq!(of("vim", None), ("/p/a.go".into(), true));
    // No shell reads the value, so what a shell would do is part of a word.
    assert_eq!(of("vim ;rm $(x)", None).0, ";rm $(x) /p/a.go");
    assert_eq!(of("/opt/My Editor/vim", Some(7)), ("+7 /p/a.go".into(), true));
    assert_eq!(of("\"/opt/My Editor/vim\" -c 'set nu'", Some(7)), ("-c set nu +7 /p/a.go".into(), true));
    assert!(command("vim 'x", file, None, |w| (w == "vim").then(|| w.into())).unwrap_err().contains("not closed"));
    assert!(command("", file, None, |w| Some(w.into())).is_err());
    assert!(command("gone", file, None, |_| None).unwrap_err().contains("was not found"));
}

#[test]
fn only_a_file_of_the_project_is_opened_in_the_editor() {
    let steps = [("../outside.txt", 1, "x")];
    let one = finding("Untrusted input", ("../outside.txt", 1), Severity::High, &steps);
    let (_dir, mut app) = app_with(vec![one], &[], true);
    app.open_in_editor();
    assert!(app.editor_request.is_none());
    assert!(app.status.contains("not in the project folder"), "{}", app.status);
}

#[test]
fn several_findings_are_decided_together_and_taken_back_in_one_step() {
    let findings: Vec<Finding> = [10, 20, 30]
        .into_iter()
        .map(|line| {
            let mut f = finding("Untrusted input reaches a shell command", ("app.go", line), Severity::High, &[]);
            // A scan names each finding and its code, which a decision needs.
            f.fingerprint = format!("v1:{line:032}");
            f.id = format!("F-{line:016}");
            f.code_digest = Some("code".into());
            f
        })
        .collect();
    let (_dir, mut app) = app_with(findings, &[], true);
    let ids = [app.findings.all[0].id.clone(), app.findings.all[2].id.clone()];
    app.decide_findings(&ids, Choice::Dismiss("  ".into()));
    assert!(app.status.contains("a reason is needed"));
    let writes = || crate::agent::triage::WRITES.with(std::cell::Cell::get);
    let before = writes();
    app.decide_findings(&ids, Choice::Dismiss("test fixtures".into()));
    assert_eq!(writes() - before, 1, "one decision about several writes the file once");
    assert_eq!(app.findings.open_count(), 1, "{}", app.status);
    assert_eq!(app.findings.undo_steps(), 2);
    assert!(!set_aside(app.findings.selected().unwrap()));
    app.undo_decision();
    assert_eq!(writes() - before, 2, "and so does taking it back");
    assert_eq!(app.findings.open_count(), 3);
    assert_eq!(app.findings.undo_steps(), 0);
    assert_eq!(app.status, "undone: 2 findings");
}

#[test]
fn decisions_before_the_one_that_cannot_be_recorded_are_kept() {
    let findings: Vec<Finding> = [10, 20, 30]
        .into_iter()
        .map(|line| {
            let mut f = finding("Untrusted input reaches a shell command", ("app.go", line), Severity::High, &[]);
            f.fingerprint = format!("v1:{line:032}");
            f.id = format!("F-{line:016}");
            // Without a digest of its code a finding cannot be decided about.
            f.code_digest = (line != 20).then(|| "code".into());
            f
        })
        .collect();
    let (dir, mut app) = app_with(findings, &[], true);
    let ids: Vec<String> = app.findings.all.iter().map(|f| f.id.clone()).collect();
    app.decide_findings(&ids, Choice::Accept);
    assert!(app.status.starts_with("1 of 3 recorded: "), "{}", app.status);
    assert_eq!(app.findings.undo_steps(), 1);
    let kept = crate::agent::triage::Decisions::load(&dir.path().canonicalize().unwrap()).unwrap();
    let mut again = app.findings.all.clone();
    again.iter_mut().for_each(|f| f.triage = None);
    kept.show_in(&mut again);
    assert_eq!(again.iter().filter(|f| f.triage.is_some()).count(), 1);
}

#[test]
fn the_list_can_show_only_some_severities() {
    let (_dir, mut app) = app_with(three(), &["a file was left out"], false);
    let wanted = app.findings.all[0].severity.clone();
    let count = app.findings.all.iter().filter(|f| f.severity == wanted).count();
    app.findings.set_severities(vec![wanted]);
    assert_eq!(app.findings.visible.len(), count);
    assert!(!app.findings.has_notes());
    app.findings.set_severities(Vec::new());
    assert_eq!(app.findings.visible.len(), 3);
}

#[test]
fn a_finding_as_markdown_keeps_the_code_in_its_block_and_hides_nothing() {
    let steps = [("a.go", 1, "x := r.FormValue(\"q\") ~~~~~~ \u{202e}[x](http://e)")];
    let text = markdown_of(&finding("Input <b> reaches *exec*", ("a.go", 2), Severity::High, &steps));
    assert!(text.starts_with("### Input \\<b\\> reaches \\*exec\\*\n"), "{text}");
    assert!(text.contains("a.go:1  x := r.FormValue(\"q\") ~~~~~~ U+202E[x](http://e)"), "{text}");
    assert_eq!(text.lines().filter(|l| l.starts_with("~~~~~~")).count(), 2);
}

#[test]
fn a_title_for_a_list_begins_with_a_capital_and_has_no_arrow() {
    assert_eq!(plain_title("Untrusted input reaches the text of an SQL statement"), "The text of an SQL statement");
    assert_eq!(plain_title("a password is hashed"), "A password is hashed");
    assert_eq!(plain_title(""), "");
}

#[test]
fn what_was_chosen_and_typed_stays_when_the_code_is_analyzed_again() {
    let found = || {
        vec![
            finding("first", ("app.go", 5), Severity::High, &[("app.go", 2, "a")]),
            finding("second", ("app.go", 9), Severity::High, &[("app.go", 3, "b")]),
        ]
    };
    let (_dir, mut app) = app_with(found(), &[], true);
    app.findings.list.selected = 1;
    app.findings.sync();
    let chosen = app.findings.selected().unwrap().id.clone();
    app.findings.filter = "s".into();
    app.findings.asking = Some("because".into());
    app.findings.refreshing = true;
    app.finish_scan(Ok(Outcome { findings: found(), complete: true, ..Default::default() }));
    assert_eq!(app.findings.selected().unwrap().id, chosen);
    assert_eq!((app.findings.filter.as_str(), app.findings.asking.as_deref()), ("s", Some("because")));

    // A reason is not recorded for another finding than the one it was typed for.
    app.findings.refreshing = true;
    app.finish_scan(Ok(Outcome { findings: found()[..1].to_vec(), complete: true, ..Default::default() }));
    assert_eq!(app.findings.asking, None);
}

#[test]
fn one_flow_under_two_fingerprints_is_listed_once() {
    let mut rules = finding("Command injection", ("app.go", 3), Severity::High, &[("app.go", 1, "a()")]);
    rules.grounded_by = Some("the rule x of chennai scan".into());
    let mut agents = finding("Input reaches a command", ("app.go", 3), Severity::Low, &[("app.go", 1, "a()")]);
    agents.fingerprint = "v1:other".into();
    agents.origin = Some(Origin::Agent);
    agents.apply_review(Review { verdict: Verdict::Upheld, ground: None, reason: "r".into(), citations: Vec::new(), check: None });

    let mut all = vec![rules.clone()];
    assert_eq!(merge_into(&mut all, std::slice::from_ref(&agents)), (0, 1));
    assert_eq!((all.len(), all[0].title.as_str()), (1, "Command injection"));
    assert!(all[0].reviewed());

    // And the rules' own record takes the place of an agent's that was there first.
    let mut all = vec![agents];
    merge_into(&mut all, std::slice::from_ref(&rules));
    assert_eq!((all.len(), &all[0].fingerprint), (1, &rules.fingerprint));
    assert!(all[0].reviewed());
}

#[test]
fn nothing_is_complete_while_the_whole_project_is_still_to_be_looked_at() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.analysis.spec = Some(crate::analysis::current::Spec::of(dir.path(), None, None, Some("go"), None, None));
    app.finish_scan(Ok(Outcome { complete: true, ..Default::default() }));
    assert!(app.is_looking_at_more());
    assert_eq!(app.findings.looking.as_deref(), Some("the rest of the project"));
    assert!(!app.findings.complete);
    assert!(app.status.starts_with("no findings yet"), "{}", app.status);
    let text = screen(&mut app, 100, 20);
    assert!(text.contains("none yet, looking at") && !text.contains("none reported"), "{text}");

    // There is nothing more to look at after all, so the first answer stands.
    app.analysis.spec.as_mut().unwrap().language = Some("binary".into());
    app.poll_findings(dir.path().to_str(), dir.path());
    assert!(!app.is_looking_at_more());
    assert!(app.findings.looking.is_none() && app.findings.complete);
}
