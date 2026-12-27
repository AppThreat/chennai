//! Measures the terminal interface on made-up data: how long a key takes to reach the frame, how
//! many bytes the frame writes and how much memory the process holds. It takes about a minute:
//!
//! `cargo test --release --lib bench:: -- --ignored --nocapture --test-threads=1`
//!
//! Memory is the resident size of the test process, so run one test by name for a clean figure.

use crate::agent::finding::Severity;
use crate::agent::provider::AgentEvent;
use crate::app::{AgentEntry, App, FlowPane, Outcome, Panel};
use crate::findings::tests::finding;
use crate::keys;
use crate::model::{Cell, Flow, FlowSet, FlowStep, NodeDetail, Prop, ResultTable, Summary};
use crate::ui::{self, theme::Theme};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::Rect;
use ratatui::{Terminal, TerminalOptions, Viewport};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Counts what would go to the terminal.
struct Count(Arc<AtomicUsize>);

impl Write for Count {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.fetch_add(bytes.len(), Ordering::Relaxed);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Screen {
    terminal: Terminal<CrosstermBackend<Count>>,
    written: Arc<AtomicUsize>,
    theme: Theme,
}

impl Screen {
    fn new() -> Self {
        let written = Arc::new(AtomicUsize::new(0));
        let options = TerminalOptions { viewport: Viewport::Fixed(Rect::new(0, 0, 160, 45)) };
        let backend = CrosstermBackend::new(Count(written.clone()));
        Screen { terminal: Terminal::with_options(backend, options).unwrap(), written, theme: Theme::dark() }
    }

    fn draw(&mut self, app: &mut App) {
        let theme = &self.theme;
        self.terminal.draw(|f| ui::render(f, app, theme)).unwrap();
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// The resident memory of this process, in MB.
fn resident() -> u64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok();
    out.and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok()).unwrap_or(0) / 1024
}

fn once<T>(name: &str, work: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = work();
    println!("  {name:<44} {:>9.2} ms", ms(start.elapsed()));
    out
}

/// Do `step` and draw, at most `times` times or for three seconds, and report how long it took.
fn frames(name: &str, app: &mut App, screen: &mut Screen, times: usize, mut step: impl FnMut(&mut App, usize)) {
    let mut took = Vec::with_capacity(times);
    let written = screen.written.load(Ordering::Relaxed);
    let all = Instant::now();
    for i in 0..times {
        let start = Instant::now();
        step(app, i);
        screen.draw(app);
        took.push(start.elapsed());
        if all.elapsed() > Duration::from_secs(3) && i >= 4 {
            break;
        }
    }
    let bytes = (screen.written.load(Ordering::Relaxed) - written) / took.len();
    took.sort();
    let at = |q: f64| ms(took[((took.len() - 1) as f64 * q).round() as usize]);
    println!("  {name:<44} p50 {:>8.2} p99 {:>8.2} ms {bytes:>6} B/frame", at(0.5), at(0.99));
}

fn press(app: &mut App, code: KeyCode) {
    keys::handle_key(app, KeyEvent::new(code, KeyModifiers::NONE), Path::new("."));
}

fn empty_app() -> App {
    let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
    app.focus = Panel::Output;
    app
}

/// Source files for findings and flows to point at.
fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let code: String = (1..=2000).map(|i| format!("    value{i} := read(\"{i}\") // a line of code\n")).collect();
    for i in 0..10 {
        std::fs::write(dir.path().join(format!("f{i}.go")), &code).unwrap();
    }
    dir
}

/// Findings at as many places as there are of them, so that every one is a group of its own.
#[test]
#[ignore = "a measurement, not a test"]
fn ten_thousand_groups_of_findings() {
    let dir = project();
    let mut screen = Screen::new();
    let findings: Vec<_> = (0..10_000u32)
        .map(|i| {
            let file = format!("dir{i}/a.go");
            finding(&format!("Injection {i}"), (&file, 1), Severity::High, &[(&file, 1, "run(y)")])
        })
        .collect();
    let mut app = empty_app();
    println!("10,000 findings in 10,000 files");
    once("take the result of the scan", || app.open_findings(dir.path(), findings));
    press(&mut app, KeyCode::Char('/'));
    frames("type a filter letter", &mut app, &mut screen, 8, |app, i| {
        press(app, KeyCode::Char("injection"[..].chars().nth(i % 8).unwrap()))
    });
    press(&mut app, KeyCode::Esc);
    frames("accept and undo", &mut app, &mut screen, 6, |app, i| {
        press(app, KeyCode::Char(if i % 2 == 0 { 'a' } else { 'u' }))
    });
}

#[test]
#[ignore = "a measurement, not a test"]
fn ten_thousand_findings() {
    let dir = project();
    let mut screen = Screen::new();
    let findings: Vec<_> = (0..10_000u32)
        .map(|i| {
            let file = format!("f{}.go", i % 10);
            let sink = i / 10 + 1;
            let title = format!("Command injection through parameter number {i}");
            let severity = [Severity::Critical, Severity::High, Severity::Medium][i as usize % 3].clone();
            let steps =
                [(file.as_str(), sink, "read(x)"), (file.as_str(), sink, "y := x"), (file.as_str(), sink, "run(y)")];
            finding(&title, (&file, sink), severity, &steps)
        })
        .collect();
    let before = resident();
    let mut app = empty_app();
    println!("10,000 findings (memory before {before} MB)");
    once("take the result of the scan", || app.open_findings(dir.path(), findings));
    once("first frame", || screen.draw(&mut app));
    frames("down", &mut app, &mut screen, 200, |app, _| press(app, KeyCode::Down));
    frames("page down", &mut app, &mut screen, 50, |app, _| press(app, KeyCode::PageDown));
    press(&mut app, KeyCode::Char('/'));
    frames("type a filter letter", &mut app, &mut screen, 8, |app, i| {
        press(app, KeyCode::Char("command "[..].chars().nth(i % 8).unwrap()))
    });
    press(&mut app, KeyCode::Esc);
    frames("group by the next thing", &mut app, &mut screen, 8, |app, _| app.cycle_grouping());
    frames("accept and undo", &mut app, &mut screen, 10, |app, i| {
        press(app, KeyCode::Char(if i % 2 == 0 { 'a' } else { 'u' }))
    });
    once("open the palette", || app.palette = Some(crate::palette::Palette::new(&app)));
    frames("type into the palette", &mut app, &mut screen, 8, |app, i| {
        app.palette.as_mut().unwrap().type_char("number 1".chars().nth(i % 8).unwrap())
    });
    println!("  memory {} MB", resident());
}

fn table(rows: usize) -> ResultTable {
    let cell = |v: String, k: &str| Cell { v, k: k.into() };
    ResultTable {
        title: "Methods".into(),
        columns: ["Name", "Full Name", "File", "Line", "Code"].map(String::from).to_vec(),
        rows: (0..rows)
            .map(|i| {
                let n = (i * 7919) % rows;
                vec![
                    cell(format!("handler{n}"), "name"),
                    cell(format!("org.example.shop.web.Controller{}.handler{n}:void()", n % 97), ""),
                    cell(format!("src/main/java/org/example/shop/web/Controller{}.java", n % 97), "path"),
                    cell(format!("{}", n % 4000), "num"),
                    cell(format!("public void handler{n}(Request request) {{ run(request.get()); }}"), "code"),
                ]
            })
            .collect(),
        total: rows as i64,
        offset: 0,
    }
}

#[test]
#[ignore = "a measurement, not a test"]
fn a_table_of_a_hundred_thousand_rows() {
    let mut screen = Screen::new();
    let table = table(100_000);
    let before = resident();
    println!("table of 100,000 rows (memory with the rows {before} MB)");
    let mut app = empty_app();
    once("show the table", || app.settle(Outcome::Table(table, None)));
    println!("  memory with the table shown and kept {} MB", resident());
    once("first frame", || screen.draw(&mut app));
    frames("down", &mut app, &mut screen, 200, |app, _| press(app, KeyCode::Down));
    press(&mut app, KeyCode::Char('/'));
    frames("type a filter letter", &mut app, &mut screen, 8, |app, i| {
        press(app, KeyCode::Char("handler1".chars().nth(i % 8).unwrap()))
    });
    press(&mut app, KeyCode::Esc);
    frames("sort by the file", &mut app, &mut screen, 4, |app, _| app.sort_by_column(2));
    frames("down in a sorted table", &mut app, &mut screen, 100, |app, _| press(app, KeyCode::Down));
    for _ in 0..3 {
        app.record_place();
        once("another view", || {
            app.show_findings();
            app.record_place();
            screen.draw(&mut app)
        });
        once("and back to the table", || {
            app.go_through_history(true);
            screen.draw(&mut app)
        });
    }
    let held = resident();
    app.output = None;
    app.history = Default::default();
    app.table_visible = Vec::new();
    println!("  memory {held} MB, after the table and its history are dropped {} MB", resident());
}

fn flows(count: usize) -> FlowSet {
    let step = |i: usize, s: usize| FlowStep {
        kind: match s {
            0 => "source",
            7 => "sink",
            _ => "propagation",
        }
        .into(),
        code: format!("value{s} := transform(value{}, request.Parameter(\"name\"))", s.saturating_sub(1)),
        method: "example.com/shop/web.(*Handler).Serve".into(),
        file: format!("f{}.go", i % 10),
        line: (i % 1900 + s + 1) as i64,
        symbol: "value".into(),
        ..Default::default()
    };
    let flows = (0..count)
        .map(|i| Flow {
            id: i as i64,
            source: format!("request.Parameter(\"name{i}\")"),
            sink: "db.Query(statement)".into(),
            length: 8,
            steps: (0..8).map(|s| step(i, s)).collect(),
            ..Default::default()
        })
        .collect();
    FlowSet { title: "Data flows".into(), total: count as i64, flows, ..Default::default() }
}

#[test]
#[ignore = "a measurement, not a test"]
fn five_thousand_flows() {
    let dir = project();
    let mut screen = Screen::new();
    let set = flows(5000);
    println!("5,000 flows of 8 steps (memory with them {} MB)", resident());
    let mut app = empty_app();
    app.source_root = Some(dir.path().to_string_lossy().into_owned());
    once("show the flows", || app.settle(Outcome::Flows(set)));
    once("first frame", || screen.draw(&mut app));
    frames("down", &mut app, &mut screen, 200, |app, _| press(app, KeyCode::Down));
    app.focus_flow_pane(FlowPane::Steps);
    frames("up through the steps", &mut app, &mut screen, 50, |app, _| press(app, KeyCode::Up));
    frames("show and hide parts of flows", &mut app, &mut screen, 10, |app, _| app.toggle_subflows());
    println!("  memory {} MB", resident());
}

/// A transcript of `bytes` of text: answers of the agent and the results of its tools.
fn transcript(app: &mut App, bytes: usize) {
    let paragraph = "The handler reads `request.Parameter(\"name\")` and passes it on **without** a check, \
                     so whoever sends the request chooses the statement that the database runs.\n\n\
                     - `f1.go:12` reads it\n- `f1.go:40` runs it\n\n\
                     ```go\nfunc serve(w http.ResponseWriter, r *http.Request) { db.Query(r.URL.Query().Get(\"q\")) }\n```\n";
    let answer = paragraph.repeat(10_000 / paragraph.len());
    let result = "src/f1.go:12: value := read()\n".repeat(1000);
    let mut size = 0;
    let mut i = 0;
    app.chat.transcript.push(AgentEntry::UserQuery("what is here?".into()));
    while size < bytes {
        if i % 4 == 0 {
            size += answer.len();
            app.chat.transcript.push(AgentEntry::Text(answer.clone()));
        } else {
            size += result.len();
            app.chat.transcript.push(AgentEntry::ToolCall {
                _id: format!("call{i}"),
                name: "read_file".into(),
                input: serde_json::json!({"path": "src/f1.go"}),
                result: Some(result.clone()),
                is_error: false,
            });
        }
        i += 1;
    }
}

#[test]
#[ignore = "a measurement, not a test"]
fn a_transcript_of_fifty_megabytes() {
    let mut screen = Screen::new();
    let mut app = empty_app();
    transcript(&mut app, 50 * 1024 * 1024);
    app.chat.active = true;
    println!("transcript of 50 MB, {} entries (memory with it {} MB)", app.chat.transcript.len(), resident());
    once("first frame", || screen.draw(&mut app));
    println!("  memory after the first frame {} MB", resident());
    frames("spinner", &mut app, &mut screen, 100, |app, _| app.advance_spinner());
    frames("scroll up a line", &mut app, &mut screen, 100, |app, _| app.agent_scroll_up());
    frames("a page up, far from the end", &mut app, &mut screen, 100, |app, _| app.agent_page_up());
    frames("a new width there", &mut app, &mut screen, 20, |app, i| app.chat.thinking_expanded = i % 2 == 0);
    app.chat.scroll = 0;
    app.chat.auto_scroll = false;
    once("to the top", || screen.draw(&mut app));
    frames("a page down from the top", &mut app, &mut screen, 100, |app, _| app.agent_page_down());
    app.chat.auto_scroll = true;
    app.chat.transcript.push(AgentEntry::ToolCall {
        _id: "huge".into(),
        name: "read_file".into(),
        input: serde_json::json!({"path": "src/f1.go"}),
        result: Some("src/f1.go:12: value := read()\n".repeat(20 * 1024 * 1024 / 30)),
        is_error: false,
    });
    once("a frame after a tool result of 20 MB", || screen.draw(&mut app));
    frames("a new width with it", &mut app, &mut screen, 20, |app, i| app.chat.thinking_expanded = i % 2 == 0);
    frames("a delta of the answer arrives", &mut app, &mut screen, 200, |app, i| {
        app.apply_agent_event(AgentEvent::TextDelta(format!("word{i} of the answer. ")))
    });
    // One long answer: 200 KB that arrives in small pieces.
    app.apply_agent_event(AgentEvent::Usage {
        input_tokens: 1,
        output_tokens: 1,
        cache_read_tokens: None,
    });
    let line = "The next sentence of one long answer, with `code` in it.\n";
    app.apply_agent_event(AgentEvent::TextDelta(line.repeat(200 * 1024 / line.len())));
    screen.draw(&mut app);
    frames("a delta of an answer of 200 KB", &mut app, &mut screen, 100, |app, _| {
        app.apply_agent_event(AgentEvent::TextDelta("more ".into()))
    });
    for size in [20 * 1024, 2 * 1024 * 1024] {
        app.apply_agent_event(AgentEvent::Usage { input_tokens: 1, output_tokens: 1, cache_read_tokens: None });
        app.apply_agent_event(AgentEvent::TextDelta(line.repeat(size / line.len())));
        screen.draw(&mut app);
        frames(&format!("a delta of an answer of {} KB", size / 1024), &mut app, &mut screen, 50, |app, _| {
            app.apply_agent_event(AgentEvent::TextDelta("more ".into()))
        });
    }
    frames("a new width with an answer of 2 MB on screen", &mut app, &mut screen, 4, |app, i| app.chat.thinking_expanded = i % 2 == 0);
    println!("  memory {} MB", resident());
    once("clear the transcript", || app.clear_transcript());
    println!("  memory after it is cleared {} MB", resident());
}

#[test]
#[ignore = "a measurement, not a test"]
fn a_source_file_of_two_mebibytes_with_long_lines() {
    let dir = tempfile::tempdir().unwrap();
    let line = format!("var a = [{}];\n", "\"item\", 12, /* c */ ".repeat(1000));
    let code = line.repeat(2 * 1024 * 1024 / line.len());
    std::fs::write(dir.path().join("long.js"), &code).unwrap();
    let one = "a=1;".repeat(2 * 1024 * 1024 / 4 - 1);
    std::fs::write(dir.path().join("one.js"), one).unwrap();
    let mut screen = Screen::new();
    println!("source files of 2 MiB (memory {} MB)", resident());
    for file in ["long.js", "one.js"] {
        let mut app = empty_app();
        let steps = [(file, 1, "read()"), (file, 2, "run()")];
        let found = vec![finding("Long", (file, 2), Severity::High, &steps)];
        once(&format!("{file}: take the finding and read it"), || app.open_findings(dir.path(), found));
        once(&format!("{file}: first frame"), || screen.draw(&mut app));
        press(&mut app, KeyCode::Tab);
        app.findings.pane = crate::findings::Pane::Code;
        frames(&format!("{file}: scroll the code"), &mut app, &mut screen, 100, |app, _| press(app, KeyCode::Down));
    }
    let mut app = empty_app();
    app.detail_query_kind = Some("methods".into());
    let detail = NodeDetail {
        props: vec![Prop { label: "File".into(), value: "long.js".into() }],
        child_title: "Parameters".into(),
        child_columns: vec!["Name".into()],
        child_rows: (0..5000).map(|i| vec![Cell { v: format!("p{i}"), k: String::new() }]).collect(),
        code: Some(code),
        ..Default::default()
    };
    app.settle(Outcome::Table(table(10), None));
    once("details with that code", || app.settle(Outcome::Detail(detail)));
    frames("a frame with those details", &mut app, &mut screen, 50, |_, _| {});
    println!("  memory {} MB", resident());
}

/// The flows that the agent asked for stay in its transcript, and it goes on to call other tools.
#[test]
#[ignore = "a measurement, not a test"]
fn an_agent_that_goes_on_after_a_large_flow_result() {
    let step = r#"{"kind":"propagation","code":"value := transform(request.Parameter(name))","file":"f.go","line":1}"#;
    let flow = format!(r#"{{"source":"a","sink":"b","steps":[{}]}}"#, [step; 8].join(","));
    let result = format!(r#"{{"title":"Flows","total":3000,"flows":[{}]}}"#, vec![flow; 3000].join(","));
    println!("a flow result of {} KB, then 50 other tool calls", result.len() / 1024);
    let mut app = empty_app();
    app.chat.active = true;
    let call = |app: &mut App, id: String, name: &str, content: String| {
        let (input, is_error) = (serde_json::json!({}), false);
        app.apply_agent_event(AgentEvent::ToolCall { id: id.clone(), name: name.into(), input });
        app.apply_agent_event(AgentEvent::ToolResult { id, content, is_error });
    };
    once("the flow result arrives", || call(&mut app, "flows".into(), "atom_flows", result));
    once("50 other results arrive and the run ends", || {
        for i in 0..50 {
            call(&mut app, format!("call{i}"), "read_file", "text".into());
        }
        app.apply_agent_event(AgentEvent::Done);
    });
}

/// Switching between sessions that each hold a thousand findings, and what a session costs.
#[test]
#[ignore = "a measurement, not a test"]
fn eight_sessions_and_the_switch_between_them() {
    let dir = project();
    let mut screen = Screen::new();
    let mut config = crate::config::Config::load(None, None, None);
    config.enabled = false;
    config.debug = false;
    let template = crate::hub::Template { config, engine: None, system_prompt: None, min_severity: None, export: Vec::new() };
    let limits = crate::config::Limits { engines: 4, engine_memory_percent: 25, analyzers: 1, model_calls: 4, workflows: 2, conversations: 4 };
    let mut hub = crate::hub::Hub::new(template, limits, crate::wake::Waker::default());
    println!("sessions of 1,000 findings (memory before {} MB)", resident());
    for n in 0..8 {
        let reserved = hub.reserve(dir.path());
        let mut app = empty_app();
        app.waker = reserved.waker.clone();
        app.non_atom = true;
        let findings: Vec<_> = (0..1000u32)
            .map(|i| {
                let file = format!("f{}.go", i % 10);
                finding(&format!("Injection {i}"), (&file, i / 10 + 1), Severity::High, &[(&file, 1, "run(y)")])
            })
            .collect();
        app.open_findings(dir.path(), findings);
        let driver = crate::driver::Driver::new(app, hub.template().config.clone(), None, dir.path().join("reports"));
        hub.adopt(reserved, driver);
        if [0, 3, 7].contains(&n) {
            println!("  memory with {} session(s) {} MB", n + 1, resident());
        }
    }
    let theme = Theme::dark();
    let mut took = Vec::new();
    for i in 0..400 {
        let start = Instant::now();
        hub.switch_by(if i % 3 == 0 { -1 } else { 1 });
        hub.tick();
        screen
            .terminal
            .draw(|frame| {
                let (strip, area) = ui::sessions::areas(frame.area(), &hub);
                hub.with_current(|driver| ui::render_in(frame, &mut driver.app, &theme, area));
                strip.map(|strip| ui::sessions::render_strip(frame, &hub, &theme, strip));
            })
            .unwrap();
        took.push(start.elapsed());
    }
    took.sort();
    println!("  switch and draw p50 {:.2} p99 {:.2} ms", ms(took[200]), ms(took[395]));
}
