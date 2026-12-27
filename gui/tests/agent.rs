//! Agent: the question field, streamed Markdown, tool calls, links and the page without a model,
//! against a server on this machine that stands in for a model.

mod support;

use chennai::app::AgentEntry;
use chennai::config::Config;
use chennai_gui::state::{Section, State};
use chennai_gui::state::agent::Block;
use rune::{Key, Mods, Runtime};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use support::*;

/// A line of server-sent events with one part of an answer.
fn piece(delta: serde_json::Value, finish: Option<&str>) -> String {
    let chunk = serde_json::json!({"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
    format!("data: {chunk}\n\n")
}

/// What the model would not be trusted with.
fn hostile() -> String {
    let long = "x".repeat(30_000);
    format!(
        "## Findings\n\nIn `app.go:20` and app.go:4 the host reaches a shell. \u{202e}reversed\u{1b}[31m red\n\n\
         <script>alert(1)</script> <img src=\"http://example.invalid/i.png\">\n\n\
         ![a tracking picture](http://example.invalid/p.png)\n\n\
         [the advisory](https://example.invalid/advisory?id=1) [a file](file:///etc/passwd) see ../../etc/passwd:1\n\n\
         ```sh\nrm -rf / # not run\n```\n\n{long}\n"
    )
}

fn answer(body: &str, stream: &mut TcpStream) -> std::io::Result<()> {
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n")?;
    let mut send = |line: String| stream.write_all(line.as_bytes()).and_then(|()| stream.flush());
    let request: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let messages = request["messages"].as_array().map(Vec::as_slice).unwrap_or_default();
    let last = messages.iter().rev().find(|m| m["role"] == "user");
    let asked = last.map(|m| m["content"].to_string()).unwrap_or_default();
    // Whether the tool that this question asks for was run already.
    let read = messages.iter().any(|m| m["role"] == "tool");
    let finish = |reason: &str| {
        let usage = serde_json::json!({"choices": [], "usage": {"prompt_tokens": 1200, "completion_tokens": 340}});
        format!("{}data: {usage}\n\ndata: [DONE]\n\n", piece(serde_json::json!({}), Some(reason)))
    };
    if asked.contains("read the file") && !read {
        send(piece(serde_json::json!({"content": "Reading it first.\n"}), None))?;
        let call = serde_json::json!({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
            "function": {"name": "read_file", "arguments": "{\"path\":\"app.go\"}"}}]});
        send(piece(call, None))?;
        return send(finish("tool_calls"));
    }
    if asked.contains("never end") {
        send(piece(serde_json::json!({"content": "Working on it."}), None))?;
        loop {
            std::thread::sleep(std::time::Duration::from_millis(50));
            send(": still here\n\n".into())?;
        }
    }
    let text = match () {
        () if asked.contains("megabyte") => "A sentence of an answer that goes on. ".repeat(20) + "\n\n",
        () if asked.contains("hostile") => hostile(),
        () if asked.contains("read the file") => "The file has a **shell command** at app.go:20.\n".into(),
        () => "A short answer.".into(),
    };
    let times = if asked.contains("megabyte") { 1_400 } else { 1 };
    for _ in 0..times {
        for part in text.chars().collect::<Vec<_>>().chunks(4000) {
            send(piece(serde_json::json!({"content": part.iter().collect::<String>()}), None))?;
        }
    }
    send(finish("stop"))
}

/// A server that speaks as OpenAI does, and its address.
fn server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0; length];
                if reader.read_exact(&mut body).is_ok() {
                    let _ = answer(&String::from_utf8_lossy(&body), reader.get_mut());
                }
            });
        }
    });
    address
}

/// The window on Agent, with a model at `address` when there is one.
fn agent(address: Option<String>) -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    let mut project = scanned(dir.path());
    if let Some(address) = address {
        let (openai, model) = (Some("openai"), Some("made-up"));
        let config =
            Config::load_with_base_url(openai, model, model, Some(&address), true, None, false, None, None, None);
        let reports = dir.path().join(".chen/chennai-reports");
        let mut core = chennai::app::App::new(None, "demo".into(), Default::default(), None);
        std::mem::swap(&mut core, &mut project.driver.app);
        core.enable_agent();
        // What the start of a session does: the threads of the core wake the window.
        core.waker = rt.state.waker.clone();
        project.driver = chennai::driver::Driver::new(core, config, Some(dir.path().display().to_string()), reports);
    }
    open(&mut rt, project);
    section(&mut rt, '7');
    assert_eq!(rt.state.section, Section::Agent);
    (dir, rt)
}

/// Type a question and send it, then wait for the run to end.
fn ask(rt: &mut Runtime<State>, question: &str) {
    let before = ends(rt);
    send(rt, question);
    wait(rt, move |rt| ends(rt) > before && !rt.state.app().unwrap().agent_active);
}

fn send(rt: &mut Runtime<State>, question: &str) {
    click(rt, "question");
    for c in question.chars() {
        rt.key(rune::KeyEvent { key: Key::Text(c.to_string()), mods: Mods::default() });
    }
    press(rt, Key::Enter, Mods::default());
}

fn ends(rt: &Runtime<State>) -> usize {
    rt.state.agent.transcript.blocks.iter().filter(|b| matches!(b, Block::End { .. })).count()
}

fn copied(rt: &mut Runtime<State>) -> String {
    rt.take_copy_request().as_deref().map(String::from).unwrap_or_default()
}

fn link(rt: &mut Runtime<State>, target: &'static str) {
    let handle = rt.state.jobs.handle().expect("a connected app");
    handle.update(move |s, tx| s.answer_link(target, tx));
    settle(rt);
}

#[test]
fn without_a_model_the_page_says_how_to_configure_one() {
    let (_dir, rt) = agent(None);
    let tree = tree(&rt);
    assert!(has(&rt, "agent-off") && !has(&rt, "question"));
    for part in ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CHENNAI_MODEL", "config.toml", "never asks for a key"] {
        assert!(tree.contains(part), "no {part:?}");
    }
}

#[test]
fn a_question_is_answered_with_its_tool_call_as_a_row_that_opens() {
    let (dir, mut rt) = agent(Some(server()));
    assert!(has(&rt, "starters"));
    ask(&mut rt, "read the file");
    let shown = tree(&rt);
    assert!(shown.contains("read the file") && shown.contains("shell command"), "{shown}");
    assert!(shown.contains("read_file path=app.go, done, closed"), "{shown}");
    assert!(shown.contains("tokens in"));
    let at = rt.state.agent.transcript.blocks.iter().position(|b| matches!(b, Block::Tool(_))).unwrap();
    assert!(!has(&rt, &format!("result-{at}")));
    click(&mut rt, &format!("block-{at}"));
    assert!(has(&rt, &format!("result-{at}")) && tree(&rt).contains("call_3(x)"));
    let end = rt.state.agent.transcript.blocks.len() - 1;
    click(&mut rt, &format!("copy-answer-{end}"));
    assert_eq!(copied(&mut rt), "Reading it first.\n\nThe file has a **shell command** at app.go:20.");
    // The report is saved in the project and its place is said.
    assert!(has(&rt, "report"));
    click(&mut rt, "copy-report");
    assert!(copied(&mut rt).starts_with(&dir.path().display().to_string()));
    // A follow-up question keeps the first one above it.
    ask(&mut rt, "and another");
    assert!(tree(&rt).contains("read the file") && tree(&rt).contains("A short answer."));
}

#[test]
fn a_hostile_answer_is_shown_as_text_and_opens_nothing_by_itself() {
    let (_dir, mut rt) = agent(Some(server()));
    ask(&mut rt, "hostile");
    let shown = tree(&rt);
    assert!(!shown.contains('\u{202e}') && !shown.contains('\u{1b}'), "a control character reaches the screen");
    assert_eq!(rt.state.link, None);
    assert_eq!(rt.state.section, Section::Agent);
    assert!(rt.take_url_requests().is_empty());

    link(&mut rt, "file:///etc/passwd");
    link(&mut rt, "chennai:file:../../etc/passwd:1");
    assert_eq!(rt.state.section, Section::Agent);
    assert_eq!(rt.state.link, None);

    link(&mut rt, "https://example.invalid/advisory?id=1");
    assert_eq!(rt.state.link.as_deref(), Some("https://example.invalid/advisory?id=1"));
    assert!(has(&rt, "link-open") && tree(&rt).contains("https://example.invalid/advisory?id=1"));
    assert!(rt.take_url_requests().is_empty(), "nothing opens before the answer to the question");
    click(&mut rt, "link-cancel");

    wait(&mut rt, |rt| rt.state.explore.files.is_some());
    link(&mut rt, "chennai:file:app.go:20");
    assert_eq!(rt.state.section, Section::Files);
}

#[test]
fn a_very_long_answer_is_drawn_in_parts_and_a_frame_stays_quick() {
    let (_dir, mut rt) = agent(Some(server()));
    ask(&mut rt, "megabyte");
    let answer = rt.state.agent.transcript.answer_before(rt.state.agent.transcript.blocks.len());
    assert!(answer.len() > 1_000_000, "{}", answer.len());
    assert!(has(&rt, "earlier"));
    let start = std::time::Instant::now();
    for _ in 0..30 {
        rt.update(|_, _| {});
        rt.frame(1.0 / 60.0);
    }
    let each = start.elapsed() / 30;
    eprintln!("a frame of a long answer takes {each:?}");
    assert!(each < std::time::Duration::from_millis(100), "{each:?}");
}

#[test]
fn a_run_is_stopped_and_clear_forgets_the_conversation() {
    let (_dir, mut rt) = agent(Some(server()));
    send(&mut rt, "never end");
    wait(&mut rt, |rt| tree(rt).contains("Working on it."));
    assert!(has(&rt, "stop") && has(&rt, "working"));
    click(&mut rt, "stop");
    wait(&mut rt, |rt| !rt.state.app().unwrap().agent_active);
    wait(&mut rt, |rt| tree(rt).contains("Stopped.") && has(rt, "send"));
    send(&mut rt, "/cle");
    // The first Return completes the command, the second one sends it.
    press(&mut rt, Key::Enter, Mods::default());
    wait(&mut rt, |rt| rt.state.agent.transcript.is_empty() && has(rt, "starters"));
}

#[test]
fn commands_are_offered_and_reasoning_is_a_row_that_opens() {
    let (_dir, mut rt) = agent(Some(server()));
    click(&mut rt, "question");
    text(&mut rt, "/");
    assert!(has(&rt, "commands") && tree(&rt).contains("/security-review"));
    press(&mut rt, Key::Down, Mods::default());
    press(&mut rt, Key::Tab, Mods::default());
    assert_eq!(rt.state.agent.question.text, "/code-review ");
    let handle = rt.state.jobs.handle().unwrap();
    handle.update(|s, _| {
        if let Some(app) = s.app_mut() {
            app.agent_transcript.push(AgentEntry::Thinking("First the sources.\nThen the sinks.".into()));
        }
        s.refresh();
    });
    settle(&mut rt);
    assert!(tree(&rt).contains("Thinking First the sources."));
    assert!(!tree(&rt).contains("Then the sinks."));
    click(&mut rt, "block-0");
    assert!(tree(&rt).contains("Then the sinks."));
}

/// How many frames are drawn after what the user did, until the window rests.
fn moves(rt: &mut Runtime<State>, done: impl FnOnce(&mut Runtime<State>)) -> usize {
    for _ in 0..180 {
        rt.frame(1.0 / 60.0);
    }
    assert!(!rt.frame(1.0 / 60.0), "the window does not rest");
    done(rt);
    (0..200).filter(|_| rt.frame(1.0 / 60.0)).count()
}

fn open_block(rt: &mut Runtime<State>, at: usize) {
    let [x, y, w, h] = rect(rt, &format!("block-{at}"));
    rt.pointer_move(x + w / 2.0, y + h / 2.0);
    rt.pointer_down(x + w / 2.0, y + h / 2.0);
    rt.pointer_up(x + w / 2.0, y + h / 2.0);
}

/// The chord of a section, as [`section`] types it, with no frame after it.
fn go(rt: &mut Runtime<State>, number: char) {
    let mut mods = Mods { alt: true, ..Mods::default() };
    mods.cmd = cfg!(target_os = "macos");
    rt.key(rune::KeyEvent { key: Key::Command(number), mods });
}

/// Nothing asks for the next frame. A wake seconds away is the end of a message.
fn rests(rt: &mut Runtime<State>) -> bool {
    !rt.frame(1.0 / 60.0) && rt.next_wake().is_none_or(|w| w.as_millis() > 500)
}

#[test]
fn a_block_and_a_section_fade_in_unless_less_motion_is_wanted() {
    let (_dir, mut rt) = agent(Some(server()));
    ask(&mut rt, "read the file");
    let at = rt.state.agent.transcript.blocks.iter().position(|b| matches!(b, Block::Tool(_))).unwrap();
    // A spring draws some forty frames. What the kit fades by itself under less motion is over in ten.
    assert!(moves(&mut rt, |rt| open_block(rt, at)) > 20, "a block opened at once");
    assert!(moves(&mut rt, |rt| go(rt, '3')) > 20, "a section changed at once");
    assert_eq!(rt.state.section, Section::Files);
    rt.set_system_reduced_motion(true);
    assert!(moves(&mut rt, |rt| go(rt, '7')) <= 12, "a section faded");
    assert_eq!(moves(&mut rt, |rt| open_block(rt, at)), 0, "a block faded");
}

#[test]
fn the_light_of_a_running_call_draws_frames_only_while_it_runs() {
    let (_dir, mut rt) = agent(Some(server()));
    ask(&mut rt, "read the file");
    for _ in 0..180 {
        rt.frame(1.0 / 60.0);
    }
    assert!(rests(&mut rt), "frames without anything running");
    let set = |rt: &mut Runtime<State>, running: bool| {
        let handle = rt.state.jobs.handle().expect("a connected app");
        handle.update(move |s, _| {
            for block in &mut s.agent.transcript.blocks {
                if let Block::Tool(tool) = block {
                    tool.result = (!running).then(|| "done".into());
                }
            }
        });
        for _ in 0..180 {
            rt.frame(1.0 / 60.0);
        }
    };
    set(&mut rt, true);
    assert!(!rests(&mut rt), "nothing moves beside what runs");
    set(&mut rt, false);
    assert!(rests(&mut rt), "the light goes on turning");
}
