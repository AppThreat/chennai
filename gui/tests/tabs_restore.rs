//! Tabs come back after a restart, and nothing is run or sent to a model by that.

mod support;
#[path = "support/model.rs"]
mod model;

use chennai::config::Config;
use chennai_gui::state::explore::Restored;
use chennai_gui::state::{Project, Section, State};
use model::server;
use rune::{Key, Mods, Runtime};
use std::net::TcpListener;
use std::path::Path;
use support::*;

/// The window that remembers in `config`.
fn window(config: &Path) -> Runtime<State> {
    let mut state = State::default();
    state.remember_in(config.join("gui.json"));
    start(state)
}

/// The project in `root` with a model at `address`.
fn with_model(rt: &mut Runtime<State>, root: &Path, address: &str, kept: bool) -> Project {
    let mut project = scanned(root);
    let (openai, model) = (Some("openai"), Some("made-up"));
    let mut config = Config::load_with_base_url(openai, model, model, Some(address), true, None, false, None, None, None);
    config.conversations = kept;
    let reports = root.join(".chen/chennai-reports");
    let mut core = chennai::app::App::new(None, "demo".into(), Default::default(), None);
    std::mem::swap(&mut core, &mut project.driver.app);
    core.enable_agent();
    core.waker = rt.state.waker.clone();
    project.driver = chennai::driver::Driver::new(core, config, Some(root.display().to_string()), reports);
    project
}

fn send(rt: &mut Runtime<State>, question: &str) {
    click(rt, "question");
    for c in question.chars() {
        rt.key(rune::KeyEvent { key: Key::Text(c.to_string()), mods: Mods::default() });
    }
    press(rt, Key::Enter, Mods::default());
    wait(rt, |rt| !rt.state.app().unwrap().chat.active);
}

fn titles(rt: &Runtime<State>) -> Vec<String> {
    let app = rt.state.app().unwrap();
    (0..rt.state.agent.tabs.list.len()).map(|at| rt.state.agent.title(app, at)).collect()
}

fn files_below(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            match path.is_dir() {
                true => folders.push(path),
                false => found.push(path.display().to_string()),
            }
        }
    }
    found.sort();
    found
}

fn change(rt: &mut Runtime<State>, change: impl FnOnce(&mut State, &mut rune::Tx) + Send + 'static) {
    rt.state.jobs.handle().expect("a connected app").update(change);
    settle(rt);
}

/// Ask two conversations, open two files and a view, then leave as closing the window does.
fn leave(root: &Path, config: &Path, kept: bool) {
    let mut rt = window(config);
    let address = server();
    let project = with_model(&mut rt, root, &address, kept);
    open(&mut rt, project);
    section(&mut rt, '7');
    send(&mut rt, "first question");
    command(&mut rt, 't');
    send(&mut rt, "second question");
    change(&mut rt, |s, tx| {
        s.rename_conversation(1, tx);
        s.agent.renaming = Some(rune::TextEdit::new("Named".to_string()));
        s.finish_rename();
        s.select_tab(0, tx);
    });
    // Typed and not sent.
    change(&mut rt, |s, _| s.agent.question = rune::TextEdit::new("half a question".to_string()));
    section(&mut rt, '3');
    change(&mut rt, |s, tx| {
        s.show_file("app.go", Some(30), tx);
        s.new_tab(tx);
    });
    section(&mut rt, '4');
    // What a tab was asked is kept, and a table that did not come from a query is not.
    change(&mut rt, |s, tx| {
        s.explore.restored = Some(Restored { asked: "dataflows".into(), view: None });
        s.pin_result();
        s.new_tab(tx);
        s.explore.add_table("usage of a component", Default::default(), None);
        s.select_tab(0, tx);
        s.explore.line = rune::TextEdit::new("call".to_string());
    });
    rt.state.save_settings();
    rt.state.save_all_tabs();
}

#[test]
fn tabs_come_back_and_nothing_runs_by_itself() {
    let dir = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    leave(dir.path(), config.path(), true);
    let kept = std::fs::read_to_string(config.path().join("tabs.json")).unwrap();
    assert!(kept.contains("app.go") && kept.contains("Named") && !kept.contains("A short answer"), "{kept}");
    let before = files_below(dir.path());

    // A model that must not be asked.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let mut rt = window(config.path());
    let project = with_model(&mut rt, dir.path(), &address, true);
    open(&mut rt, project);
    wait(&mut rt, |rt| rt.state.agent.tabs.list.len() == 2);
    assert_eq!(rt.state.section, Section::Explore);
    assert!(rt.state.explore.results.is_empty() && rt.state.explore.pinned);
    assert_eq!(rt.state.explore.tabs.list.len(), 2);
    assert_eq!(rt.state.explore.line.text, "call");
    assert!(has(&rt, "restored") && tree(&rt).contains("Nothing was run"));
    assert_eq!(titles(&rt), ["first question", "Named"]);
    assert!(!rt.state.app().unwrap().any_running());

    section(&mut rt, '7');
    let shown = tree(&rt);
    assert!(shown.contains("first question") && shown.contains("A short answer."), "{shown}");
    assert!(!shown.contains("second question"));
    assert_eq!(rt.state.agent.question.text, "half a question");
    change(&mut rt, |s, tx| s.select_tab(1, tx));
    assert!(tree(&rt).contains("second question"));

    section(&mut rt, '3');
    assert_eq!(rt.state.files.tabs.list.len(), 2);
    change(&mut rt, |s, tx| s.select_tab(0, tx));
    wait(&mut rt, |rt| rt.state.files.doc.is_some());
    assert_eq!((rt.state.files.file.as_deref(), rt.state.files.line), (Some("app.go"), Some(30)));

    assert_eq!(listener.accept().map_err(|e| e.kind()).err(), Some(std::io::ErrorKind::WouldBlock), "the model was asked");
    assert_eq!(files_below(dir.path()), before, "the project was written to");

    section(&mut rt, '4');
    click(&mut rt, "run-again");
    assert_eq!(rt.state.app().unwrap().asked, "Data flows");
}

#[test]
fn conversations_that_are_not_kept_do_not_come_back() {
    let dir = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    leave(dir.path(), config.path(), false);
    let kept = std::fs::read_to_string(config.path().join("tabs.json")).unwrap();
    assert!(!kept.contains("Named") && !kept.contains("first question"), "{kept}");
    assert!(kept.contains("app.go"));
}

#[test]
fn closing_a_project_writes_its_tabs() {
    let dir = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let mut rt = window(config.path());
    open(&mut rt, scanned(dir.path()));
    section(&mut rt, '3');
    change(&mut rt, |s, tx| {
        s.show_file("app.go", None, tx);
        s.close();
    });
    if let Some(ending) = rt.state.ending.take() {
        ending.join().unwrap();
    }
    assert!(std::fs::read_to_string(config.path().join("tabs.json")).unwrap().contains("app.go"));
}

#[test]
fn an_earlier_conversation_is_found_in_a_list_and_opened() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    let address = server();
    let project = with_model(&mut rt, dir.path(), &address, true);
    open(&mut rt, project);
    section(&mut rt, '7');
    send(&mut rt, "where is the shell");
    send(&mut rt, "and the redirect");
    command(&mut rt, 'w');
    assert_eq!(titles(&rt), ["New conversation"]);
    press(&mut rt, Key::Escape, Mods::default());
    click(&mut rt, "earlier-conversations");
    wait(&mut rt, |rt| has(rt, "kept-0"));
    assert!(tree(&rt).contains("where is the shell, ") || tree(&rt).contains("2 questions"));
    text(&mut rt, "nothing");
    assert!(!has(&rt, "kept-0"));
    for _ in 0..7 {
        press(&mut rt, Key::Backspace, Mods::default());
    }
    text(&mut rt, "shell");
    press(&mut rt, Key::Enter, Mods::default());
    assert!(rt.state.agent.kept_list.is_none());
    wait(&mut rt, |rt| !rt.state.agent.transcript.is_empty());
    // The empty tab takes it, and opening it again goes there.
    assert_eq!(titles(&rt), ["where is the shell"]);
    assert!(tree(&rt).contains("and the redirect"));
    command(&mut rt, 't');
    change(&mut rt, |s, tx| s.list_conversations(tx));
    wait(&mut rt, |rt| has(rt, "kept-0"));
    click(&mut rt, "kept-0");
    assert_eq!((rt.state.agent.tabs.list.len(), rt.state.agent.tabs.at), (2, 0));
}
