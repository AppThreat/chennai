//! Tabs: conversations that run beside each other, results that are pinned or opened in a tab of
//! their own, and files.

mod support;
#[path = "support/model.rs"]
mod model;

use chennai::config::Config;
use chennai::app::{Outcome, Pending};
use chennai::model::{Cell, ResultTable};
use chennai_gui::state::agent::{Block, Mark};
use chennai_gui::state::{Section, State};
use model::server;
use rune::{Key, Mods, Runtime};
use support::*;

/// The window on Agent with a model, over a project of one file.
fn agent() -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    let mut project = scanned(dir.path());
    let address = server();
    let (openai, model) = (Some("openai"), Some("made-up"));
    let config = Config::load_with_base_url(openai, model, model, Some(&address), true, None, false, None, None, None);
    let reports = dir.path().join(".chen/chennai-reports");
    let mut core = chennai::app::App::new(None, "demo".into(), Default::default(), None);
    std::mem::swap(&mut core, &mut project.driver.app);
    core.enable_agent();
    core.waker = rt.state.waker.clone();
    project.driver = chennai::driver::Driver::new(core, config, Some(dir.path().display().to_string()), reports);
    open(&mut rt, project);
    section(&mut rt, '7');
    (dir, rt)
}

/// End the runs that never end by themselves. Their turns with the model are shared by all tests.
fn end(mut rt: Runtime<State>) {
    for thread in rt.state.end_projects() {
        thread.join().ok();
    }
}

fn send(rt: &mut Runtime<State>, question: &str) {
    click(rt, "question");
    for c in question.chars() {
        rt.key(rune::KeyEvent { key: Key::Text(c.to_string()), mods: Mods::default() });
    }
    press(rt, Key::Enter, Mods::default());
}

fn answered(rt: &Runtime<State>) -> bool {
    rt.state.agent.transcript.blocks.iter().any(|b| matches!(b, Block::End { .. }))
}

/// The words of the tab of this name, as a screen reader has them.
fn said(rt: &Runtime<State>, mark: &str, name: &str) -> bool {
    tree(rt).contains(&format!("\"description\":\"{mark}\",\"key\":\"pill\",\"name\":\"{name}\""))
}

fn marks(rt: &Runtime<State>) -> Vec<Option<Mark>> {
    let app = rt.state.app().unwrap();
    (0..rt.state.agent.tabs.list.len()).map(|at| rt.state.agent.mark(app, at)).collect()
}

fn titles(rt: &Runtime<State>) -> Vec<String> {
    let app = rt.state.app().unwrap();
    (0..rt.state.agent.tabs.list.len()).map(|at| rt.state.agent.title(app, at)).collect()
}

fn ids(rt: &Runtime<State>) -> Vec<u64> {
    rt.state.agent.tabs.list.iter().map(|t| t.id).collect()
}

fn step(rt: &mut Runtime<State>, forward: bool) {
    let mut mods = Mods { shift: true, ..Mods::default() };
    mods.cmd = cfg!(target_os = "macos");
    mods.ctrl = !mods.cmd;
    press(rt, Key::Command(if forward { ']' } else { '[' }), mods);
}

#[test]
fn conversations_run_beside_each_other_and_keep_what_is_typed() {
    let (_dir, mut rt) = agent();
    send(&mut rt, "never end, first");
    wait(&mut rt, |rt| tree(rt).contains("Working on it."));
    command(&mut rt, 't');
    assert_eq!(rt.state.agent.tabs.list.len(), 2);
    assert!(!tree(&rt).contains("Working on it."), "a new conversation shows the old one");
    send(&mut rt, "slow second");
    command(&mut rt, 't');
    click(&mut rt, "question");
    text(&mut rt, "not sent yet");
    assert_eq!(titles(&rt), ["never end, first", "slow second", "New conversation"]);
    // The second ends while another tab is shown, which it says until it is looked at.
    wait(&mut rt, |rt| marks(rt)[1] == Some(Mark::New));
    assert_eq!(marks(&rt), [Some(Mark::Running), Some(Mark::New), None]);
    assert!(said(&rt, "Running", "never end, first") && said(&rt, "New", "slow second"), "{}", tree(&rt));
    step(&mut rt, false);
    assert!(answered(&rt) && tree(&rt).contains("A short answer."));
    assert_eq!(marks(&rt), [Some(Mark::Running), None, None]);
    step(&mut rt, true);
    assert_eq!(rt.state.agent.question.text, "not sent yet");
    step(&mut rt, true);
    assert!(tree(&rt).contains("Working on it."));
    assert!(rt.state.app().unwrap().chat.active, "the core shows another conversation than the tab");
    end(rt);
}

#[test]
fn closing_a_conversation_that_runs_asks_first() {
    let (_dir, mut rt) = agent();
    send(&mut rt, "never end, first");
    wait(&mut rt, |rt| tree(rt).contains("Working on it."));
    command(&mut rt, 'w');
    assert!(has(&rt, "close-stop"), "it was closed without a question");
    click(&mut rt, "close-keep");
    assert!(rt.state.app().unwrap().chat.active);
    command(&mut rt, 't');
    send(&mut rt, "second");
    wait(&mut rt, answered);
    step(&mut rt, false);
    command(&mut rt, 'w');
    click(&mut rt, "close-stop");
    assert_eq!(titles(&rt), ["second"]);
    let app = rt.state.app().unwrap();
    assert_eq!(app.chats().count(), 1);
    assert!(!app.any_running());
    assert!(answered(&rt) && tree(&rt).contains("A short answer."));
    // Closing the only one leaves an empty one.
    command(&mut rt, 'w');
    assert_eq!(titles(&rt), ["New conversation"]);
    assert!(has(&rt, "starters") && !rt.state.can_close_tab());
}

#[test]
fn a_conversation_that_waits_says_so_until_its_turn() {
    let (_dir, mut rt) = agent();
    let mut limits = chennai::config::Limits::load();
    limits.conversations = 1;
    rt.state.hub.set_limits(limits);
    send(&mut rt, "never end, first");
    wait(&mut rt, |rt| tree(rt).contains("Working on it."));
    command(&mut rt, 't');
    send(&mut rt, "second");
    wait(&mut rt, |rt| marks(rt)[1] == Some(Mark::Waiting));
    assert!(said(&rt, "Waits", "second") && tree(&rt).contains("Waiting to start"), "{}", tree(&rt));
    step(&mut rt, false);
    command(&mut rt, 'w');
    click(&mut rt, "close-stop");
    wait(&mut rt, answered);
    assert_eq!(titles(&rt), ["second"]);
    end(rt);
}

#[test]
fn a_conversation_is_renamed_and_moved() {
    let (_dir, mut rt) = agent();
    send(&mut rt, "first");
    wait(&mut rt, answered);
    command(&mut rt, 't');
    send(&mut rt, "second");
    wait(&mut rt, answered);
    press(&mut rt, Key::Escape, Mods::default());
    press(&mut rt, Key::Function(2), Mods::default());
    assert!(has(&rt, "tab-name"));
    command(&mut rt, 'a');
    text(&mut rt, "Shell use");
    press(&mut rt, Key::Enter, Mods::default());
    assert_eq!(titles(&rt), ["first", "Shell use"]);
    // Dragged to the front.
    let [one, two] = ids(&rt)[..] else { panic!("two tabs") };
    let [x, y, w, h] = rect(&rt, &format!("t-{one}"));
    let from = rect(&rt, &format!("t-{two}"));
    let (start, end) = (from[0] + from[2] / 2.0, x + 4.0);
    rt.pointer_move(start, y + h / 2.0);
    rt.pointer_down(start, y + h / 2.0);
    for i in 1..=8 {
        rt.pointer_move(start + (end - start) * i as f32 / 8.0, y + h / 2.0);
        settle(&mut rt);
    }
    rt.pointer_up(end, y + h / 2.0);
    settle(&mut rt);
    assert!(w > 0.0);
    assert_eq!(ids(&rt), [two, one]);
    assert_eq!(rt.state.agent.tabs.current(), two, "another tab is shown after a move");
    assert_eq!(titles(&rt), ["Shell use", "first"]);
}

fn cell(v: &str) -> Cell {
    Cell { v: v.into(), k: String::new() }
}

fn table(name: &str) -> ResultTable {
    ResultTable {
        title: name.into(),
        columns: vec!["Name".into()],
        rows: (0..200).map(|i| vec![cell(&format!("{name}_{i:03}"))]).collect(),
        total: 200,
        offset: 0,
    }
}

fn add(rt: &mut Runtime<State>, name: &'static str) {
    let handle = rt.state.jobs.handle().expect("a connected app");
    handle.update(move |s, _| s.explore.add_table(name, table(name), None));
    settle(rt);
}

fn asked(rt: &Runtime<State>) -> Vec<String> {
    rt.state.explore.results.iter().map(|r| r.asked.clone()).collect()
}

#[test]
fn results_are_kept_in_tabs_of_their_own() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    section(&mut rt, '4');
    add(&mut rt, "one");
    add(&mut rt, "two");
    assert_eq!((asked(&rt).len(), rt.state.explore.tabs.list.len()), (2, 1));
    // A pinned tab keeps its result, and the next one comes in another tab.
    press(&mut rt, Key::Text("p".into()), Mods::default());
    assert!(tree(&rt).contains("Pinned: two"));
    add(&mut rt, "three");
    assert_eq!(rt.state.explore.tabs.list.len(), 2);
    assert_eq!(asked(&rt), ["three"]);
    click(&mut rt, "table-filter");
    text(&mut rt, "_00");
    click(&mut rt, "explore-line");
    text(&mut rt, "calls");
    step(&mut rt, false);
    assert_eq!(asked(&rt), ["one", "two"]);
    assert_eq!(rt.state.explore.line.text, "");
    assert_eq!(rt.state.explore.table().unwrap().filter.text, "");
    step(&mut rt, true);
    assert_eq!(rt.state.explore.line.text, "calls");
    let shown = rt.state.explore.table().unwrap();
    assert_eq!((shown.filter.text.as_str(), shown.order.len()), ("_00", 10));
    // The result opens in a tab of its own with its filter.
    click(&mut rt, "result-in-tab");
    assert_eq!(rt.state.explore.tabs.list.len(), 3);
    assert_eq!(rt.state.explore.table().unwrap().order.len(), 10);
    command(&mut rt, 'w');
    command(&mut rt, 'w');
    command(&mut rt, 'w');
    assert!(rt.state.explore.results.is_empty() && !rt.state.can_close_tab());
}

/// Leave the core waiting for the engine, and give back what answers it.
fn ask_the_engine(rt: &mut Runtime<State>) -> std::sync::mpsc::Sender<Outcome> {
    let (answer, waiting) = std::sync::mpsc::channel();
    let handle = rt.state.jobs.handle().expect("a connected app");
    handle.update(move |s, tx| {
        s.command(tx, |app| {
            app.asked = "atom.method".into();
            app.pending = Some(Pending { entry_idx: None, focus: true });
            app.result_rx = Some(waiting);
        })
    });
    settle(rt);
    answer
}

fn answer(rt: &mut Runtime<State>, answer: std::sync::mpsc::Sender<Outcome>, name: &str) {
    answer.send(Outcome::Table(table(name), None)).unwrap();
    rt.state.waker.wake();
    wait(rt, |rt| rt.state.app().unwrap().pending.is_none());
}

#[test]
fn a_late_result_goes_to_the_tab_that_asked_for_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    section(&mut rt, '4');
    let late = ask_the_engine(&mut rt);
    command(&mut rt, 't');
    add(&mut rt, "other");
    answer(&mut rt, late, "late");
    assert_eq!(asked(&rt), ["other"], "it came into the tab on screen");
    step(&mut rt, false);
    assert_eq!(asked(&rt), ["atom.method"]);
    // The tab that asked was closed: its result is not put into another one.
    let late = ask_the_engine(&mut rt);
    command(&mut rt, 'w');
    answer(&mut rt, late, "later");
    assert_eq!(asked(&rt), ["other"]);
}

#[test]
fn a_file_opens_in_the_tab_on_screen_or_in_one_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("other.go"), "package other\n").unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    section(&mut rt, '3');
    assert_eq!(rt.state.section, Section::Files);
    wait(&mut rt, |rt| has(rt, "node-app.go"));
    click(&mut rt, "node-app.go");
    wait(&mut rt, |rt| has(rt, "file-code") && rt.state.files.doc.is_some());
    wait(&mut rt, |rt| rect_of(rt, "L20").is_some());
    let handle = rt.state.jobs.handle().expect("a connected app");
    handle.update(|_, tx| tx.scroll_to_instant("file-code", 0.0, 600.0));
    settle(&mut rt);
    let first = rect_of(&rt, "L40");
    assert!(first.is_some());
    command(&mut rt, 't');
    assert!(rt.state.files.file.is_none());
    click(&mut rt, "node-other.go");
    wait(&mut rt, |rt| rt.state.files.doc.is_some());
    assert_eq!(rt.state.files.file.as_deref(), Some("other.go"));
    step(&mut rt, false);
    assert_eq!(rt.state.files.file.as_deref(), Some("app.go"));
    settle(&mut rt);
    wait(&mut rt, |rt| rect_of(rt, "L40") == first);
    // An ordinary click replaces the file of the tab, "t" opens one more.
    click(&mut rt, "node-other.go");
    assert_eq!(rt.state.files.tabs.list.len(), 2);
    click(&mut rt, "file-in-tab");
    assert_eq!(rt.state.files.tabs.list.len(), 3);
    command(&mut rt, 'w');
    command(&mut rt, 'w');
    command(&mut rt, 'w');
    assert_eq!(rt.state.files.tabs.list.len(), 1);
    assert!(rt.state.files.file.is_none() && !rt.state.can_close_tab());
}

fn rect_of(rt: &Runtime<State>, key: &str) -> Option<[f32; 4]> {
    rt.elements().into_iter().find(|e| e.key.as_deref() == Some(key)).map(|e| e.rect)
}

#[test]
fn the_palette_and_the_list_of_keys_have_the_tabs() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    section(&mut rt, '3');
    command(&mut rt, 'k');
    text(&mut rt, "new tab");
    press(&mut rt, Key::Enter, Mods::default());
    assert_eq!(rt.state.files.tabs.list.len(), 2);
    press(&mut rt, Key::Text("?".into()), Mods::default());
    assert!(tree(&rt).contains("New tab, close the tab"));
}


#[test]
fn a_view_opens_while_a_question_is_answered() {
    let (_dir, mut rt) = agent();
    send(&mut rt, "never end, beside a view");
    wait(&mut rt, |rt| rt.state.app().is_some_and(|a| a.chat.active));
    section(&mut rt, '4');
    click(&mut rt, "view-dataflows");
    let shown = tree(&rt);
    assert!(rt.state.app().unwrap().failure.is_some() && shown.contains("no analysis is open"), "{shown}");
    assert!(rt.state.app().unwrap().chat.active);
    assert_eq!(rt.state.section, Section::Explore);
    end(rt);
}
