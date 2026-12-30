//! Saving a conversation, a result or findings to a file.

mod support;

use chennai::app::AgentEntry;
use chennai::model::{Cell, Flow, FlowSet, FlowStep, ResultTable};
use chennai_gui::state::{Section, State};
use rune::{Key, Mods, Runtime};
use serde_json::Value;
use std::path::PathBuf;
#[cfg(unix)]
use chennai::engine::Engine;
#[cfg(unix)]
use std::sync::{Arc, Mutex};
use support::*;
#[cfg(unix)]
use support::program;

fn window(number: char) -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    section(&mut rt, number);
    (dir, rt)
}

fn add(rt: &mut Runtime<State>, change: impl FnOnce(&mut State) + Send + 'static) {
    let handle = rt.state.jobs.handle().expect("a connected app");
    handle.update(move |s, _| change(s));
    settle(rt);
}

fn table() -> ResultTable {
    let row = |a: &str, b: &str| [a, b].map(|v| Cell { v: v.into(), k: String::new() }).to_vec();
    ResultTable {
        title: "Calls".into(),
        columns: vec!["Caller".into(), "Calls".into()],
        rows: vec![row("main", "=run|calc"), row("handler", "helper")],
        total: 2,
        offset: 0,
    }
}

fn flows() -> FlowSet {
    let step = |kind: &str, line| FlowStep { kind: kind.into(), line, code: format!("line{line}"), file: "app.go".into(), ..Default::default() };
    let flow = |id| Flow { id, source: "host".into(), sink: "exec".into(), steps: vec![step("source", 4), step("sink", 20)], ..Default::default() };
    FlowSet { title: "Data flows".into(), total: 5, capped: true, flows: vec![flow(1)], ..Default::default() }
}

/// Choose the entry `item` of the menu, save where the dialog is told to, and give the text.
fn save(rt: &mut Runtime<State>, item: &str, file: PathBuf) -> String {
    command(rt, 'e');
    assert!(rt.state.export.menu, "no menu");
    click(rt, item);
    let (_, options) = rt.file_dialog().expect("a save dialog");
    let proposed = options.file_name.clone().unwrap();
    let name = rt.state.session().unwrap().name().replace('.', "");
    assert!(proposed.starts_with(&name), "{proposed}");
    assert!(proposed.ends_with(file.extension().unwrap().to_str().unwrap()), "{proposed}");
    rt.resolve_file_dialog(Some(file.clone())).unwrap();
    // The window hears of the saved file a moment after it is there.
    let said = format!("Exported {}", file.file_name().unwrap().to_str().unwrap());
    wait(rt, |rt| rt.state.toasts.iter().any(|t| t.file && t.text == said));
    std::fs::read_to_string(file).unwrap()
}

#[test]
fn a_table_is_saved_in_each_format_that_fits_it() {
    let (_dir, mut rt) = window('4');
    add(&mut rt, |s| s.explore.add_table("calls", table(), None));
    assert!(has(&rt, "export"), "no button");
    let out = tempfile::tempdir().unwrap();
    let markdown = save(&mut rt, "export-0-md", out.path().join("a.md"));
    assert!(markdown.contains("| main |"), "{markdown}");
    let csv = save(&mut rt, "export-0-csv", out.path().join("a.csv"));
    assert!(csv.contains("main,'=run|calc"), "{csv}");
    let json: Value = serde_json::from_str(&save(&mut rt, "export-0-json", out.path().join("a.json"))).unwrap();
    assert_eq!((json["schema"].as_str(), json["query"].as_str()), (Some("chennai.export.v1"), Some("calls")));
    assert_eq!(json["edges"][1]["to"], "helper");
    let graph = save(&mut rt, "export-0-graphml", out.path().join("a.graphml"));
    assert!(graph.contains("<edge id=\"e1\""), "{graph}");
    // The dialog starts where the last file was saved, and the message offers its folder.
    assert_eq!(rt.state.settings.export_folder.as_deref(), Some(out.path()));
    assert!(rt.state.toasts.iter().any(|t| t.file && t.text == "Exported a.graphml"));
}

#[test]
fn the_rows_of_a_filter_are_offered_beside_all_of_them() {
    let (_dir, mut rt) = window('4');
    add(&mut rt, |s| s.explore.add_table("calls", table(), None));
    command(&mut rt, 'e');
    assert!(!has(&rt, "export-1-csv"));
    press(&mut rt, Key::Escape, Mods::default());
    text(&mut rt, "/");
    click(&mut rt, "table-filter");
    text(&mut rt, "helper");
    wait(&mut rt, |rt| rt.state.explore.table().unwrap().order.len() == 1);
    let out = tempfile::tempdir().unwrap();
    let all = save(&mut rt, "export-0-csv", out.path().join("all.csv"));
    assert!(all.contains("main,") && all.contains("handler,"), "{all}");
    let listed = save(&mut rt, "export-1-csv", out.path().join("listed.csv"));
    assert!(!listed.contains("main,") && listed.contains("handler,"), "{listed}");
}

#[test]
fn flows_are_a_graph_and_say_that_they_were_cut() {
    let (_dir, mut rt) = window('4');
    add(&mut rt, |s| s.explore.add_flows(":flows", flows()));
    let out = tempfile::tempdir().unwrap();
    command(&mut rt, 'e');
    assert!(!has(&rt, "export-0-csv"), "flows have no CSV form");
    press(&mut rt, Key::Escape, Mods::default());
    let graph = save(&mut rt, "export-0-graphml", out.path().join("f.graphml"));
    assert!(graph.contains("<data key=\"g_cut\">true</data>") && graph.contains("line20"), "{graph}");
}

#[test]
fn files_of_flows_say_which_are_set_aside() {
    let (_dir, mut rt) = window('4');
    let mut set = flows();
    let mut other = set.flows[0].clone();
    (other.id, other.steps[1].line) = (2, 21);
    set.flows.push(other);
    add(&mut rt, |s| s.explore.add_flows(":flows", set));
    let handle = rt.state.jobs.handle().unwrap();
    handle.update(|s, tx| {
        s.ask_flow_reason(tx);
        s.explore.flow_reason.as_mut().unwrap().text.text = "no".into();
        s.dismiss_flows_with_reason(tx);
    });
    settle(&mut rt);
    let out = tempfile::tempdir().unwrap();
    command(&mut rt, 'e');
    assert!(tree(&rt).contains("All 2 flows, 1 of them set aside"), "{}", tree(&rt));
    press(&mut rt, Key::Escape, Mods::default());
    let all = save(&mut rt, "export-0-graphml", out.path().join("f.graphml"));
    assert!(all.contains("1 flow here is set aside by a decision."), "{all}");
    let listed = save(&mut rt, "export-1-md", out.path().join("f.md"));
    assert!(listed.contains("1 flow that is set aside by a decision was left out."), "{listed}");
}

#[test]
fn findings_are_saved_all_listed_or_one() {
    let (_dir, mut rt) = window('2');
    assert_eq!(rt.state.section, Section::Findings);
    let out = tempfile::tempdir().unwrap();
    let all = save(&mut rt, "export-0-json", out.path().join("all.json"));
    let all: Value = serde_json::from_str(&all).unwrap();
    assert_eq!(all["findings"].as_array().unwrap().len(), 3);
    assert_eq!(all["leftOut"][0], "Generated code was not looked at.");
    let one = save(&mut rt, "export-1-md", out.path().join("one.md"));
    assert!(one.contains("shell command") && !one.contains("redirect"), "{one}");
}

#[test]
fn a_dialog_that_is_closed_writes_nothing_and_a_failure_says_why() {
    let (_dir, mut rt) = window('2');
    command(&mut rt, 'e');
    click(&mut rt, "export-0-md");
    rt.resolve_file_dialog(None).unwrap();
    settle(&mut rt);
    assert!(rt.state.toasts.is_empty() && rt.state.settings.export_folder.is_none());
    command(&mut rt, 'e');
    click(&mut rt, "export-0-md");
    let out = tempfile::tempdir().unwrap();
    rt.resolve_file_dialog(Some(out.path().join("no/such/a.md"))).unwrap();
    wait(&mut rt, |rt| rt.state.toasts.iter().any(|t| t.text.starts_with("The export was not saved: ")));
}

#[test]
fn where_there_is_nothing_to_save_that_is_said() {
    let (_dir, mut rt) = window('4');
    command(&mut rt, 'e');
    assert!(!rt.state.export.menu);
    assert!(rt.state.toasts.iter().any(|t| t.text == "There is nothing here to export"));
    // The button of the page that was left may still be fading out.
    assert!(!rt.elements().iter().any(|e| e.key.as_deref() == Some("export") && !e.exiting));
}

#[test]
fn a_conversation_is_saved_without_its_tools_and_reasoning() {
    let (_dir, mut rt) = window('7');
    add(&mut rt, |s| {
        if let Some(app) = s.app_mut() {
            app.agent_enabled = true;
            app.chat.transcript.extend([
                AgentEntry::UserQuery("Where is the input read?".into()),
                AgentEntry::Thinking("secretreasoning".into()),
                AgentEntry::ToolCall {
                    _id: "1".into(),
                    name: "atom_eval".into(),
                    input: serde_json::json!({"code": "toolinput"}),
                    result: Some("toolresult".into()),
                    is_error: false,
                },
                AgentEntry::Text("In handler, with token ghp_abcdefghijklmnopqrstuvwxyz0123456789.".into()),
            ]);
        }
        s.refresh();
    });
    assert_eq!(rt.state.section, Section::Agent);
    let out = tempfile::tempdir().unwrap();
    for (item, file) in [("export-0-md", "c.md"), ("export-0-json", "c.json")] {
        let text = save(&mut rt, item, out.path().join(file));
        assert!(text.contains("Where is the input read?") && text.contains("In handler"), "{text}");
        for hidden in ["secretreasoning", "toolinput", "toolresult", "atom_eval", "ghp_abc"] {
            assert!(!text.contains(hidden), "{hidden} in {text}");
        }
    }
}

/// An engine that no longer has any result, so that each has to be asked for with a rerun. With
/// `old` it does not know the requests of an export at all.
#[cfg(unix)]
fn engine(dir: &std::path::Path, old: bool) -> Arc<Mutex<Engine>> {
    let script = dir.join("engine");
    let answer = if old {
        r#"printf '{"id":%s,"ok":false,"error":"unknown command: raw"}\n' $id"#
    } else {
        r#"case "$line" in
             *'"rerun":true'*) printf '{"id":%s,"ok":true,"data":{"result":[{"_label":"CALL","id":7,"code":"exec(x)"}]}}\n' $id ;;
             *) printf '{"id":%s,"ok":true,"data":{"kept":false}}\n' $id ;;
           esac"#
    };
    let text = format!("#!/bin/sh\nwhile read -r line; do id=${{line#*\\\"id\\\":}}; id=${{id%%[,\\}}]*}}; {answer}\ndone\n");
    program::write(&script, text);
    // The program enters a context at its start, and the engine is started in one.
    chennai::shared::context::ProjectContext::user().enter();
    Arc::new(Mutex::new(Engine::spawn(&script, None, &[]).unwrap()))
}

/// Explore with the table of an evaluated expression.
#[cfg(unix)]
fn evaluated(old: bool) -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut asked = project(dir.path());
    asked.driver.app.engine = Some(engine(dir.path(), old));
    asked.driver.app.finish_scan(Ok(chennai::findings::Outcome { findings: vec![], left_out: vec![], complete: true }));
    let mut rt = start(State::default());
    open(&mut rt, asked);
    section(&mut rt, '4');
    add(&mut rt, |s| {
        let mut table = table();
        table.title = "REPL: atom.call".into();
        table.rows.truncate(1);
        table.total = 1;
        s.explore.add_table("atom.call", table, None);
    });
    (dir, rt)
}

#[cfg(unix)]
#[test]
fn an_expression_is_evaluated_again_only_when_that_was_said() {
    let (_dir, mut rt) = evaluated(false);
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("e.json");
    for confirm in ["export-cancel", "export-evaluate"] {
        command(&mut rt, 'e');
        click(&mut rt, "export-0-json");
        rt.resolve_file_dialog(Some(file.clone())).unwrap();
        wait(&mut rt, |rt| has(rt, "export-evaluate"));
        assert!(!file.exists());
        click(&mut rt, confirm);
        wait(&mut rt, |rt| rt.state.export.again.is_none());
    }
    wait(&mut rt, |_| file.exists());
    let json: Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    assert_eq!(json["result"][0]["code"], "exec(x)");
}

#[cfg(unix)]
#[test]
fn an_older_engine_is_named_and_nothing_is_written() {
    let (_dir, mut rt) = evaluated(true);
    let out = tempfile::tempdir().unwrap();
    command(&mut rt, 'e');
    click(&mut rt, "export-0-json");
    rt.resolve_file_dialog(Some(out.path().join("e.json"))).unwrap();
    wait(&mut rt, |rt| rt.state.toasts.iter().any(|t| t.text.contains("older than the window")));
    assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 0);
}

#[test]
fn the_menu_is_used_with_the_keyboard_alone() {
    let (_dir, mut rt) = window('2');
    command(&mut rt, 'e');
    press(&mut rt, Key::Down, Mods::default());
    press(&mut rt, Key::Enter, Mods::default());
    let (_, options) = rt.file_dialog().expect("a save dialog");
    assert!(options.file_name.as_ref().is_some_and(|n| n.ends_with(".md") || n.ends_with(".json")));
}
