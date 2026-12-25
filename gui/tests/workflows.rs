//! The Workflows section, over runs of a script that says what a run of chennai says.

#![cfg(unix)]

mod support;

use chennai::hub::{Start, Status};
use chennai_gui::state::workflows::{Content, Item};
use chennai_gui::state::{Section, State};
use rune::{Key, Mods, Runtime};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;
use support::*;

const SCRIPT: &str = r#"#!/bin/sh
what=other
while [ $# -gt 0 ]; do
  case "$1" in scan|audit|patch) what=$1 ;; esac
  [ "$1" = --events ] && events=$2
  [ "$1" = --reports-dir ] && out=$2
  shift
done
say() { echo "$1" >> "$events"; }
echo "looking at the code" 
say '{"v":1,"event":"started","workflow":"'$what'","pid":1}'
if [ "$what" = patch ]; then
  mkdir -p "$out/patches/F"
  printf 'diff --git a/app.go b/app.go\n--- a/app.go\n+++ b/app.go\n@@ -1 +1 @@\n-old line\n+new\tline\n' > "$out/patches/F/fix.patch"
  printf 'The fix was checked.\n' > "$out/patches/F/patches.md"
else
  say '{"v":1,"event":"stage","name":"recon","state":"started"}'
  say '{"v":1,"event":"stage","name":"recon","state":"ended","seconds":3,"tokens":1200,"findings":2}'
  say '{"v":1,"event":"stage","name":"hunt","state":"started"}'
  say '{"v":1,"event":"usage","input_tokens":1000,"output_tokens":234,"weighted_tokens":1234}'
  [ -e "$0.partial" ] || read line
fi
status=done
if [ -e "$0.partial" ]; then
  status=partial
  printf '# Report\n\n## Coverage\n\nThe run is incomplete.\n\n- **Not assessed:** the Go code\n\n## Findings\n\nnone\n' > "$out/report.md"
fi
say '{"v":1,"event":"result","status":"'$status'","summary":""}'
"#;

static OPENED: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn opener(folder: &Path) -> Result<(), String> {
    OPENED.lock().unwrap().push(folder.display().to_string());
    Ok(())
}

/// A window on the Workflows of a project with findings, with the script in place of chennai and
/// one run at a time.
fn window(dir: &Path) -> Runtime<State> {
    let program = dir.join("run.sh");
    std::fs::write(&program, SCRIPT).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let root = dir.join("shop");
    std::fs::create_dir(&root).unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(&root));
    rt.state.opener = opener;
    update(&mut rt, move |s, _| {
        s.hub.set_program(program);
        s.hub.limits.workflows = 1;
        s.go(Section::Workflows);
    });
    rt
}

fn update(rt: &mut Runtime<State>, change: impl FnOnce(&mut State, &mut rune::Tx) + Send + 'static) {
    rt.state.jobs.handle().unwrap().update(change);
    settle(rt);
}

fn letter(rt: &mut Runtime<State>, c: &str) {
    press(rt, Key::Text(c.into()), Mods::default());
}

fn statuses(rt: &Runtime<State>) -> Vec<Status> {
    rt.state.workflows_here().map(|w| w.status).collect()
}

#[test]
fn a_run_is_followed_stopped_queued_and_run_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    assert!(tree(&rt).contains("Nothing has run yet"));
    click(&mut rt, "start-scan");
    letter(&mut rt, "s");
    assert_eq!(statuses(&rt), [Status::Running, Status::Queued]);
    update(&mut rt, |s, _| s.choose_workflow(Item::Now(1)));
    wait(&mut rt, |rt| has(rt, "stage-1") && tree(rt).contains("1,234 tokens"));
    let said = tree(&rt);
    assert!(said.contains("recon: ended, 3 s, 1,200 tokens, 2 findings") && said.contains("hunt: now"), "{said}");
    // The entry of the project says what runs, and the section how many.
    assert!(said.contains("scan: hunt") && said.contains("1 running"), "{said}");

    update(&mut rt, |s, _| s.choose_workflow(Item::Now(2)));
    click(&mut rt, "unqueue");
    assert_eq!(statuses(&rt), [Status::Running]);
    update(&mut rt, |s, _| s.choose_workflow(Item::Now(1)));
    letter(&mut rt, "x");
    wait(&mut rt, |rt| statuses(rt) == [Status::Stopped]);
    letter(&mut rt, "l");
    wait(&mut rt, |rt| tree(rt).contains("looking at the code"));
    press(&mut rt, Key::Escape, Mods::default());
    letter(&mut rt, "o");
    assert!(OPENED.lock().unwrap().iter().any(|f| f.contains("scan")));
    click(&mut rt, "again");
    assert_eq!(statuses(&rt), [Status::Stopped, Status::Running]);
    update(&mut rt, |s, tx| s.stop_workflow(3, tx));
    wait(&mut rt, |rt| statuses(rt).iter().all(|s| s.is_over()));
}

#[test]
fn a_patch_for_each_ticked_finding_is_read_as_a_diff_and_changes_no_code() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    let code = std::fs::read_to_string(dir.path().join("shop/app.go")).unwrap();
    update(&mut rt, |s, _| {
        s.go(Section::Findings);
        let ids: Vec<String> = s.app().unwrap().findings.all.iter().take(2).map(|f| f.id.clone()).collect();
        s.findings.ticked.extend(ids);
    });
    // Without a key of a model nothing that needs one starts.
    letter(&mut rt, "p");
    assert!(rt.state.toasts.iter().any(|t| t.text.contains("no key of a model")));
    update(&mut rt, |s, _| {
        let mut template = s.hub.template().clone();
        (template.config.enabled, template.config.api_key) = (true, None);
        s.hub.set_template(template);
    });
    letter(&mut rt, "p");
    assert_eq!(rt.state.section, Section::Workflows);
    wait(&mut rt, |rt| statuses(rt) == [Status::Done, Status::Done]);
    click(&mut rt, "open-result");
    wait(&mut rt, |rt| has(rt, "patch-file-0"));
    let said = tree(&rt);
    assert!(said.contains("app.go, 1 lines added, 1 removed") && said.contains("The fix was checked."), "{said}");
    click(&mut rt, "copy-file");
    let copied = rt.take_copy_request().as_deref().map(String::from).unwrap_or_default();
    assert!(copied.ends_with("-old line\n+new\tline\n"), "{copied:?}");
    let shown = rt.state.workflows.shown.as_ref().and_then(|s| s.content.clone()).unwrap();
    assert!(matches!(shown.as_ref(), Content::Patch(files, _) if files.len() == 1));
    assert_eq!(std::fs::read_to_string(dir.path().join("shop/app.go")).unwrap(), code);
}

#[test]
fn an_audit_and_a_question_are_asked_for_in_a_dialog() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    update(&mut rt, |s, _| {
        let mut template = s.hub.template().clone();
        template.config.enabled = true;
        s.hub.set_template(template);
    });
    letter(&mut rt, "a");
    text(&mut rt, "command injection");
    click(&mut rt, "ask-budget");
    text(&mut rt, "many");
    assert!(tree(&rt).contains("The budget is a whole number"));
    for _ in 0..4 {
        press(&mut rt, Key::Backspace, Mods::default());
    }
    text(&mut rt, "500000");
    press(&mut rt, Key::Enter, Mods::default());
    assert_eq!(rt.state.workflows_here().map(|w| w.kind.about()).collect::<Vec<_>>(), ["command injection"]);
    letter(&mut rt, "q");
    click(&mut rt, "ask-start");
    assert!(rt.state.workflows.ask.is_some(), "a question needs words");
    press(&mut rt, Key::Escape, Mods::default());
    assert!(rt.state.workflows.ask.is_none());
    update(&mut rt, |s, tx| {
        s.start_workflow(Start::Bom, tx);
    });
    update(&mut rt, |s, tx| {
        s.stop_workflow(1, tx);
        s.stop_workflow(2, tx);
    });
}

#[test]
fn a_run_that_ends_while_another_project_is_looked_at_asks_for_attention() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    letter(&mut rt, "s");
    let other = dir.path().join("other");
    std::fs::create_dir(&other).unwrap();
    open(&mut rt, scanned(&other));
    assert_eq!(rt.state.workflows_here().count(), 0);
    update(&mut rt, |s, tx| s.stop_workflow(1, tx));
    wait(&mut rt, |rt| rt.state.hub.sessions()[0].row().needs_you());
    assert!(tree(&rt).contains("New: "), "{}", tree(&rt));
    command(&mut rt, '1');
    assert!(!rt.state.hub.sessions()[0].row().needs_you());
    assert_eq!(rt.state.workflows_here().count(), 1);
}

#[test]
fn a_partial_run_is_told_apart_from_a_done_one_and_shows_what_it_did_not_cover() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    std::fs::write(dir.path().join("run.sh.partial"), "").unwrap();
    letter(&mut rt, "s");
    wait(&mut rt, |rt| statuses(rt) == [Status::Partial]);
    let said = tree(&rt);
    assert!(said.contains("partial") && said.contains("does not cover everything"), "{said}");
    assert!(!has(&rt, "run-error"));
    click(&mut rt, "open-coverage");
    wait(&mut rt, |rt| tree(rt).contains("the Go code"));
    let shown = rt.state.workflows.shown.as_ref().and_then(|s| s.content.clone()).unwrap();
    let Content::Text(lines) = shown.as_ref() else { panic!("not the text of the report") };
    assert!(lines.iter().all(|l| !l.contains("Findings") && l != "none"), "{lines:?}");
    press(&mut rt, Key::Escape, Mods::default());
    letter(&mut rt, "v");
    assert!(rt.state.workflows.shown.is_some());
    // The same run is told of the same way among the earlier ones.
    update(&mut rt, |s, tx| s.remove_workflow(1, tx));
    wait(&mut rt, |rt| !rt.state.workflows.past.is_empty());
    assert_eq!(rt.state.workflows.past[0].status(), "partial");
    assert!(has(&rt, "open-coverage"), "{}", tree(&rt));
}
