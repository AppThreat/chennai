//! Notifications, sent to a list in place of the system: when one is sent, what it says and where a
//! click on it goes. No test shows a real one.

mod support;
#[path = "support/model.rs"]
mod model;

use chennai_gui::state::notify::{Note, Notifier};
use chennai_gui::state::settings::Notifications;
use chennai_gui::state::{Section, State};
use rune::Runtime;
use std::sync::{Arc, Mutex};
use support::*;

/// What would have been shown.
#[derive(Default)]
struct Sent(Mutex<Vec<Note>>);

impl Notifier for Sent {
    fn send(&self, note: Note) {
        self.0.lock().unwrap().push(note);
    }
}

fn window() -> (Arc<Sent>, Runtime<State>) {
    let sent = Arc::new(Sent::default());
    let mut state = State::default();
    state.notifier = sent.clone();
    (sent, start(state))
}

fn notes(sent: &Sent) -> Vec<(String, String)> {
    sent.0.lock().unwrap().iter().map(|n| (n.title.clone(), n.body.clone())).collect()
}

fn update(rt: &mut Runtime<State>, change: impl FnOnce(&mut State, &mut rune::Tx) + Send + 'static) {
    rt.state.jobs.handle().unwrap().update(change);
    settle(rt);
}

/// Let the time pass for which an event waits for others.
fn pass(rt: &mut Runtime<State>) {
    for _ in 0..40 {
        rt.frame(0.1);
    }
}

fn shop(rt: &mut Runtime<State>, dir: &std::path::Path) {
    let root = dir.join("shop");
    std::fs::create_dir(&root).unwrap();
    open(rt, scanned(&root));
}

fn break_analysis(rt: &mut Runtime<State>) {
    update(rt, |s, tx| {
        s.app_mut().unwrap().findings.progress = chennai::findings::Progress::Failed("the engine is gone".into());
        s.tick(tx);
    });
}

#[test]
fn a_failed_analysis_is_told_only_while_the_window_is_not_in_front() {
    let dir = tempfile::tempdir().unwrap();
    let (sent, mut rt) = window();
    shop(&mut rt, dir.path());
    rt.window_focus(false);
    settle(&mut rt);
    break_analysis(&mut rt);
    assert!(notes(&sent).is_empty(), "it waits for what comes with it");
    pass(&mut rt);
    assert_eq!(notes(&sent), [("shop".to_string(), "The analysis failed".to_string())]);
    // What stays broken is not told again.
    update(&mut rt, |s, tx| s.tick(tx));
    pass(&mut rt);
    assert_eq!(notes(&sent).len(), 1);
}

#[test]
fn nothing_is_told_in_front_after_coming_back_or_when_turned_off() {
    let dir = tempfile::tempdir().unwrap();
    for case in ["in front", "came back", "off"] {
        let (sent, mut rt) = window();
        let dir = dir.path().join(case.replace(' ', "-"));
        std::fs::create_dir(&dir).unwrap();
        shop(&mut rt, &dir);
        if case != "in front" {
            rt.window_focus(false);
        }
        if case == "off" {
            update(&mut rt, |s, tx| s.set_notifications(false, tx));
            assert_eq!(rt.state.settings.notifications, Notifications::Off);
        }
        break_analysis(&mut rt);
        if case == "came back" {
            rt.window_focus(true);
        }
        pass(&mut rt);
        assert!(notes(&sent).is_empty(), "{case}: {:?}", notes(&sent));
    }
}

#[test]
fn an_answer_of_the_agent_is_told_without_its_words_and_a_click_goes_to_it() {
    let dir = tempfile::tempdir().unwrap();
    let (sent, mut rt) = window();
    let mut project = scanned(dir.path());
    let address = model::server();
    let (openai, name) = (Some("openai"), Some("made-up"));
    let config = chennai::config::Config::load_with_base_url(openai, name, name, Some(&address), true, None, false, None, None, None);
    let mut core = chennai::app::App::new(None, "demo".into(), Default::default(), None);
    std::mem::swap(&mut core, &mut project.driver.app);
    core.enable_agent();
    core.waker = rt.state.waker.clone();
    let reports = dir.path().join(".chen/chennai-reports");
    project.driver = chennai::driver::Driver::new(core, config, Some(dir.path().display().to_string()), reports);
    open(&mut rt, project);
    rt.window_focus(false);
    update(&mut rt, |s, tx| {
        s.ask("read the file app.go please", tx);
    });
    wait(&mut rt, |_| !notes(&sent).is_empty());
    let note = sent.0.lock().unwrap()[0].clone();
    assert_eq!(note.body, "The agent has answered");
    assert_eq!(note.target.page, Section::Agent);
    assert!(note.target.chat.is_some());

    update(&mut rt, |s, _| s.go(Section::Overview));
    let target = note.target;
    update(&mut rt, move |s, tx| s.come_to(target, tx));
    assert_eq!(rt.state.section, Section::Agent);
}

/// Runs need a script in the place of chennai, which is a shell script.
#[cfg(unix)]
mod runs {
    use super::*;
    use chennai::hub::{Start, Status};

    const SCRIPT: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
  [ "$1" = --events ] && events=$2
  shift
done
echo '{"v":1,"event":"started","workflow":"scan","pid":1}' >> "$events"
while [ ! -e "$0.go" ]; do sleep 0.02; done
echo '{"v":1,"event":"result","status":"done","summary":""}' >> "$events"
"#;

    #[test]
    fn runs_that_end_together_are_one_notification_that_leads_to_their_project() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("run.sh");
        crate::support::program::write(&program, SCRIPT);
        let (sent, mut rt) = window();
        shop(&mut rt, dir.path());
        update(&mut rt, |s, tx| {
            s.hub.set_program(program);
            s.hub.limits.workflows = 2;
            s.start_workflow(Start::Scan, tx);
            s.start_workflow(Start::Scan, tx);
        });
        let other = dir.path().join("other");
        std::fs::create_dir(&other).unwrap();
        open(&mut rt, scanned(&other));
        rt.window_focus(false);
        std::fs::write(dir.path().join("run.sh.go"), "").unwrap();
        wait(&mut rt, |rt| rt.state.hub.workflows().iter().all(|w| w.status == Status::Done));
        pass(&mut rt);
        let line = "Scan done, 0 findings";
        assert_eq!(notes(&sent), [("shop".to_string(), format!("{line}\n{line}"))]);

        let target = sent.0.lock().unwrap()[0].target;
        rt.window_focus(true);
        update(&mut rt, move |s, tx| s.come_to(target, tx));
        assert_eq!(rt.state.section, Section::Workflows);
        assert_eq!(rt.state.session().unwrap().name(), "shop");
        assert!(rt.state.chosen_workflow().is_some_and(|c| c == chennai_gui::state::workflows::Item::Now(target.run.unwrap())));
    }
}
