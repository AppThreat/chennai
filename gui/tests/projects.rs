//! Several projects in one window: the switcher, what each keeps, where late answers go and the
//! question before one is closed.

mod support;

use chennai::shared::programs::RealPath;
use chennai_gui::state::{Section, State};
use rune::{Key, Mods, Runtime};
use std::sync::mpsc;
use support::*;

/// A window with the projects `alpha` and `beta`, both with findings, on alpha.
fn two() -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    for name in ["alpha", "beta"] {
        let root = dir.path().join(name);
        std::fs::create_dir(&root).unwrap();
        open(&mut rt, scanned(&root));
    }
    command(&mut rt, '1');
    (dir, rt)
}

fn name(rt: &Runtime<State>) -> String {
    rt.state.session().map(|s| s.name().to_string()).unwrap_or_default()
}

fn update(rt: &mut Runtime<State>, change: impl FnOnce(&mut State, &mut rune::Tx) + Send + 'static) {
    rt.state.jobs.handle().unwrap().update(change);
    settle(rt);
}

fn next(rt: &mut Runtime<State>, back: bool) {
    let mods = Mods { ctrl: true, shift: back, ..Mods::default() };
    press(rt, Key::Tab, mods);
}

#[test]
fn each_project_keeps_what_was_looked_at_in_it() {
    let (_dir, mut rt) = two();
    assert_eq!(name(&rt), "alpha");
    assert!(has(&rt, "project-0") && has(&rt, "project-1"));
    update(&mut rt, |s, _| {
        s.go(Section::Findings);
        s.findings.filter.text = "shell".into();
        s.agent.question.text = "not sent yet".into();
    });
    press(&mut rt, Key::Text(" ".into()), Mods::default());
    command(&mut rt, '2');
    assert_eq!(name(&rt), "beta");
    assert!(rt.state.findings.filter.text.is_empty() && rt.state.findings.ticked.is_empty());
    assert!(rt.state.agent.question.text.is_empty());
    section(&mut rt, '3');
    assert_eq!(rt.state.section, Section::Files);
    next(&mut rt, false);
    assert_eq!(name(&rt), "alpha");
    assert_eq!(rt.state.section, Section::Findings);
    assert_eq!(rt.state.findings.filter.text, "shell");
    assert_eq!(rt.state.agent.question.text, "not sent yet");
    next(&mut rt, true);
    assert_eq!((name(&rt).as_str(), rt.state.section), ("beta", Section::Files));
    click(&mut rt, "project-0");
    assert_eq!(name(&rt), "alpha");
}

#[test]
fn a_page_is_scrolled_to_where_it_was_left() {
    let (_dir, mut rt) = two();
    // The code is there a few frames before it is scrolled to the place of the finding.
    let shown = |rt: &Runtime<State>| {
        let doc = &rt.state.findings.doc;
        doc.is_some() && !doc.due(f64::INFINITY) && has(rt, "L1")
    };
    update(&mut rt, |s, _| s.go(Section::Findings));
    wait(&mut rt, shown);
    settle(&mut rt);
    let top = rect(&rt, "L1")[1];
    update(&mut rt, |_, tx| tx.scroll_to_instant(chennai_gui::views::code::KEY, 0.0, 200.0));
    let left = rect(&rt, "L12")[1];
    command(&mut rt, '2');
    update(&mut rt, |s, _| s.go(Section::Findings));
    // Another project does not start where the first one was.
    wait(&mut rt, |rt| shown(rt) && rect(rt, "L1")[1] == top);
    update(&mut rt, |_, tx| tx.scroll_to_instant(chennai_gui::views::code::KEY, 0.0, 40.0));
    command(&mut rt, '1');
    wait(&mut rt, |rt| has(rt, "L12") && rect(rt, "L12")[1] == left);
}

#[test]
fn a_project_that_was_left_before_its_code_was_there_still_shows_its_finding() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    let [alpha, beta] = ["alpha", "beta"].map(|name| {
        let root = dir.path().join(name);
        std::fs::create_dir(&root).unwrap();
        scanned(&root)
    });
    let code = |rt: &Runtime<State>| {
        let doc = &rt.state.findings.doc;
        doc.is_some() && !doc.due(f64::INFINITY) && has(rt, "L1")
    };
    open(&mut rt, alpha);
    update(&mut rt, |s, _| s.go(Section::Findings));
    wait(&mut rt, code);
    settle(&mut rt);
    let centred = rect(&rt, "L1")[1];
    // The code of beta is read while alpha is on screen.
    update(&mut rt, |s, tx| {
        s.opened(beta, tx);
        s.go(Section::Findings);
        s.switch_project(0, tx);
    });
    for _ in 0..30 {
        settle(&mut rt);
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    command(&mut rt, '2');
    wait(&mut rt, code);
    settle(&mut rt);
    assert_eq!(rect(&rt, "L1")[1], centred);
}

#[test]
fn a_late_answer_goes_to_the_project_that_asked() {
    let (_dir, mut rt) = two();
    let (go, wait_for) = mpsc::channel::<()>();
    rt.state.jobs.run(move || wait_for.recv().ok(), |s, _, tx| {
        s.agent.question.text = "an answer for alpha".into();
        s.toast("answered", tx);
    });
    command(&mut rt, '2');
    go.send(()).unwrap();
    wait(&mut rt, |rt| rt.state.toasts.iter().any(|t| t.text == "answered"));
    assert_eq!(name(&rt), "beta");
    assert!(rt.state.agent.question.text.is_empty());
    command(&mut rt, '1');
    assert_eq!(rt.state.agent.question.text, "an answer for alpha");
}

#[test]
fn a_hidden_project_that_asks_waits_at_its_entry() {
    let (dir, mut rt) = two();
    let (answered, rx) = mpsc::channel();
    let asking = dir.path().join("gamma");
    std::fs::create_dir(&asking).unwrap();
    update(&mut rt, move |s, tx| {
        s.hub.open_with(&asking, move |_, host| {
            answered.send(host.confirm("Make the analysis?")).ok();
            Err("given up".to_string())
        });
        s.tick(tx);
    });
    wait(&mut rt, |rt| rt.state.hub.sessions()[2].row().asks);
    assert_eq!(name(&rt), "alpha");
    assert!(!rt.state.modal() && !has(&rt, "answer-yes"), "it took the focus");
    assert!(tree(&rt).contains("Needs you: asks a question"));
    update(&mut rt, |s, tx| {
        s.switch_project(2, tx);
        s.start.begin("gamma".into());
    });
    click(&mut rt, "answer-no");
    assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(10)), Ok(false));
}

#[test]
fn a_project_with_something_running_is_closed_after_a_question() {
    let (_dir, mut rt) = two();
    update(&mut rt, |s, tx| {
        s.app_mut().unwrap().chat.active = true;
        s.tick(tx);
    });
    update(&mut rt, |s, tx| s.shut(tx));
    assert!(tree(&rt).contains("alpha still runs: agent"), "{}", tree(&rt));
    click(&mut rt, "close-no");
    assert_eq!(rt.state.hub.sessions().len(), 2);
    update(&mut rt, |s, tx| s.shut(tx));
    click(&mut rt, "close-yes");
    assert_eq!((rt.state.hub.sessions().len(), name(&rt).as_str()), (1, "beta"));
    assert!(rt.state.ready());
    // Nothing runs here, so nothing is asked.
    update(&mut rt, |s, tx| s.shut(tx));
    assert!(rt.state.hub.sessions().is_empty() && has(&rt, "open-folder"));
}

#[test]
fn several_findings_are_compared_beside_each_other() {
    let (_dir, mut rt) = two();
    update(&mut rt, |s, _| s.go(Section::Findings));
    press(&mut rt, Key::Text(" ".into()), Mods::default());
    press(&mut rt, Key::Down, Mods::default());
    press(&mut rt, Key::Text(" ".into()), Mods::default());
    press(&mut rt, Key::Text("v".into()), Mods::default());
    assert!(has(&rt, "compared-0") && has(&rt, "compared-1") && !has(&rt, "compared-2"));
    assert!(tree(&rt).contains("Untrusted input reaches a redirect"));
    press(&mut rt, Key::Escape, Mods::default());
    // The dialog fades out.
    wait(&mut rt, |rt| !has(rt, "compared-0"));
}

#[test]
fn the_list_says_what_it_does_not_cover_and_what_an_audit_found() {
    let (_dir, mut rt) = two();
    update(&mut rt, |s, _| {
        s.go(Section::Findings);
        let app = s.app_mut().unwrap();
        app.findings.missed = vec!["go".into()];
        app.findings.looking = Some("python".into());
        app.findings.all[0].origin = Some(chennai::agent::finding::Origin::Agent);
        s.refresh();
    });
    let said = tree(&rt);
    assert!(said.contains("Still looking at python. Not analyzed: go."), "{said}");
    assert!(said.contains(", audit") && said.contains("found by an audit"), "{said}");
}

#[test]
fn a_short_window_keeps_the_sections_in_view_beside_many_projects() {
    let dir = tempfile::tempdir().unwrap();
    let size = (860.0, 560.0);
    let mut rt = start_sized(size);
    for name in ["one", "two", "three", "four", "five", "six", "seven", "eight"] {
        let root = dir.path().join(name);
        std::fs::create_dir(&root).unwrap();
        open(&mut rt, scanned(&root));
    }
    for key in ["nav-overview", "nav-workflows", "nav-agent", "open-project", "open-settings"] {
        let [_, y, _, h] = rect(&rt, key);
        assert!(y >= 0.0 && y + h <= size.1, "{key} ends at {}", y + h);
    }
    // One line for each project, which still says what it does.
    assert!(rect(&rt, "project-7")[3] < 30.0);
    assert!(tree(&rt).contains("eight, "), "{}", tree(&rt));
    // The one that is gone to is brought into sight.
    command(&mut rt, '1');
    command(&mut rt, '8');
    let (list, row) = (rect(&rt, "project-list"), rect(&rt, "project-7"));
    assert!(row[1] + 1.0 >= list[1] && row[1] + row[3] <= list[1] + list[3] + 1.0, "{row:?} in {list:?}");
}

#[test]
fn the_projects_of_the_last_time_are_offered_from_the_shared_list() {
    let dir = tempfile::tempdir().unwrap();
    // A project is known by its real path.
    let base = dir.path().real_path().unwrap();
    let file = dir.path().join("gui.json");
    let roots = ["alpha", "beta"].map(|n| base.join(n));
    for root in &roots {
        std::fs::create_dir(root).unwrap();
    }
    chennai::hub::recent::save_to(&dir.path().join("sessions.json"), &roots);
    let mut state = State::default();
    state.remember_in(file.clone());
    assert_eq!((state.last_open.len(), state.settings.recent.len()), (2, 2));
    let mut rt = start(state);
    assert!(has(&rt, "open-last"), "{}", tree(&rt));
    for root in roots.iter().rev() {
        open(&mut rt, scanned(root));
    }
    wait(&mut rt, |rt| rt.state.hub.sessions().len() == 2);
    update(&mut rt, |s, _| s.save_settings());
    let shared = chennai::hub::recent::load_from(&dir.path().join("sessions.json"));
    assert_eq!(shared.open, [roots[1].clone(), roots[0].clone()]);
    // The window's own file does not keep a second list.
    assert!(!std::fs::read_to_string(&file).unwrap().contains("alpha"));
}

#[test]
fn a_message_replaces_the_one_before_of_its_kind_and_two_are_the_most() {
    let (_dir, mut rt) = two();
    update(&mut rt, |s, tx| {
        for n in 0..3 {
            s.toast(format!("The same place, {n}"), tx);
        }
        s.toast("Copied the path", tx);
        s.toast("Copied as Markdown", tx);
    });
    let said: Vec<_> = rt.state.toasts.iter().map(|t| t.text.as_str()).collect();
    assert_eq!(said, ["The same place, 2", "Copied as Markdown"]);
    update(&mut rt, |s, tx| s.toast("A third place", tx));
    assert_eq!(rt.state.toasts.len(), 2);
}

#[test]
fn none_is_not_reported_while_parts_are_still_looked_at() {
    let (_dir, mut rt) = two();
    update(&mut rt, |s, _| {
        s.go(Section::Findings);
        let findings = &mut s.app_mut().unwrap().findings;
        (findings.all, findings.visible) = Default::default();
        // As from when the scan of the whole project is due.
        (findings.looking, findings.complete) = (Some("the rest of the project".into()), false);
        s.refresh();
    });
    let said = tree(&rt);
    assert!(said.contains("No findings yet") && !said.contains("reported nothing"), "{said}");
    update(&mut rt, |s, _| s.go(Section::Overview));
    let said = tree(&rt);
    assert!(said.contains("Not all of the project was looked at yet"), "{said}");
}

#[test]
fn folders_given_by_the_system_join_the_projects_that_are_open() {
    let (dir, mut rt) = two();
    let third = dir.path().join("gamma with spaces");
    std::fs::create_dir(&third).unwrap();
    let given = vec![third.clone(), dir.path().join("not there"), "relative".into()];
    update(&mut rt, move |s, _| chennai_gui::bridge::open_given(s, &given));
    wait(&mut rt, |rt| name(rt) == "gamma with spaces");
    assert_eq!(rt.state.hub.sessions().len(), 3);
    // One that is open already is shown, not opened again.
    let alpha = dir.path().join("alpha");
    update(&mut rt, move |s, _| chennai_gui::bridge::open_given(s, &[alpha]));
    wait(&mut rt, |rt| name(rt) == "alpha");
    assert_eq!(rt.state.hub.sessions().len(), 3);
}
