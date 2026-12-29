use super::*;
use crate::model::Summary;
use std::time::Duration;

fn template() -> Template {
    let mut config = Config::load(None, None, None);
    config.enabled = false;
    config.debug = false;
    Template::new(config)
}

fn hub(engines: usize) -> (Hub, mpsc::Receiver<()>) {
    let (tx, woken) = mpsc::channel();
    let tx = Mutex::new(tx);
    let waker = Waker::new(move || {
        if let Ok(tx) = tx.lock() {
            tx.send(()).ok();
        }
    });
    let limits = Limits { engines, engine_memory_percent: 100, analyzers: 1, model_calls: 4, workflows: 2, conversations: 4 };
    (Hub::new(template(), limits, waker), woken)
}

/// A session without an analysis, for what needs no engine.
fn add(hub: &mut Hub, dir: &Path) -> SessionId {
    let reserved = hub.reserve(dir);
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.waker = reserved.waker.clone();
    let driver = Driver::new(app, template().config, None, dir.join("reports"));
    hub.adopt(reserved, driver)
}

fn projects(names: &[&str]) -> (tempfile::TempDir, Vec<PathBuf>) {
    let dir = tempfile::tempdir().unwrap();
    let paths = names.iter().map(|name| dir.path().join(name)).collect::<Vec<_>>();
    paths.iter().for_each(|path| std::fs::create_dir_all(path).unwrap());
    (dir, paths)
}

#[test]
fn sessions_are_switched_by_place_by_step_and_back() {
    let (_dir, paths) = projects(&["a", "b", "c"]);
    let (mut hub, _woken) = hub(4);
    for path in &paths {
        add(&mut hub, path);
    }
    assert_eq!(hub.current_index(), 0);
    hub.switch_to(2);
    hub.switch_back();
    assert_eq!(hub.current_index(), 0);
    hub.switch_by(-1);
    assert_eq!(hub.current_index(), 2);
    hub.switch_to(9);
    assert_eq!(hub.current_index(), 2);
    let names: Vec<&str> = hub.sessions().iter().map(Session::name).collect();
    assert_eq!(names, ["a", "b", "c"]);
}

#[test]
fn a_second_session_of_one_project_has_a_name_of_its_own() {
    let (_dir, paths) = projects(&["a"]);
    let (mut hub, _woken) = hub(4);
    add(&mut hub, &paths[0]);
    add(&mut hub, &paths[0]);
    assert_eq!(hub.sessions()[1].name(), "a#2");
}

#[test]
fn closing_keeps_the_session_that_is_looked_at() {
    let (_dir, paths) = projects(&["a", "b", "c"]);
    let (mut hub, _woken) = hub(4);
    let ids: Vec<SessionId> = paths.iter().map(|p| add(&mut hub, p)).collect();
    hub.switch_to(2);
    hub.close(0);
    assert_eq!(hub.current().map(|s| s.id), Some(ids[2]));
    hub.close(hub.current_index());
    assert_eq!(hub.current().map(|s| s.id), Some(ids[1]));
}

#[test]
fn a_hidden_session_is_looked_after_only_when_its_threads_call() {
    let (_dir, paths) = projects(&["a", "b"]);
    let (mut hub, woken) = hub(4);
    add(&mut hub, &paths[0]);
    add(&mut hub, &paths[1]);
    hub.tick();
    hub.tick();
    let task = crate::app::BgTaskInfo { name: "atom".into(), status: crate::app::BgStatus::Running };
    let waker = {
        let State::Open(driver) = &mut hub.sessions[1].state else { panic!() };
        driver.app.bg_progress.lock().unwrap().push(task);
        driver.app.init_phase = InitPhase::Starting;
        driver.app.waker.clone()
    };
    assert!(!hub.tick(), "nothing called for it");
    assert_eq!(hub.sessions()[1].row().working, None);
    while woken.try_recv().is_ok() {}
    waker.wake();
    woken.recv_timeout(Duration::from_secs(1)).expect("the waker of all sessions");
    assert!(hub.tick());
    assert_eq!(hub.sessions()[1].row().working, Some("making the analysis"));
    assert_eq!(hub.at_work(), [("b".to_string(), "making the analysis")]);

    let State::Open(driver) = &mut hub.sessions[1].state else { panic!() };
    driver.app.init_phase = InitPhase::Ready;
    waker.wake();
    assert!(hub.tick());
    assert!(hub.sessions()[1].row().needs_you(), "it ended while it was hidden");
    hub.switch_to(1);
    hub.tick();
    assert!(!hub.sessions()[1].row().needs_you());
}

#[test]
fn a_question_of_a_hidden_session_waits_for_its_session() {
    let (_dir, paths) = projects(&["a", "b"]);
    let (mut hub, _woken) = hub(4);
    add(&mut hub, &paths[0]);
    add(&mut hub, &paths[1]);
    let (reply, answer) = mpsc::channel();
    hub.sessions[1].state = State::Asking("Make it?".into(), reply);
    hub.sessions[1].look(false, &[]);
    assert!(hub.sessions()[1].row().asks);
    // The keys of the current session answer nothing here.
    hub.answer(true);
    assert!(answer.try_recv().is_err());
    hub.switch_to(1);
    hub.answer(true);
    assert!(answer.try_recv().unwrap());
}

#[test]
fn an_interface_starts_a_project_its_own_way_and_its_question_waits_in_the_session() {
    let (_dir, paths) = projects(&["a"]);
    let (mut hub, woken) = hub(4);
    let (said, answer) = mpsc::channel();
    hub.open_with(&paths[0], move |_, host| {
        said.send(host.confirm("Make it?")).ok();
        Err("given up".to_string())
    });
    let next = |hub: &mut Hub| {
        woken.recv_timeout(Duration::from_secs(10)).expect("a wake");
        hub.tick();
    };
    while !hub.sessions()[0].row().asks {
        next(&mut hub);
    }
    hub.answer(true);
    assert!(answer.recv_timeout(Duration::from_secs(10)).unwrap());
    while !matches!(hub.sessions()[0].state, State::Failed(_)) {
        next(&mut hub);
    }
    assert!(hub.driver_mut(0).is_none());
    hub.close(0);
    assert!(hub.take_closing().into_iter().all(|ending| ending.join().is_ok()));
}

#[test]
fn the_palette_finds_other_sessions() {
    let (_dir, paths) = projects(&["a", "b"]);
    let (mut hub, _woken) = hub(4);
    add(&mut hub, &paths[0]);
    let id = add(&mut hub, &paths[1]);
    hub.tick();
    let entries = hub.elsewhere();
    assert!(entries.iter().any(|(name, _, request)| name == "session b" && *request == Request::Switch(id)));
    assert!(!entries.iter().any(|(name, ..)| name == "session a"));
    assert_eq!(hub.act(Request::Switch(id)), None);
    assert_eq!(hub.current_index(), 1);
    assert_eq!(hub.act(Request::List), Some(Request::List));
}

#[test]
fn an_engine_that_could_not_be_opened_again_is_tried_at_the_next_look() {
    let (_dir, paths) = projects(&["a", "b"]);
    let (mut hub, _woken) = hub(4);
    add(&mut hub, &paths[0]);
    add(&mut hub, &paths[1]);
    let State::Open(driver) = &mut hub.sessions[1].state else { panic!() };
    driver.app.engine_slept = true;
    driver.app.init_phase = InitPhase::Ready;
    let task = crate::app::BgStatus::Failed("made up".into());
    driver.app.bg_progress.lock().unwrap().push(crate::app::BgTaskInfo { name: "engine".into(), status: task });
    hub.switch_to(1);
    let State::Open(driver) = &hub.sessions[1].state else { panic!() };
    assert!(driver.app.init_phase == InitPhase::Starting && driver.app.bg_progress.lock().unwrap().is_empty());
}

#[test]
fn names_of_sessions_are_told_apart_and_work_is_known_by_session() {
    let (_dir, paths) = projects(&["x/app", "y/app", "q"]);
    let (mut hub, _woken) = hub(4);
    for path in [&paths[0], &paths[1], &paths[2], &paths[2], &paths[2]] {
        add(&mut hub, path);
    }
    let names: Vec<&str> = hub.sessions().iter().map(Session::name).collect();
    assert_eq!(names, ["app", "y/app", "q", "q#2", "q#3"]);
    hub.close(3);
    add(&mut hub, &paths[2]);
    assert_eq!(hub.sessions().last().map(Session::name), Some("q#2"));
    assert!(hub.sessions().iter().all(|s| !hub.loses_work(s.id)));
    let State::Open(driver) = &mut hub.sessions[1].state else { panic!() };
    driver.app.chat.active = true;
    let busy: Vec<bool> = hub.sessions().iter().map(|s| hub.loses_work(s.id)).collect();
    assert_eq!(busy, [false, true, false, false, false]);
}

#[test]
fn a_line_of_the_repl_asks_for_a_workflow() {
    let start = |line| parse_command(line).map(|r| r.map(|r| match r {
        Request::Start(start) => format!("{start:?}"),
        other => format!("{other:?}"),
    }));
    assert_eq!(start(":run scan"), Some(Ok("Scan".into())));
    assert_eq!(start(":run ask where is it"), Some(Ok("Question(\"where is it\")".into())));
    assert_eq!(
        start(":run audit --budget 500 the login"),
        Some(Ok("Audit { objective: Some(\"the login\"), token_budget: Some(500) }".into()))
    );
    for (line, what) in [(":review", ""), (":review 26", "26"), (":run review main..x", "main..x")] {
        assert_eq!(start(line), Some(Ok(format!("Review({what:?})"))));
    }
    assert_eq!(start(":reviews"), None);
    assert_eq!(start(":workflows"), Some(Ok("Workflows".into())));
    assert!(matches!(start(":run"), Some(Err(_))));
    assert!(matches!(start(":run audit --budget many"), Some(Err(_))));
    assert_eq!(start(":running"), None);
    assert_eq!(start("run the scan for me"), None);
}

/// Workflows run a script here in place of chennai.
#[cfg(unix)]
mod workflows {
    use super::*;

    /// A hub of one session whose scans do what `script` says, with `$events` at hand.
    fn scripted(script: &str, at_once: usize) -> (tempfile::TempDir, Hub, mpsc::Receiver<()>) {
        let (dir, paths) = projects(&["a"]);
        let (mut hub, woken) = hub(4);
        add(&mut hub, &paths[0]);
        let program = dir.path().join("run.sh");
        let find = "while [ $# -gt 0 ]; do [ \"$1\" = --events ] && events=$2; shift; done\n\
                    say() { echo \"$1\" >> \"$events\"; }";
        crate::test_program::write(&program, format!("#!/bin/sh\n{find}\n{script}\n"));
        hub.set_program(program);
        hub.limits.workflows = at_once;
        (dir, hub, woken)
    }

    const STARTED: &str = r#"say '{"v":1,"event":"started","workflow":"scan","pid":1}'"#;
    const DONE: &str = r#"say '{"v":1,"event":"result","status":"done","summary":""}'"#;

    fn until(hub: &mut Hub, woken: &mpsc::Receiver<()>, done: impl Fn(&Hub) -> bool) {
        let end = std::time::Instant::now() + Duration::from_secs(30);
        while !done(hub) {
            assert!(std::time::Instant::now() < end, "{:?}", statuses(hub));
            let _ = woken.recv_timeout(Duration::from_millis(100));
            hub.tick();
        }
    }

    fn statuses(hub: &Hub) -> Vec<Status> {
        hub.workflows().iter().map(|w| w.status).collect()
    }

    fn over(hub: &Hub) -> bool {
        hub.workflows().iter().all(|w| w.status.is_over())
    }

    #[test]
    fn workflows_wait_for_their_turn_and_keep_what_they_said() {
        let stage = r#"say '{"v":1,"event":"stage","name":"rules","state":"started"}'"#;
        let (_dir, mut hub, woken) = scripted(&format!("{STARTED}\n{stage}\nread line\n{DONE}"), 1);
        hub.start(0, Start::Scan).unwrap();
        assert!(hub.start(0, Start::Scan).unwrap().contains("queued"));
        assert_eq!(statuses(&hub), [Status::Running, Status::Queued]);
        until(&mut hub, &woken, |hub| hub.workflows()[0].record.now() == "rules");
        assert_eq!(hub.sessions()[0].row().working, Some("scan"));
        assert_eq!(hub.at_work().len(), 2);
        // Told to stop, the script reads its line and ends well, which is a stop all the same.
        let first = hub.workflows()[0].number;
        hub.stop(first);
        until(&mut hub, &woken, |hub| hub.workflows()[1].record.now() == "rules");
        assert_eq!(statuses(&hub), [Status::Stopped, Status::Running]);
        let folder = hub.workflows()[0].folder.clone();
        assert_eq!(workflow::Record::read(&folder).unwrap().stages[0].name, "rules");
        hub.end();
        assert!(over(&hub));
    }

    #[test]
    fn several_findings_get_a_patch_each() {
        use crate::agent::finding::Severity;
        let (_dir, mut hub, _woken) = scripted(&format!("{STARTED}\nread line\n{DONE}"), 1);
        hub.template.config.enabled = true;
        hub.template.system_prompt = Some("made-up.txt".into());
        let found = [1, 2].map(|line| {
            crate::findings::tests::finding("Input", ("a.go", line), Severity::High, &[("a.go", line, "run()")])
        });
        let State::Open(driver) = &mut hub.sessions[0].state else { panic!() };
        driver.app.findings.all.extend(found.clone());
        let ids = found.map(|f| f.id);
        assert!(hub.patch(0, &["F-none".into(), ids[0].clone()]).unwrap_err().contains("F-none"));
        assert!(hub.workflows().is_empty());
        assert!(hub.patch(0, &ids).unwrap().starts_with("2 patches"));
        assert_eq!(statuses(&hub), [Status::Running, Status::Queued]);
        assert!(hub.patch(0, &ids[..1]).unwrap().ends_with("--system-prompt is not used by it"));
        hub.end();
    }

    #[test]
    fn the_atom_that_a_run_made_goes_when_it_is_over() {
        let (_dir, mut hub, woken) = scripted(&format!("{STARTED}\nread line\n{DONE}"), 1);
        hub.start(0, Start::Scan).unwrap();
        until(&mut hub, &woken, |hub| hub.workflows()[0].record.workflow == "scan");
        let made = hub.workflows()[0].folder.join(crate::bom::atom_gen::ATOM_FILENAME);
        std::fs::write(&made, "large").unwrap();
        hub.end();
        assert!(over(&hub) && !made.exists());
    }

    #[test]
    fn a_run_that_did_not_cover_everything_is_partial_now_and_later() {
        let result = r#"say '{"v":1,"event":"result","status":"partial","summary":""}'"#;
        let (_dir, mut hub, woken) = scripted(&format!("{STARTED}\n{result}"), 1);
        hub.start(0, Start::Scan).unwrap();
        until(&mut hub, &woken, over);
        assert_eq!(statuses(&hub), [Status::Partial]);
        let number = hub.workflows()[0].number;
        assert!(hub.remove(number));
        hub.load_past(0);
        until(&mut hub, &woken, |hub| !hub.past(0).is_empty());
        assert_eq!(hub.past(0)[0].status(), "partial");
    }

    #[test]
    fn an_earlier_run_is_told_by_its_time_and_what_it_was_asked() {
        let (_dir, mut hub, woken) = scripted(&format!("{STARTED}\nread line"), 1);
        let mut template = hub.template().clone();
        template.config.enabled = true;
        hub.set_template(template);
        let objective = Some("how is a\nlogin checked?".to_string());
        hub.start(0, Start::Audit { objective, token_budget: None }).unwrap();
        until(&mut hub, &woken, |hub| hub.workflows()[0].record.pid != 0);
        let folder = hub.workflows()[0].folder.clone();
        // While it is followed, another interface is told so.
        assert!(super::workflow::is_followed(&folder));
        hub.stop(hub.workflows()[0].number);
        until(&mut hub, &woken, over);
        assert!(!super::workflow::is_followed(&folder));
        hub.remove(hub.workflows()[0].number);
        hub.load_past(0);
        until(&mut hub, &woken, |hub| !hub.past(0).is_empty());
        let past = hub.past(0).remove(0);
        assert_eq!((past.kind(), past.about().as_str()), ("audit", "how is a login checked?"));
        assert!(past.when().starts_with("today "), "{}", past.when());
    }

    #[test]
    fn a_run_is_not_followed_any_more_while_a_program_that_starts_has_a_copy_of_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        let lock = super::workflow::running_lock(dir.path()).unwrap();
        let copy = lock.0.try_clone().unwrap();
        assert!(super::workflow::is_followed(dir.path()));
        drop(lock);
        assert!(!super::workflow::is_followed(dir.path()));
        drop(copy);
    }

    #[test]
    fn a_time_is_said_in_words() {
        let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 25).unwrap();
        let said = |name| super::when(name, today);
        assert_eq!(said("20261225-041205-patch-1-2"), "today 04:12");
        assert_eq!(said("20261224-041205-patch-1-2"), "24 Dec 04:12");
        assert_eq!(said("20251231-235900-scan-1-1"), "31 Dec 2025 23:59");
        assert_eq!(said("something"), "something");
    }

    #[test]
    fn a_run_that_dies_says_how_and_can_be_run_again() {
        let (_dir, mut hub, woken) = scripted(&format!("{STARTED}\nexit 7"), 2);
        hub.start(0, Start::Scan).unwrap();
        until(&mut hub, &woken, over);
        assert_eq!(statuses(&hub), [Status::Failed]);
        let why = hub.workflows()[0].record.error.clone().unwrap();
        assert!(why.contains("status 7"), "{why}");
        let number = hub.workflows()[0].number;
        hub.again(number).unwrap();
        assert_ne!(hub.workflows()[0].folder, hub.workflows()[1].folder);
        assert!(hub.remove(number));
        until(&mut hub, &woken, over);
        // The one that was removed is still found on disk.
        hub.load_past(0);
        until(&mut hub, &woken, |hub| !hub.past(0).is_empty());
        assert_eq!(hub.past(0).iter().map(|p| p.status()).collect::<Vec<_>>(), ["failed"]);
    }

    #[test]
    fn closing_a_session_ends_its_workflows() {
        let (dir, mut hub, woken) = scripted(&format!("{STARTED}\nsleep 60 &\necho $! > \"$events.pid\"\nwait"), 2);
        add(&mut hub, &dir.path().join("a"));
        hub.start(0, Start::Scan).unwrap();
        let folder = hub.workflows()[0].folder.clone();
        let pid_file = folder.join("events.jsonl.pid");
        until(&mut hub, &woken, |_| std::fs::read_to_string(&pid_file).is_ok_and(|t| t.ends_with('\n')));
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        hub.close(0);
        assert!(hub.workflows().is_empty());
        hub.end();
        let runs = || std::process::Command::new("/bin/kill").args(["-0", pid.trim()]).output().unwrap();
        assert!(!runs().status.success(), "what the run started still runs");
    }

    #[test]
    fn a_closed_session_makes_room_for_what_waits_and_a_run_that_cannot_start_takes_none() {
        let (dir, mut hub, woken) = scripted(&format!("{STARTED}\nread line\n{DONE}"), 1);
        add(&mut hub, &dir.path().join("a"));
        hub.start(0, Start::Scan).unwrap();
        hub.start(1, Start::Scan).unwrap();
        assert_eq!(statuses(&hub), [Status::Running, Status::Queued]);
        hub.close(0);
        assert_eq!(statuses(&hub), [Status::Running]);
        hub.end();

        hub.set_program(dir.path().join("no-such-program"));
        hub.start(0, Start::Scan).unwrap();
        hub.start(0, Start::Scan).unwrap();
        until(&mut hub, &woken, over);
        assert!(statuses(&hub)[1..].iter().all(|s| *s == Status::Failed), "{:?}", statuses(&hub));
    }

    #[test]
    fn a_command_of_a_hidden_session_that_waited_is_taken_by_the_tick() {
        let (dir, mut hub, _woken) = scripted(&format!("{STARTED}\nread line\n{DONE}"), 2);
        add(&mut hub, &dir.path().join("a"));
        let State::Open(driver) = &mut hub.sessions[1].state else { panic!() };
        driver.app.requested = Some(Request::Start(Start::Scan));
        hub.tick();
        assert_eq!(hub.workflows().iter().map(|w| w.session).collect::<Vec<_>>(), [hub.sessions()[1].id]);
        hub.end();
    }

    #[test]
    fn only_the_newest_runs_that_were_sealed_are_listed() {
        let (dir, mut hub, woken) = scripted(&format!("{STARTED}\n{DONE}"), 2);
        let State::Open(driver) = &hub.sessions()[0].state else { panic!() };
        let runs = driver.reports_dir().join(workflow::RUNS);
        hub.start(0, Start::Scan).unwrap();
        until(&mut hub, &woken, over);
        let ran = hub.workflows()[0].folder.clone();
        hub.remove(hub.workflows()[0].number);
        // Folders that a project can bring: events without a seal, a pipe, a huge file.
        let planted = runs.join("99999999-planted");
        std::fs::create_dir_all(&planted).unwrap();
        std::fs::write(planted.join(workflow::EVENTS), DONE).unwrap();
        std::fs::write(planted.join(workflow::RECORD), "{\"result\":\"done\"}").unwrap();
        let pipe = runs.join("99999998-pipe");
        std::fs::create_dir_all(&pipe).unwrap();
        let made = std::process::Command::new("mkfifo").arg(pipe.join(workflow::RECORD)).status().unwrap();
        assert!(made.success());
        std::os::unix::fs::symlink(&ran, runs.join("99999997-link")).unwrap();
        hub.load_past(0);
        until(&mut hub, &woken, |hub| !hub.past(0).is_empty());
        assert_eq!(hub.past(0).iter().map(|p| p.folder.clone()).collect::<Vec<_>>(), std::slice::from_ref(&ran));

        // A link in a run folder is not read.
        std::fs::write(dir.path().join("outside"), "made up secret").unwrap();
        std::fs::remove_file(ran.join(workflow::LOG)).unwrap();
        std::os::unix::fs::symlink(dir.path().join("outside"), ran.join(workflow::LOG)).unwrap();
        let shown = crate::ui::sessions::read(&[ran.join(workflow::LOG)]).join("\n");
        assert!(!shown.contains("secret") && shown.contains("not a plain file"), "{shown}");
    }
}

#[cfg(unix)]
mod engines {
    use super::*;
    use crate::driver::question_tests::starting;

    /// A session with an engine, which is the made-up one of the tests of the driver.
    fn with_engine(hub: &mut Hub, dir: &Path, woken: &mpsc::Receiver<()>) -> usize {
        let reserved = hub.reserve(dir);
        let mut driver = starting(dir);
        std::fs::remove_file(dir.join("hold-open")).unwrap();
        driver.app.waker = reserved.waker.clone();
        hub.adopt(reserved, driver);
        let at = hub.sessions().len() - 1;
        tick_until(hub, woken, |hub| engine(hub, at).is_some() && hub.sessions()[at].working().is_none());
        at
    }

    fn engine(hub: &Hub, at: usize) -> Option<Arc<Mutex<Engine>>> {
        hub.sessions()[at].driver()?.app.engine.clone()
    }

    fn tick_until(hub: &mut Hub, woken: &mpsc::Receiver<()>, done: impl Fn(&Hub) -> bool) {
        hub.tick();
        while !done(hub) {
            woken.recv_timeout(Duration::from_secs(30)).expect("a wake");
            hub.tick();
        }
    }

    #[test]
    fn a_hidden_engine_sleeps_and_is_opened_again_when_looked_at() {
        let (_dir, paths) = projects(&["a", "b"]);
        let (mut hub, woken) = hub(4);
        with_engine(&mut hub, &paths[0], &woken);
        let b = with_engine(&mut hub, &paths[1], &woken);
        let held = engine(&hub, b);
        assert!(!hub.sleep(b), "a thread that still asks holds it");
        drop(held);
        assert!(!hub.sleep(0), "the current session keeps its engine");
        assert!(hub.sleep(b));
        assert!(hub.sessions()[b].asleep && engine(&hub, b).is_none());
        assert_eq!(hub.sessions()[b].row().state, "asleep");
        hub.switch_to(b);
        tick_until(&mut hub, &woken, |hub| engine(hub, b).is_some());
        let State::Open(driver) = &hub.sessions()[b].state else { panic!() };
        assert_eq!(driver.app.status, "the engine is open again");
    }

    #[test]
    fn past_the_limit_the_longest_idle_engine_sleeps() {
        let (_dir, paths) = projects(&["a", "b", "c"]);
        let (mut hub, woken) = hub(2);
        with_engine(&mut hub, &paths[0], &woken);
        with_engine(&mut hub, &paths[1], &woken);
        hub.switch_to(1);
        with_engine(&mut hub, &paths[2], &woken);
        assert!(hub.sessions()[0].asleep, "the longest idle one, which is not looked at");
        assert!(engine(&hub, 1).is_some() && engine(&hub, 2).is_some());
    }

    #[test]
    fn two_sessions_of_one_project_share_an_engine() {
        let (_dir, paths) = projects(&["a", "b"]);
        let (mut hub, woken) = hub(4);
        let first = with_engine(&mut hub, &paths[0], &woken);
        let second = with_engine(&mut hub, &paths[0], &woken);
        let (one, two) = (engine(&hub, first).unwrap(), engine(&hub, second).unwrap());
        assert!(Arc::ptr_eq(&one, &two));
        drop((one, two));
        // Neither is put to sleep while one of them is looked at.
        hub.switch_to(second);
        assert!(!hub.sleep(first));
        add(&mut hub, &paths[1]);
        hub.switch_to(2);
        assert!(hub.sleep(first));
        assert!(engine(&hub, second).is_none());
    }
}

#[test]
fn a_session_where_something_was_not_looked_at_says_that_it_failed() {
    let (_dir, paths) = projects(&["a"]);
    let (mut hub, _woken) = hub(4);
    add(&mut hub, &paths[0]);
    let state = |hub: &mut Hub, change: &dyn Fn(&mut App)| {
        let State::Open(driver) = &mut hub.sessions[0].state else { panic!() };
        change(&mut driver.app);
        hub.sessions[0].look(true, &[]);
        hub.sessions[0].row.state.clone()
    };
    assert_eq!(state(&mut hub, &|_| {}), "ready");
    let unapplied = |app: &mut App| app.findings.progress = crate::findings::Progress::Failed("made up".into());
    assert_eq!(state(&mut hub, &unapplied), "failed: the rules were not applied");
    let missed = |app: &mut App| {
        app.findings.progress = crate::findings::Progress::Done;
        app.findings.missed = vec!["Python".into()];
    };
    assert_eq!(state(&mut hub, &missed), "failed: Python not analyzed");
    let analyzer = |app: &mut App| {
        app.findings.missed.clear();
        let status = crate::app::BgStatus::Failed("made up".into());
        app.bg_progress.lock().unwrap().push(crate::app::BgTaskInfo { name: "golem".into(), status });
    };
    assert_eq!(state(&mut hub, &analyzer), "failed: golem");
}

#[test]
fn only_the_project_that_is_looked_at_has_its_files_looked_after() {
    use crate::app::Rescan;
    let (_dir, paths) = projects(&["alpha", "beta"]);
    let (mut hub, _woken) = hub(4);
    paths.iter().for_each(|path| {
        add(&mut hub, path);
    });
    hub.look_after_saves(Rescan::OnSave);
    hub.switch_to(1);
    hub.look_after_saves(Rescan::OnSave);
    let rescans: Vec<_> = hub.sessions().iter().filter_map(|s| s.driver()).map(|d| d.app.rescan()).collect();
    assert_eq!(rescans, [None, Some(Rescan::OnSave)]);
}
