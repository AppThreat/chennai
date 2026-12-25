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
    let limits = Limits { engines, engine_memory_percent: 100, analyzers: 1, model_calls: 4, workflows: 2 };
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
    hub.sessions[1].look(false);
    assert!(hub.sessions()[1].row().asks);
    // The keys of the current session answer nothing here.
    hub.answer(true);
    assert!(answer.try_recv().is_err());
    hub.switch_to(1);
    hub.answer(true);
    assert!(answer.try_recv().unwrap());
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
