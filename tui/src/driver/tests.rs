use super::*;
use crate::agent::provider::NoModel;
use crate::app::{AgentEntry, BgStatus, Outcome};
use crate::findings::Progress;
use crate::model::Summary;
use crate::views::tests::backends;
use crate::wake::Waker;

/// A session that asks no model, after its first tick.
fn driver(reports: &Path) -> Driver {
    let mut config = Config::load(None, None, None);
    config.enabled = false;
    config.debug = false;
    let app = App::new(None, "x".into(), Summary::default(), None);
    let mut driver = Driver::new(app, config, None, reports.to_path_buf());
    driver.tick();
    driver
}

/// A waker, and what receives its calls.
fn waker() -> (Waker, mpsc::Receiver<()>) {
    let (tx, rx) = mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let waker = Waker::new(move || {
        if let Ok(tx) = tx.lock() {
            tx.send(()).ok();
        }
    });
    (waker, rx)
}

fn starter(label: &str) -> StarterQuestion {
    StarterQuestion { label: label.into(), command: "what".into() }
}

#[test]
fn a_tick_with_nothing_to_do_changes_nothing() {
    let reports = tempfile::tempdir().unwrap();
    let mut driver = driver(reports.path());
    assert!(!driver.tick());
    assert!(driver.next_deadline().is_none());
}

#[test]
fn the_first_tick_says_that_there_is_nothing_to_scan() {
    let reports = tempfile::tempdir().unwrap();
    let app = App::new(None, "x".into(), Summary::default(), None);
    let mut driver = Driver::new(app, driver(reports.path()).config, None, reports.path().into());
    assert!(driver.tick());
    assert!(matches!(driver.app.findings.progress, Progress::Failed(_)));
}

#[test]
fn a_background_task_that_ends_is_a_change() {
    let reports = tempfile::tempdir().unwrap();
    let mut driver = driver(reports.path());
    let task = BgTaskInfo { name: "cdxgen".into(), status: BgStatus::Running };
    driver.app.bg_progress.lock().unwrap().push(task);
    assert!(driver.tick());
    assert!(!driver.tick());
    driver.app.bg_progress.lock().unwrap()[0].status = BgStatus::Done;
    assert!(driver.tick());
    assert!(!driver.tick());
}

#[test]
fn the_start_ends_when_its_tasks_have_ended() {
    let reports = tempfile::tempdir().unwrap();
    let mut driver = driver(reports.path());
    let task = BgTaskInfo { name: "cdxgen".into(), status: BgStatus::Running };
    driver.app.bg_progress.lock().unwrap().push(task);
    driver.app.init_phase = InitPhase::Starting;
    driver.tick();
    assert_eq!(driver.app.init_phase, InitPhase::Starting);
    let (waker, woken) = waker();
    driver.app.waker = waker;
    driver.app.bg_progress.lock().unwrap()[0].status = BgStatus::Failed("made up".into());
    assert!(driver.tick());
    woken.recv_timeout(Duration::from_secs(60)).unwrap();
    assert!(driver.tick());
    assert_eq!(driver.app.init_phase, InitPhase::Ready);
    assert_eq!(driver.app.status, "cdxgen failed: made up");
}

#[test]
fn an_answered_request_is_a_change() {
    let reports = tempfile::tempdir().unwrap();
    let mut driver = driver(reports.path());
    let (tx, rx) = mpsc::channel();
    driver.app.result_rx = Some(rx);
    assert!(!driver.tick());
    tx.send(Outcome::Error("no".into())).unwrap();
    assert!(driver.tick());
    assert_eq!(driver.app.status, "no");
    assert!(!driver.tick());
}

#[test]
fn events_of_the_agent_are_a_change_and_the_end_saves_a_report() {
    let reports = tempfile::tempdir().unwrap();
    let mut driver = driver(reports.path());
    let (tx, rx) = mpsc::channel();
    driver.app.agent_active = true;
    driver.app.agent_rx = Some(rx);
    assert!(!driver.tick());
    tx.send(AgentEvent::TextDelta("made up".into())).unwrap();
    assert!(driver.tick());
    assert!(!driver.tick());
    tx.send(AgentEvent::Done).unwrap();
    assert!(driver.tick());
    assert!(!driver.app.agent_active);
    assert!(driver.app.agent_report_saved);
    assert_eq!(std::fs::read_dir(reports.path()).unwrap().count(), 1);
}

#[test]
fn refined_starter_questions_are_a_change() {
    let reports = tempfile::tempdir().unwrap();
    let mut driver = driver(reports.path());
    let (tx, rx) = mpsc::channel();
    driver.app.starter_rx = Some(rx);
    driver.app.starter_deadline = Some(Instant::now() + STARTER_TIME);
    assert!(!driver.tick());
    assert_eq!(driver.next_deadline(), driver.app.starter_deadline);
    tx.send(vec![starter("made up")]).unwrap();
    assert!(driver.tick());
    assert_eq!(driver.app.starter_questions[0].label, "made up");
    assert!(driver.next_deadline().is_none());
}

#[test]
fn starter_questions_are_given_up_at_the_deadline() {
    let reports = tempfile::tempdir().unwrap();
    let mut driver = driver(reports.path());
    let (_tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    driver.app.starter_rx = Some(rx);
    driver.app.starter_cancel = Some(cancel.clone());
    driver.app.starter_deadline = Some(Instant::now());
    assert!(!driver.tick());
    assert!(cancel.load(Ordering::SeqCst));
    assert!(driver.app.starter_rx.is_none());
}

#[test]
fn the_scan_wakes_the_interface_when_it_is_done() {
    let reports = tempfile::tempdir().unwrap();
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    app.backend = backends().into_iter().next();
    let (waker, woken) = waker();
    app.waker = waker;
    let mut driver = Driver::new(app, driver(reports.path()).config, None, reports.path().into());
    assert!(driver.tick());
    woken.recv_timeout(Duration::from_secs(60)).unwrap();
    // A fast scan can have ended within the first call, which then took its result.
    driver.tick();
    assert!(!driver.app.scan_is_running());
}

#[test]
fn a_question_starts_a_run_whose_events_wake_the_interface() {
    let reports = tempfile::tempdir().unwrap();
    let mut driver = driver(reports.path());
    let (waker, woken) = waker();
    driver.app.waker = waker;
    driver.provider = Some(Arc::new(NoModel));
    driver.app.enable_agent();
    driver.app.execute("what is in here?");
    assert!(driver.app.agent_active);
    while driver.app.agent_rx.is_none() {
        driver.tick();
    }
    while driver.app.agent_active {
        woken.recv_timeout(Duration::from_secs(60)).unwrap();
        driver.tick();
    }
    assert!(driver.app.agent_transcript.iter().any(|e| matches!(e, AgentEntry::Error(_))));
    assert!(driver.app.agent_report_saved);
}

#[test]
fn a_session_can_be_handed_to_the_thread_of_an_interface() {
    fn sendable<T: Send>() {}
    sendable::<Driver>();
    sendable::<crate::startup::StartError>();
}
