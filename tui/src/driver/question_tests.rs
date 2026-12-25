//! What a question is asked with, and that nothing waits for it.

use crate::findings::Progress;
use super::*;
use crate::agent::provider::{
    ContentBlock, EventSink, ProviderError, TurnRequest, TurnResult,
};
use crate::engine::Engine;
use crate::model::Summary;
use crate::wake::Waker;
use std::sync::Mutex;

/// A model that notes what it is asked. It reads `made-up.txt` once, and then answers.
#[derive(Default)]
struct Noted {
    /// The system prompt and the conversation of each request.
    asked: Mutex<Vec<(String, String)>>,
}

impl LlmProvider for Noted {
    fn stream_turn(&self, request: &TurnRequest, _: &mut dyn EventSink) -> Result<TurnResult, ProviderError> {
        let mut asked = self.asked.lock().unwrap();
        asked.push((request.system.to_string(), format!("{:?}", request.messages)));
        let (content, stop_reason) = if asked.len() == 1 {
            let input = serde_json::json!({ "path": "made-up.txt" });
            (ContentBlock::ToolUse { id: "1".into(), name: "read_file".into(), input }, "tool_use")
        } else {
            (ContentBlock::Text("made up".into()), "end_turn")
        };
        Ok(TurnResult { content: vec![content], stop_reason: stop_reason.into(), usage: None })
    }
}

/// An engine of a few lines. It does not answer `open` while there is a file `hold-open` beside
/// it, nor the question for the tags while there is one named `hold-tags`.
pub(crate) fn fake_engine(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let script = r#"#!/bin/sh
cd "$(dirname "$0")"
while IFS= read -r line; do
  case "$line" in
    *'"cmd":"open"'*)
      while [ -e hold-open ]; do sleep 0.05; done
      if [ -e locked ]; then echo '{"ok":false,"error":"The file is locked: app.atom"}'
      else echo '{"ok":true,"data":{}}'; fi ;;
    *'"cmd":"summary"'*) echo '{"ok":true,"data":{"language":"MADEUPLANG","version":"1","rows":[]}}' ;;
    *tagNames*)
      while [ -e hold-tags ]; do sleep 0.05; done
      echo '{"ok":true,"data":{"rows":[[{"v":"made-up-tag"},{"v":"3"}]]}}' ;;
    *) echo '{"ok":true,"data":{"total":0,"rows":[]}}' ;;
  esac
done
"#;
    let path = dir.join("engine.sh");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn config() -> Config {
    let mut config = Config::load(None, None, None);
    config.enabled = false;
    config.debug = false;
    config.orchestrate = false;
    config
}

/// Give the session a model that notes, and a waker whose calls can be received.
fn model(driver: &mut Driver) -> (Arc<Noted>, mpsc::Receiver<()>) {
    let noted = Arc::new(Noted::default());
    driver.provider = Some(noted.clone());
    driver.app.enable_agent();
    let (tx, woken) = mpsc::channel();
    let tx = Mutex::new(tx);
    driver.app.waker = Waker::new(move || {
        if let Ok(tx) = tx.lock() {
            tx.send(()).ok();
        }
    });
    (noted, woken)
}

/// Tick at each wake until `done`.
fn tick_until(driver: &mut Driver, woken: &mpsc::Receiver<()>, done: impl Fn(&Driver) -> bool) {
    driver.tick();
    while !done(driver) {
        woken.recv_timeout(Duration::from_secs(30)).expect("a wake");
        driver.tick();
    }
}

/// A tick that would wait for an engine that is held does not come back at all, so the time is
/// only there to fail instead of hanging.
fn quick<T>(what: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = what();
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    result
}

/// A session whose atom is being made and has just been made, with an engine held at `open`.
pub(crate) fn starting(dir: &Path) -> Driver {
    std::fs::write(dir.join("hold-open"), "").unwrap();
    let mut app = App::new(None, "generating...".into(), Summary::default(), None);
    app.init_phase = InitPhase::Starting;
    app.deferred_atom_path = Some(dir.join("app.atom").to_string_lossy().into_owned());
    app.deferred_engine_cmd = Some(fake_engine(dir).to_string_lossy().into_owned());
    let source = dir.to_string_lossy().into_owned();
    Driver::new(app, config(), Some(source), dir.join("reports"))
}

#[test]
fn a_tick_does_not_wait_for_the_engine_and_the_question_waits_for_the_atom() {
    let dir = tempfile::tempdir().unwrap();
    let mut driver = starting(dir.path());
    let (noted, woken) = model(&mut driver);
    driver.app.execute("what is in here?");
    // The engine does not answer `open` yet.
    assert!(quick(|| driver.tick()));
    quick(|| driver.tick());
    assert_eq!(driver.app.init_phase, InitPhase::Starting);
    assert_eq!(driver.app.status, WAITING);
    assert!(noted.asked.lock().unwrap().is_empty());

    std::fs::remove_file(dir.path().join("hold-open")).unwrap();
    tick_until(&mut driver, &woken, |d| !d.app.agent_active);
    let system = noted.asked.lock().unwrap()[0].0.clone();
    assert!(system.contains("MADEUPLANG") && system.contains("made-up-tag(3)"), "{system}");
}

#[test]
fn a_question_is_cancelled_while_its_context_is_prepared() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::spawn(&fake_engine(dir.path()), None, &[]).unwrap();
    std::fs::write(dir.path().join("hold-tags"), "").unwrap();
    let app = App::new(Some(Arc::new(Mutex::new(engine))), "x".into(), Summary::default(), None);
    let mut driver = Driver::new(app, config(), None, dir.path().join("reports"));
    let (noted, _woken) = model(&mut driver);
    driver.app.execute("what is in here?");
    quick(|| driver.tick());
    quick(|| driver.tick());
    assert_eq!(driver.app.status, PREPARING);

    driver.app.cancel_agent();
    assert!(quick(|| driver.tick()));
    assert!(!driver.app.agent_active);
    assert!(noted.asked.lock().unwrap().is_empty());
    // The interface can close while the engine still works.
    quick(|| drop(driver));
}

#[test]
fn a_question_after_a_background_start_is_asked_with_what_the_session_holds_then() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(None, dir.path().to_string_lossy().into_owned(), Summary::default(), None);
    app.non_atom = true;
    app.project_language = Some("rust".into());
    app.init_phase = InitPhase::Starting;
    let mut driver = Driver::new(app, config(), None, dir.path().join("reports"));
    let (noted, woken) = model(&mut driver);
    // What cdxgen makes while the session starts.
    std::fs::write(
        dir.path().join("sbom.cdx.json"),
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"made-up-crate","version":"1.0.0"}]}"#,
    )
    .unwrap();
    tick_until(&mut driver, &woken, |d| d.app.init_phase == InitPhase::Ready);
    driver.app.execute("what is in here?");
    tick_until(&mut driver, &woken, |d| !d.app.agent_active);
    let system = noted.asked.lock().unwrap()[0].0.clone();
    assert!(system.contains("made-up-crate") && system.contains("rust"), "{system}");
}

/// Start a session on `path` as an interface does.
fn start(path: &Path, engine: Option<PathBuf>, prompt: Option<&str>) -> Result<Driver, startup::StartError> {
    struct No;
    impl startup::Host for No {
        fn confirm(&self, question: &str) -> bool {
            panic!("asked: {question}")
        }
        fn notice(&self, _: startup::Notice) {}
    }
    let mut options = startup::Options::new(config());
    options.path = Some(path.to_path_buf());
    options.engine = engine.map(|e| e.to_string_lossy().into_owned());
    options.system_prompt = prompt.map(|text| {
        let file = path.join("prompt.txt");
        std::fs::write(&file, text).unwrap();
        file
    });
    startup::start(options, &No)
}

#[test]
fn an_atom_session_without_source_keeps_the_folder_it_found() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.atom"), "").unwrap();
    std::fs::write(dir.path().join("made-up.txt"), "made-up-content").unwrap();
    let mut driver = start(dir.path(), Some(fake_engine(dir.path())), None).unwrap();
    assert!(driver.source_root().is_some());
    let (noted, woken) = model(&mut driver);
    for question in ["what is in here?", "and what else?"] {
        noted.asked.lock().unwrap().clear();
        driver.app.execute(question);
        tick_until(&mut driver, &woken, |d| !d.app.agent_active);
        let conversation = noted.asked.lock().unwrap().last().unwrap().1.clone();
        assert!(conversation.contains("made-up-content"), "{question}: {conversation}");
    }
}

#[test]
fn a_system_prompt_of_the_user_is_used_for_every_question() {
    // With an atom, and with a language that has its own analyzer.
    for (file, content) in [("app.atom", ""), ("Cargo.toml", "[package]\nname = \"made-up\"\n")] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(file), content).unwrap();
        // What was made before, so that nothing is started in the background.
        std::fs::write(dir.path().join("rusi-report.json"), "{}").unwrap();
        std::fs::write(
            dir.path().join("sbom.cdx.json"),
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a","version":"1"}]}"#,
        )
        .unwrap();
        let engine = Some(fake_engine(dir.path()));
        let mut driver = start(dir.path(), engine, Some("Only say made-up words.")).unwrap();
        let (noted, woken) = model(&mut driver);
        tick_until(&mut driver, &woken, |d| d.app.init_phase == InitPhase::Ready);
        for question in ["what is in here?", "and what else?"] {
            noted.asked.lock().unwrap().clear();
            driver.app.execute(question);
            tick_until(&mut driver, &woken, |d| !d.app.agent_active);
            let system = noted.asked.lock().unwrap()[0].0.clone();
            assert!(system.starts_with("Only say made-up words."), "{file}, {question}: {system}");
        }
    }
}

#[test]
fn a_folder_without_source_is_refused_at_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("notes.txt"), "made up").unwrap();
    let error = start(dir.path(), None, None).err().unwrap().to_string();
    assert!(error.contains("no supported source was found") && error.contains("Java"), "{error}");
}

/// Start on `dir` and tick until the start is over.
fn started(dir: &Path, engine: PathBuf) -> (Driver, mpsc::Receiver<()>) {
    let mut driver = start(dir, Some(engine), None).unwrap();
    assert_eq!(driver.app.init_phase, InitPhase::Starting);
    let (_, woken) = model(&mut driver);
    tick_until(&mut driver, &woken, |d| d.app.init_phase == InitPhase::Ready);
    (driver, woken)
}

const SBOM: &str = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a","version":"1"}]}"#;

#[test]
fn an_atom_that_another_process_has_open_is_said_in_words_on_the_screen() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.atom"), "").unwrap();
    std::fs::write(dir.path().join("locked"), "").unwrap();
    let (driver, _) = started(dir.path(), fake_engine(dir.path()));
    let why = driver.app.start_problem().unwrap();
    assert!(why.contains("another chennai has this project open") && why.contains("Close"), "{why}");
}

#[test]
fn an_engine_that_is_not_there_is_said_on_the_screen() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.atom"), "").unwrap();
    let (driver, _) = started(dir.path(), dir.path().join("no-such-engine"));
    let why = driver.app.start_problem().unwrap();
    assert!(why.contains("engine"), "{why}");
}

#[test]
fn a_file_that_is_no_analysis_is_refused_before_the_screen() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("notes.txt"), "made up").unwrap();
    let error = start(&dir.path().join("notes.txt"), Some(fake_engine(dir.path())), None).err().unwrap().to_string();
    assert!(error.contains("not an atom"), "{error}");
}

#[test]
fn a_report_that_cannot_be_read_is_said_on_the_screen() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"made-up\"\n").unwrap();
    std::fs::write(dir.path().join("rusi-report.json"), "made up").unwrap();
    std::fs::write(dir.path().join("sbom.cdx.json"), SBOM).unwrap();
    let (driver, _) = started(dir.path(), fake_engine(dir.path()));
    let why = driver.app.start_problem().unwrap();
    assert!(why.contains("rusi-report.json cannot be read") && why.contains("Delete it"), "{why}");
}

#[test]
fn what_is_typed_before_the_engine_is_there_is_run_when_it_is() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.atom"), "").unwrap();
    std::fs::write(dir.path().join("sbom.cdx.json"), SBOM).unwrap();
    std::fs::write(dir.path().join("hold-open"), "").unwrap();
    let mut driver = start(dir.path(), Some(fake_engine(dir.path())), None).unwrap();
    let (_, woken) = model(&mut driver);
    driver.app.enable_agent();
    for command in ["bom", "atom.file", "atom.method"] {
        driver.app.execute(command);
    }
    quick(|| driver.tick());
    // The SBOM is there already, and the line at the bottom names what waits for the engine.
    assert_eq!(driver.app.status, "waiting for the engine, then: atom.file, atom.method");
    assert_eq!(driver.app.repl.entries.len(), 3);
    std::fs::remove_file(dir.path().join("hold-open")).unwrap();
    tick_until(&mut driver, &woken, |d| d.app.waiting.is_empty() && d.app.pending.is_none());
    let lines: Vec<&str> = driver.app.repl.entries.iter().map(|e| e.input.as_str()).collect();
    assert_eq!(lines, ["bom", "atom.file", "atom.method"]);
    assert!(driver.app.repl.entries.iter().all(|e| !e.status.contains("waiting") && e.status != "running…"));
}

#[test]
fn what_waits_for_an_analysis_that_does_not_come_is_not_run() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.atom"), "").unwrap();
    std::fs::write(dir.path().join("locked"), "").unwrap();
    let mut driver = start(dir.path(), Some(fake_engine(dir.path())), None).unwrap();
    let (_, woken) = model(&mut driver);
    driver.app.execute("atom.file");
    tick_until(&mut driver, &woken, |d| d.app.init_phase == InitPhase::Ready);
    assert!(driver.app.waiting.is_empty() && driver.app.failure.is_none());
    assert_eq!(driver.app.repl.entries[0].status, "not run: there is no analysis of the code");
}

#[test]
fn the_sbom_of_a_named_atom_is_looked_for_beside_it() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.atom"), "").unwrap();
    std::fs::write(dir.path().join("sbom.cdx.json"), SBOM).unwrap();
    let driver = start(&dir.path().join("app.atom"), Some(fake_engine(dir.path())), None).unwrap();
    assert_eq!(driver.app.bom_store.as_ref().map(|s| s.total_components), Some(1));
}

#[test]
fn an_atom_with_an_sbom_is_opened_after_the_screen_is_there() {
    for locked in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.atom"), "").unwrap();
        if locked {
            std::fs::write(dir.path().join("locked"), "").unwrap();
        }
        let reports = dir.path().join(".chen").join("chennai-reports");
        std::fs::create_dir_all(&reports).unwrap();
        std::fs::write(
            reports.join("sbom.cdx.json"),
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a","version":"1"}]}"#,
        )
        .unwrap();
        let mut driver = start(dir.path(), Some(fake_engine(dir.path())), None).unwrap();
        assert_eq!(driver.app.init_phase, InitPhase::Starting);
        assert!(driver.app.engine.is_none());
        let (_, woken) = model(&mut driver);
        tick_until(&mut driver, &woken, |d| d.app.init_phase == InitPhase::Ready);
        match locked {
            false => assert!(driver.app.engine.is_some() && driver.app.bom_store.is_some()),
            // The findings say why there are none.
            true => assert!(
                matches!(&driver.app.findings.progress, Progress::Failed(why) if why.contains("another chennai")),
                "{:?}",
                driver.app.findings.progress
            ),
        }
    }
}
