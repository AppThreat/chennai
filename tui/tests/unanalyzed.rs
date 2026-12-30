//! What a session shows of a project whose analysis was not made.
#![cfg(unix)]

use chennai::app::InitPhase;
use chennai::config::{Config, Limits};
use chennai::driver::Driver;
use chennai::findings::Progress;
use chennai::hub::{Hub, State, Template};
use chennai::startup::asking::{DECLINED, is_declined};
use chennai::startup::{self, Host, Notice, Options};
use chennai::wake::Waker;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

#[path = "common/program.rs"]
mod program;

/// Makes the atom of JavaScript, and of Python only while there is a file `works` in the home folder.
/// It does not begin while there is a file `hold`, for ten seconds at most.
const ATOM: &str = r#"#!/bin/sh
n=0
while [ -e "$HOME/hold" ] && [ $n -lt 200 ]; do sleep 0.05; n=$((n + 1)); done
case "$*" in *"js "*) js=1 ;; esac
while [ $# -gt 0 ]; do case "$1" in --output|-o) out=$2 ;; esac; shift; done
[ -n "$js" ] && { echo 'H:2,made up' > "$out"; exit 0; }
echo run >> "$HOME/runs"
[ -e "$HOME/works" ] && { echo 'H:2,made up' > "$out"; exit 0; }
echo "java was not found" >&2
exit 1
"#;

/// Opens an atom that is there, and finds nothing in it.
const ENGINE: &str = r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"cmd":"open"'*) p=$(echo "$line" | sed 's/.*"path":"\([^"]*\)".*/\1/'); [ -e "$p" ] || { echo '{"ok":false,"error":"there is no such file"}'; continue; }; echo '{"ok":true,"data":{}}' ;;
    *'"cmd":"summary"'*) echo '{"ok":true,"data":{"language":"PYTHON","version":"1","rows":[]}}' ;;
    *'"cmd":"flows"'*) echo '{"ok":true,"data":{"total":0,"flows":[]}}' ;;
    *) echo '{"ok":true,"data":{"total":0,"rows":[]}}' ;;
  esac
done
"#;

const CDXGEN: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
[ -n "$out" ] || exit 0
echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a","version":"1"}]}' > "$out"
"#;

/// A file of an Android app in which a rule finds something without an analyzer.
const MANIFEST: &str = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b">
  <application android:debuggable="true" android:usesCleartextTraffic="true" android:allowBackup="true"/>
</manifest>
"#;

/// Run the test `name` in a process of its own, whose programs, home and key can be chosen.
/// Returns the home folder inside that process.
fn home(name: &str) -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("CHENNAI_TEST_HOME") {
        return Some(PathBuf::from(home));
    }
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().canonicalize().unwrap();
    for (file, content) in [("atom", ATOM), ("engine", ENGINE), ("cdxgen", CDXGEN)] {
        program::write(home.join(file), content);
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env("CHENNAI_TEST_HOME", &home)
        .env("HOME", &home)
        .env("CHENNAI_STATE_KEY_FILE", home.join("state.key"))
        .env("PATH", "/usr/bin:/bin")
        .env("ATOM_CMD", home.join("atom"))
        .env("CDXGEN_CMD", home.join("cdxgen"))
        .env("CHENNAI_SANDBOX", "off")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("OPENAI_API_KEY")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success() && said.contains("1 passed"), "{said}{errors}");
    None
}

/// Answers every question with the same word, and keeps the questions.
struct Says(bool, RefCell<Vec<String>>);

impl Host for Says {
    fn confirm(&self, question: &str) -> bool {
        self.1.borrow_mut().push(question.to_string());
        self.0
    }
    fn notice(&self, _: Notice) {}
}

fn config() -> Config {
    let mut config = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
    config.enabled = false;
    config
}

/// A project of two Python files, and a JavaScript file when it is `mixed`.
fn project(home: &Path, mixed: bool) -> PathBuf {
    let project = home.join("project");
    std::fs::create_dir(&project).unwrap();
    for name in ["app.py", "more.py"] {
        std::fs::write(project.join(name), "print('made up')\n").unwrap();
    }
    if mixed {
        std::fs::create_dir(project.join("web")).unwrap();
        std::fs::write(project.join("web/a.js"), "module.exports = 1;\n").unwrap();
    }
    chennai::shared::sandbox::configure(None).unwrap();
    project
}

fn start(home: &Path, project: &Path, says: &Says) -> Result<Driver, String> {
    let mut options = Options::new(config());
    options.path = Some(project.to_path_buf());
    options.engine = Some(home.join("engine").to_string_lossy().into_owned());
    startup::start(options, says).map_err(|e| e.to_string())
}

/// Drive the session until `done`, and check at every step that nothing is said about findings while
/// there is no analysis.
fn drive(driver: &mut Driver, done: impl Fn(&Driver) -> bool) {
    let start = Instant::now();
    while !done(driver) {
        driver.tick();
        let app = &mut driver.app;
        if app.engine.is_none() && app.backend.is_none() && app.findings.all.is_empty() {
            assert_ne!(app.findings.progress, Progress::Done, "{}", app.status);
            let screen = screen(app);
            assert!(!screen.contains("No findings") && !app.status.contains("no findings"), "{} {screen}", app.status);
        }
        assert!(start.elapsed() < Duration::from_secs(30), "{:?} {}", driver.app.findings.progress, driver.app.status);
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn screen(app: &mut chennai::app::App) -> String {
    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 40)).unwrap();
    terminal.draw(|frame| chennai::ui::render(frame, app, &chennai::ui::theme::Theme::dark())).unwrap();
    terminal.backend().buffer().content().iter().map(|c| c.symbol()).collect()
}

fn is_over(driver: &Driver) -> bool {
    let app = &driver.app;
    app.init_phase == InitPhase::Ready && app.findings.progress != Progress::Waiting && !app.scan_is_running() && !app.is_looking_at_more()
}

#[test]
fn the_question_says_what_an_atom_is_and_a_no_is_told_apart_from_a_failure() {
    let Some(home) = home("the_question_says_what_an_atom_is_and_a_no_is_told_apart_from_a_failure") else { return };
    let project = project(&home, false);
    let says = Says(false, RefCell::default());
    let why = start(&home, &project, &says).err().unwrap();
    assert!(is_declined(&why) && why == DECLINED, "{why}");
    let asked = says.1.borrow();
    assert_eq!(asked.len(), 1);
    for part in ["is not analyzed yet", "a map of the code", "cdxgen", "atom reads the source code", "Make the atom now?"] {
        assert!(asked[0].contains(part), "{part}: {}", asked[0]);
    }
    assert!(!home.join("runs").exists());
}

#[test]
fn an_atom_that_fails_leaves_no_word_about_findings_and_can_be_tried_again() {
    let Some(home) = home("an_atom_that_fails_leaves_no_word_about_findings_and_can_be_tried_again") else { return };
    // The rest of the project is analyzed, and has no findings either.
    let project = project(&home, true);
    std::fs::write(home.join("hold"), "").unwrap();
    let mut driver = start(&home, &project, &Says(true, RefCell::default())).unwrap();
    assert!(driver.app.is_making_atom());
    let making = screen(&mut driver.app);
    assert!(making.contains("Making the atom of the code") && making.contains("not analyzed yet"), "{making}");
    std::fs::remove_file(home.join("hold")).unwrap();
    drive(&mut driver, is_over);
    let app = &mut driver.app;
    assert!(matches!(&app.findings.progress, Progress::Failed(why) if why.contains("atom failed")), "{:?}", app.findings.progress);
    assert_eq!(app.findings.missed, ["Python"]);
    let why = app.start_problem().unwrap();
    assert!(!why.contains("engine failed"), "the reason is said once: {why}");
    let said = screen(app);
    assert!(said.contains("The rules were not applied") && said.contains(":analyze"), "{said}");

    std::fs::write(home.join("works"), "").unwrap();
    driver.app.execute(":analyze");
    drive(&mut driver, |d| d.app.engine.is_some() && is_over(d));
    assert_eq!((driver.app.findings.progress.clone(), driver.app.start_problem()), (Progress::Done, None));
}

#[test]
fn findings_of_the_rest_of_a_project_are_said_to_be_of_the_rest() {
    let Some(home) = home("findings_of_the_rest_of_a_project_are_said_to_be_of_the_rest") else { return };
    let project = project(&home, true);
    std::fs::write(project.join("AndroidManifest.xml"), MANIFEST).unwrap();
    let mut driver = start(&home, &project, &Says(true, RefCell::default())).unwrap();
    drive(&mut driver, is_over);
    let app = &mut driver.app;
    assert!(app.engine.is_none() && !app.findings.all.is_empty(), "{:?}", app.findings.left_out);
    let note = app.analysis.note.clone().unwrap();
    assert!(note.starts_with("The code in Python was not analyzed.") && note.contains("rest of the project"), "{note}");
    assert!(screen(app).contains("The code in Python was not analyzed."));
}

#[test]
fn a_declined_project_of_the_hub_is_opened_again_without_the_same_question() {
    let Some(home) = home("a_declined_project_of_the_hub_is_opened_again_without_the_same_question") else { return };
    let project = project(&home, false);
    std::fs::write(home.join("works"), "").unwrap();
    let mut template = Template::new(config());
    template.engine = Some(home.join("engine").to_string_lossy().into_owned());
    let mut hub = Hub::new(template, Limits::load(), Waker::default());
    let tick_until = |hub: &mut Hub, done: &dyn Fn(&State) -> bool| {
        let end = Instant::now() + Duration::from_secs(30);
        while !done(&hub.sessions()[0].state) {
            hub.tick();
            assert!(Instant::now() < end, "{}", hub.sessions()[0].row().state);
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    hub.open(&project);
    tick_until(&mut hub, &|state| matches!(state, State::Asking(..)));
    assert_eq!(hub.open_again(0), None, "only a start that is over is done again");
    hub.answer(false);
    tick_until(&mut hub, &|state| matches!(state, State::Failed(_)));
    assert_eq!(hub.sessions()[0].row().state, "not analyzed");
    let id = hub.open_again(0).unwrap();
    assert_eq!((hub.sessions().len(), hub.current().map(|s| s.id)), (1, Some(id)));
    tick_until(&mut hub, &|state| {
        assert!(!matches!(state, State::Asking(..)), "it was asked again");
        matches!(state, State::Open(driver) if driver.app.engine.is_some())
    });
}
