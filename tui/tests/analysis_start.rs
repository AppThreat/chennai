//! A start whose analysis is older than the code, damaged or locked, from the first screen to the
//! new findings, with analyzers and an engine of a few lines.
#![cfg(unix)]

use chennai::app::InitPhase;
use chennai::config::{Config, Limits};
use chennai::hub::{Hub, Start, Template};
use chennai::wake::Waker;
use chennai::driver::Driver;
use chennai::findings::Progress;
use chennai::startup::{self, Host, Notice, Options};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Reports a flow from a request to a command where the code has one.
const GOLEM: &str = r#"#!/bin/sh
case "$2" in --help) exit 0 ;; esac
while [ $# -gt 0 ]; do
    case "$1" in --dir) src=$2 ;; --out) out=$2 ;; esac
    shift
done
echo run >> "$HOME/runs"
if grep -q exec.Command "$src/main.go"; then sed "s#/src/go#$src#g" "$HOME/report" > "$out"; else echo '{"dataFlow":{"mode":"all","nodes":[],"slices":[]}}' > "$out"; fi
"#;

const ATOM: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
    [ "$1" = --output ] && out=$2
    shift
done
echo run >> "$HOME/runs"
echo 'H:2,made up' > "$out"
"#;

/// Says that the atom is locked while there is a file `locked` in the home folder.
const ENGINE: &str = r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"cmd":"open"'*)
      if [ -e "$HOME/locked" ]; then echo '{"ok":false,"error":"The file is locked: app.atom"}'
      else echo '{"ok":true,"data":{}}'; fi ;;
    *'"cmd":"summary"'*) echo '{"ok":true,"data":{"language":"PYTHON","version":"1","rows":[]}}' ;;
    *'"cmd":"flows"'*) echo '{"ok":true,"data":{"total":0,"flows":[]}}' ;;
    *) echo '{"ok":true,"data":{"total":0,"rows":[]}}' ;;
  esac
done
"#;

const SBOM: &str = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a","version":"1"}]}"#;

const SAFE: &str = "package main\n\nfunc main() {}\n";
const UNSAFE: &str = "package main\n\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\n\nfunc main() {}\n\n\n\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"name\")\n\n\texec.Command(\"sh\", name).Run()\n}\n";

/// Run the test `name` in a process of its own, whose programs, home and key can be chosen.
/// Returns the home folder inside that process.
fn home(name: &str) -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("CHENNAI_TEST_HOME") {
        return Some(PathBuf::from(home));
    }
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().canonicalize().unwrap();
    for (file, content) in [("golem", GOLEM), ("atom", ATOM), ("engine", ENGINE)] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(home.join(file), content).unwrap();
        std::fs::set_permissions(home.join(file), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(home.join("report"), include_str!("../src/golem/fixtures/report-4.6.0.json")).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env("CHENNAI_TEST_HOME", &home)
        .env("HOME", &home)
        .env("CHENNAI_STATE_KEY_FILE", home.join("state.key"))
        .env("PATH", "/usr/bin:/bin")
        .env("GOLEM_CMD", home.join("golem"))
        .env("ATOM_CMD", home.join("atom"))
        .env("CHENNAI_SANDBOX", "off")
        .env_remove("CDXGEN_CMD")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("OPENAI_API_KEY")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success() && said.contains("1 passed"), "{said}{errors}");
    None
}

struct No;

impl Host for No {
    fn confirm(&self, question: &str) -> bool {
        panic!("asked: {question}")
    }
    fn notice(&self, _: Notice) {}
}

/// The session on `project`, at its first screen: nothing is read yet.
fn first_screen(home: &Path, project: &Path) -> Driver {
    let mut config = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
    config.enabled = false;
    let mut options = Options::new(config);
    options.path = Some(project.to_path_buf());
    options.engine = Some(home.join("engine").to_string_lossy().into_owned());
    chennai::shared::sandbox::configure(None).unwrap();
    let driver = startup::start(options, &No).unwrap();
    assert!(driver.app.engine.is_none() && driver.app.backend.is_none());
    assert_eq!(driver.app.analysis.note, None, "nothing is compared before it is read");
    driver
}

fn tick_until(driver: &mut Driver, what: &str, done: impl Fn(&Driver) -> bool) {
    let start = Instant::now();
    loop {
        driver.tick();
        if done(driver) {
            return;
        }
        let app = &driver.app;
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{what}: status {:?}, note {:?}, findings {:?}",
            app.status,
            app.analysis.note,
            app.findings.progress
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The findings are those of the flow that golem reports.
fn has_the_flow(driver: &Driver) -> bool {
    let findings = &driver.app.findings;
    let done = findings.progress == Progress::Done && !driver.app.is_looking_at_more();
    done && findings.all.iter().any(|f| f.cwe.as_deref() == Some("CWE-78"))
}

fn runs(home: &Path) -> usize {
    std::fs::read_to_string(home.join("runs")).map_or(0, |runs| runs.lines().count())
}

/// A Go project that was analyzed by a session on it.
fn analyzed(home: &Path, code: &str) -> PathBuf {
    let project = home.join("project");
    std::fs::create_dir(&project).unwrap();
    std::fs::write(project.join("go.mod"), "module example.com/demo\n").unwrap();
    std::fs::write(project.join("main.go"), code).unwrap();
    std::fs::write(project.join("sbom.cdx.json"), SBOM).unwrap();
    let mut driver = first_screen(home, &project);
    // To the end, so that nothing of this session reads the reports that a test changes next.
    let done = |d: &Driver| d.app.findings.progress == Progress::Done && !d.app.is_looking_at_more();
    tick_until(&mut driver, "the first analysis", done);
    assert_eq!(runs(home), 1);
    project
}

#[test]
fn an_edited_golem_project_is_analyzed_again_and_shows_the_new_findings() {
    let Some(home) = home("an_edited_golem_project_is_analyzed_again_and_shows_the_new_findings") else { return };
    let project = analyzed(&home, SAFE);
    std::fs::write(project.join("main.go"), UNSAFE).unwrap();
    let mut driver = first_screen(&home, &project);
    driver.app.execute(":golem_summary");
    tick_until(&mut driver, "the new findings", has_the_flow);
    assert_eq!(runs(&home), 2);
    let typed = driver.app.repl.entries.iter().find(|e| e.input == ":golem_summary").unwrap();
    assert!(typed.ok && !typed.status.contains("waiting"), "{}", typed.status);
}

#[test]
fn a_golem_project_in_a_moved_folder_is_analyzed_again() {
    let Some(home) = home("a_golem_project_in_a_moved_folder_is_analyzed_again") else { return };
    let project = analyzed(&home, UNSAFE);
    let moved = home.join("moved");
    std::fs::rename(&project, &moved).unwrap();
    let mut driver = first_screen(&home, &moved);
    tick_until(&mut driver, "analyzed again", |d| runs(&home) == 2 && d.app.analysis.note.is_none() && has_the_flow(d));
}

#[test]
fn a_damaged_report_of_chennai_is_made_again_and_one_of_the_user_is_said_to_be_damaged() {
    let name = "a_damaged_report_of_chennai_is_made_again_and_one_of_the_user_is_said_to_be_damaged";
    let Some(home) = home(name) else { return };
    let project = analyzed(&home, UNSAFE);
    let report = project.join(".chen/chennai-reports/golem-report.json");
    std::fs::write(&report, "made up").unwrap();
    let mut driver = first_screen(&home, &project);
    tick_until(&mut driver, "said", |d| d.app.status.contains("damaged and is being made again"));
    driver.app.execute(":golem_summary");
    tick_until(&mut driver, "the findings", has_the_flow);
    assert_eq!((runs(&home), driver.app.start_problem()), (2, None));

    // The same without a stamp, which says that someone else put it there.
    std::fs::remove_dir_all(project.join(".chen")).unwrap();
    std::fs::write(project.join("golem-report.json"), "made up").unwrap();
    let mut driver = first_screen(&home, &project);
    tick_until(&mut driver, "the start", |d| d.app.init_phase == InitPhase::Ready);
    let why = driver.app.start_problem().unwrap();
    assert!(why.contains("golem-report.json cannot be read") && why.contains("Delete it"), "{why}");
    assert_eq!(runs(&home), 2);
}

#[test]
fn a_locked_atom_is_not_replaced_and_its_findings_come_when_it_is_analyzed() {
    let name = "a_locked_atom_is_not_replaced_and_its_findings_come_when_it_is_analyzed";
    let Some(home) = home(name) else { return };
    let project = home.join("project");
    std::fs::create_dir(&project).unwrap();
    std::fs::write(project.join("app.py"), "print('made up')\n").unwrap();
    std::fs::write(project.join("app.atom"), "H:2,made up").unwrap();
    std::fs::write(project.join("sbom.cdx.json"), SBOM).unwrap();
    std::fs::write(home.join("locked"), "").unwrap();
    let mut driver = first_screen(&home, &project);
    tick_until(&mut driver, "the start", |d| d.app.init_phase == InitPhase::Ready);
    let why = driver.app.start_problem().unwrap();
    assert!(why.contains("another chennai has this project open"), "{why}");
    for _ in 0..20 {
        driver.tick();
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!((runs(&home), &driver.app.analysis.note), (0, &None), "an atom that was not read stays");

    std::fs::remove_file(home.join("locked")).unwrap();
    driver.app.execute(":analyze");
    tick_until(&mut driver, "the findings", |d| d.app.findings.progress == Progress::Done);
    assert!(driver.app.engine.is_some() && runs(&home) == 1);
    assert_eq!(driver.app.start_problem(), None);
}

/// An audit or a scan of an interface must not report about the code as it was.
#[test]
fn a_run_of_an_edited_project_gets_an_atom_of_the_code_as_it_is() {
    let name = "a_run_of_an_edited_project_gets_an_atom_of_the_code_as_it_is";
    let Some(home) = home(name) else { return };
    let project = home.join("project");
    std::fs::create_dir(&project).unwrap();
    std::fs::write(project.join("app.py"), "print('made up')\n").unwrap();
    std::fs::write(project.join("sbom.cdx.json"), SBOM).unwrap();
    // An atom that came with the project, which the session makes again.
    std::fs::write(project.join("app.atom"), "H:2,made up").unwrap();
    let mut driver = first_screen(&home, &project);
    let done = |d: &Driver| runs(&home) > 0 && d.app.analysis.note.is_none() && d.app.findings.progress == Progress::Done;
    tick_until(&mut driver, "the first analysis", done);
    let made = runs(&home);

    // What stands in for the run notes what it was given.
    let program = home.join("run");
    let script = "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  [ \"$1\" = --atom-copy ] && echo \"$2\" >> \"$HOME/given\"\n  shift\ndone\n";
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let mut config = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
    config.enabled = false;
    let mut hub = Hub::new(Template::new(config), Limits::load(), Waker::default());
    hub.set_program(program);
    let reserved = hub.reserve(&project);
    hub.adopt(reserved, driver);
    let mut scan = || {
        hub.start(0, Start::Scan).unwrap();
        let end = Instant::now() + Duration::from_secs(30);
        while !hub.workflows().iter().all(|w| w.status.is_over()) {
            hub.tick();
            assert!(Instant::now() < end, "the run did not end");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let given = || std::fs::read_to_string(home.join("given")).unwrap_or_default().lines().count();
    scan();
    assert_eq!((runs(&home), given()), (made, 1), "a current atom is given as it is");
    std::fs::write(project.join("app.py"), "print('made up and changed')\n").unwrap();
    scan();
    assert_eq!((runs(&home), given()), (made + 1, 2), "older code is analyzed before the run");
}
