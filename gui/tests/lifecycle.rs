//! What closing, opening another project and a fault leave behind.

mod support;

#[cfg(unix)]
use chennai_gui::args::Args;
use chennai_gui::menu;
use chennai_gui::state::State;
use chennai_gui::state::settings::Theme;
#[cfg(unix)]
use chennai_gui::state::start::Phase;
use rune::{MenuItem, Runtime};
use support::*;

fn entry(title: &str) -> MenuItem<State> {
    fn find(items: &[MenuItem<State>], title: &str) -> Option<MenuItem<State>> {
        items.iter().find_map(|item| {
            let below = || item.children().and_then(|children| find(children, title));
            (item.title() == title).then(|| item.clone()).or_else(below)
        })
    }
    find(&menu::items(&[]), title).unwrap_or_else(|| panic!("no entry {title}"))
}

/// Choose an entry of the menu bar.
fn choose(rt: &mut Runtime<State>, title: &str) {
    let item = entry(title);
    rt.state.jobs.handle().unwrap().update(move |s, tx| {
        item.invoke(s, tx);
    });
    settle(rt);
}

#[test]
fn a_job_that_stops_by_a_fault_is_said_in_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, project(dir.path()));
    rt.state.jobs.run(|| panic!("out of paper"), |_, (): (), _| {});
    wait(&mut rt, |rt| rt.state.toasts.iter().any(|t| t.text.contains("out of paper")));
    assert!(rt.state.ready());
}

#[test]
fn settings_that_cannot_be_written_are_said_once_in_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("gui.json");
    std::fs::write(&file, "{}").unwrap();
    let mut permissions = file.metadata().unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&file, permissions).unwrap();
    let mut state = State::default();
    state.remember_in(file.clone());
    let mut rt = start(state);
    choose(&mut rt, "Dark");
    assert!(rt.state.toasts.iter().any(|t| t.text.contains("were not saved")), "no message");
    assert_eq!(rt.state.settings.theme, Theme::Dark);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "{}");
}

/// A project with an atom, and an engine that never answers: its start does not end.
#[cfg(unix)]
mod starting {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    struct Slow {
        dir: tempfile::TempDir,
        engine: PathBuf,
    }

    impl Slow {
        fn new() -> Slow {
            let dir = tempfile::tempdir().unwrap();
            let engine = dir.path().join("engine");
            // It adds which process it is to a file beside it.
            std::fs::write(&engine, "#!/bin/sh\necho $$ >> \"$0.pids\"\nexec sleep 60\n").unwrap();
            std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o755)).unwrap();
            Slow { dir, engine }
        }

        fn project(&self, name: &str) -> PathBuf {
            let project = self.dir.path().join(name);
            std::fs::create_dir(&project).unwrap();
            std::fs::write(project.join("app.atom"), "not read by this engine").unwrap();
            project
        }

        fn window(&self) -> Runtime<State> {
            let engine = Some(self.engine.display().to_string());
            start(State::new(Args { engine, ..Default::default() }))
        }
    }

    /// Open `project` from the menu and give the engine that its start runs.
    fn open_path(rt: &mut Runtime<State>, slow: &Slow, project: &Path) -> String {
        let pids = slow.engine.with_extension("pids");
        let count = || std::fs::read_to_string(&pids).map_or(0, |p| p.lines().count());
        let before = count();
        let chosen = menu::items(&[project.to_path_buf()]);
        let recent = chosen.iter().find_map(|i| i.children()).and_then(|c| c.first()).unwrap().clone();
        rt.state.jobs.handle().unwrap().update(move |s, tx| {
            recent.invoke(s, tx);
        });
        wait(rt, |_| count() > before);
        std::fs::read_to_string(&pids).unwrap().lines().last().unwrap().to_string()
    }

    /// Close the project, and wait for the thread that ends its programs.
    fn close(rt: &mut Runtime<State>) {
        choose(rt, "Close project");
        if has(rt, "close-yes") {
            click(rt, "close-yes");
        }
        rt.state.ending.take().expect("nothing is ended").join().unwrap();
    }

    fn runs(pid: &str) -> bool {
        Command::new("kill").args(["-0", pid]).output().unwrap().status.success()
    }

    fn files(project: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(project).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    /// With the real engine and a project that has an atom:
    /// `CHENNAI_GUI_PROJECT=... CHENNAI_GUI_ENGINE=... cargo test --test lifecycle -- --ignored`.
    #[test]
    #[ignore = "needs an analyzed project and the engine"]
    fn closing_a_project_leaves_no_child_process() {
        let project = PathBuf::from(std::env::var_os("CHENNAI_GUI_PROJECT").expect("CHENNAI_GUI_PROJECT"));
        let engine = std::env::var("CHENNAI_GUI_ENGINE").ok();
        let mut rt = start(State::new(Args { engine, ..Default::default() }));
        let children = || {
            let said = Command::new("pgrep").args(["-P", &std::process::id().to_string()]).output().unwrap();
            // Without pgrep itself, which has ended by now.
            String::from_utf8_lossy(&said.stdout).split_whitespace().filter(|p| runs(p)).map(String::from).collect::<Vec<_>>()
        };
        let chosen = menu::items(std::slice::from_ref(&project));
        let recent = chosen.iter().find_map(|i| i.children()).and_then(|c| c.first()).unwrap().clone();
        rt.state.jobs.handle().unwrap().update(move |s, tx| {
            recent.invoke(s, tx);
        });
        // A large atom takes a while.
        for _ in 0..12 {
            if rt.state.ready() {
                break;
            }
            wait(&mut rt, |rt| rt.state.start.phase != Phase::Starting || !children().is_empty());
            std::thread::sleep(std::time::Duration::from_secs(1));
            settle(&mut rt);
        }
        let running = children();
        assert!(!running.is_empty(), "no engine was started: {:?}", rt.state.start.phase);
        close(&mut rt);
        assert!(running.iter().all(|p| !runs(p)), "still running: {running:?}");
        assert!(children().is_empty());
    }

    #[test]
    fn each_project_has_its_own_engine_and_closing_it_ends_only_that_one() {
        let slow = Slow::new();
        let (first, second) = (slow.project("first"), slow.project("second"));
        let mut rt = slow.window();
        let one = open_path(&mut rt, &slow, &first);
        assert_eq!(rt.state.start.phase, Phase::Starting);
        assert!(runs(&one));

        let two = open_path(&mut rt, &slow, &second);
        assert!(runs(&one) && runs(&two), "opening another project ended an engine");
        assert_eq!(rt.state.hub.sessions().len(), 2);
        assert_eq!(rt.state.start.path.as_deref(), Some(second.as_path()));
        // The same folder again is the project that is open already.
        rt.state.jobs.handle().unwrap().update({
            let first = first.clone();
            move |s, _| chennai_gui::bridge::open(s, first)
        });
        settle(&mut rt);
        assert_eq!(rt.state.hub.sessions().len(), 2);
        assert_eq!(rt.state.start.path.as_deref(), Some(first.as_path()));

        // A project that is being opened is closed only after a question.
        choose(&mut rt, "Close project");
        assert!(runs(&one) && has(&rt, "close-yes"));
        click(&mut rt, "close-yes");
        rt.state.ending.take().expect("nothing is ended").join().unwrap();
        assert!(!runs(&one), "the engine of the closed project still runs");
        assert!(runs(&two));
        assert_eq!(rt.state.start.path.as_deref(), Some(second.as_path()));

        close(&mut rt);
        assert!(!runs(&two), "the engine of the closed project still runs");
        // The answer of a start that was given up changes nothing.
        for _ in 0..20 {
            settle(&mut rt);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(rt.state.hub.sessions().is_empty() && has(&rt, "open-folder"));
        for project in [&first, &second] {
            assert!(files(project).contains(&"app.atom".to_string()), "{:?}", files(project));
        }
    }
}

#[test]
fn what_a_job_answers_after_another_project_was_opened_is_dropped() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    std::fs::write(a.path().join("only_in_a.go"), "x").unwrap();
    std::fs::write(b.path().join("only_in_b.go"), "x").unwrap();
    let mut rt = start(State::default());
    open(&mut rt, project(a.path()));
    let (go, wait_for) = std::sync::mpsc::channel::<()>();
    rt.state.jobs.run(move || wait_for.recv().ok(), |s, _, tx| s.toast("late", tx));
    rt.state.jobs.run(|| std::thread::sleep(std::time::Duration::from_millis(200)), |_, (), _| panic!("answered"));
    // The tree of the first project is being read when the second one is opened.
    let second = project(b.path());
    rt.state.jobs.handle().unwrap().update(move |s, tx| {
        s.go(chennai_gui::state::Section::Files);
        s.open_palette();
        s.palette.open = None;
        s.close();
        s.opened(second, tx);
    });
    go.send(()).unwrap();
    for _ in 0..40 {
        settle(&mut rt);
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    rt.state.jobs.handle().unwrap().update(|s, _| {
        s.go(chennai_gui::state::Section::Files);
        s.open_palette();
    });
    wait(&mut rt, |rt| rt.state.files.tree.is_some() && !rt.state.palette.files.is_empty());
    let tree: Vec<_> = rt.state.files.tree.as_ref().unwrap().nodes.iter().map(|n| n.path.clone()).collect();
    assert_eq!(tree, ["only_in_b.go"]);
    assert_eq!(*rt.state.palette.files, ["only_in_b.go"]);
    assert!(rt.state.toasts.iter().all(|t| t.text != "late"));
}

#[test]
fn a_project_that_is_named_from_the_current_folder_is_opened_by_its_full_path() {
    let mut rt = start(State::default());
    rt.state.jobs.handle().unwrap().update(|s, _| chennai_gui::bridge::open(s, "no-such-project".into()));
    settle(&mut rt);
    let wanted = std::env::current_dir().unwrap().join("no-such-project");
    assert_eq!(rt.state.start.path.as_deref(), Some(wanted.as_path()));
}
