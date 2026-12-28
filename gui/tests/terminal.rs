//! Ghostty and Rex from the window. No test opens a terminal: each gives the window a machine of
//! its own, which notes what it was asked to open.

mod support;

use chennai::findings::editor::EditorCommand;
use chennai::terminals::{Choice, Found, Kind, Launch, Opened, Place};
use chennai_gui::args::Args;
use chennai_gui::state::State;
use chennai_gui::state::palette::{Does, Own};
use chennai_gui::state::terminal::Terminals;
use rune::{Runtime, Tx};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use support::*;

#[derive(Default)]
struct Machine {
    variable: Option<String>,
    inside: Option<Kind>,
    installed: Vec<Kind>,
    refuses: Option<&'static str>,
    opened: Mutex<Vec<(Kind, Launch, Place)>>,
    /// What a copy of an analysis held when the terminal interface was started on it.
    copied: Mutex<Vec<String>>,
}

impl Terminals for Machine {
    fn variable(&self) -> Option<String> {
        self.variable.clone()
    }

    fn inside(&self) -> Option<Kind> {
        self.inside
    }

    fn installed(&self) -> Vec<Found> {
        self.installed.iter().map(|&kind| Found { kind, program: "/nowhere".into() }).collect()
    }

    fn unsupported(&self) -> Option<String> {
        None
    }

    fn preferred(&self, choice: Choice) -> Option<Kind> {
        match choice {
            Choice::Off => None,
            Choice::Auto => self.inside.or_else(|| self.installed.first().copied()),
            chosen => chosen.kind(),
        }
    }

    fn open(&self, kind: Kind, launch: &Launch, place: Place) -> Result<Opened, String> {
        if let Some(copy) = option(launch, "--atom-copy") {
            self.copied.lock().unwrap().push(std::fs::read_to_string(copy).unwrap());
        }
        self.opened.lock().unwrap().push((kind, launch.clone(), place));
        match self.refuses {
            Some(why) => Err(why.into()),
            None => Ok(Opened { said: format!("opened in a new window in {}", kind.title()), pane: None, attach: None }),
        }
    }

    fn terminal_interface(&self, project: &Path) -> Result<Launch, String> {
        Ok(Launch::new("/opt/chennai", vec!["--".into(), project.into()]).in_folder(project))
    }
}

fn option(launch: &Launch, name: &str) -> Option<String> {
    let at = launch.args.iter().position(|a| a == name)?;
    launch.args.get(at + 1).map(|v| v.to_string_lossy().into_owned())
}

fn words(launch: &Launch) -> Vec<String> {
    launch.args.iter().map(|a| a.to_string_lossy().into_owned()).collect()
}

struct Window {
    rt: Runtime<State>,
    machine: Arc<Machine>,
    project: PathBuf,
    config: tempfile::TempDir,
    _dir: tempfile::TempDir,
}

fn window(machine: Machine, args: Args, file: &str) -> Window {
    let config = tempfile::tempdir().unwrap();
    std::fs::write(config.path().join("config.toml"), file).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let project = chennai::shared::programs::RealPath::real_path(dir.path()).unwrap();
    let machine = Arc::new(machine);
    let mut state = State::new(args);
    state.terminals = machine.clone();
    state.remember_in(config.path().join("gui.json"));
    let mut rt = start(state);
    open(&mut rt, scanned(&project));
    Window { rt, machine, project, config, _dir: dir }
}

fn both() -> Machine {
    Machine { installed: vec![Kind::Ghostty, Kind::Rex], ..Default::default() }
}

impl Window {
    fn change(&mut self, change: impl FnOnce(&mut State, &mut Tx) + Send + 'static) {
        self.rt.state.jobs.handle().expect("a connected app").update(change);
        settle(&mut self.rt);
    }

    /// The message that follows a job.
    fn said(&mut self, part: &str) -> String {
        let found = |rt: &Runtime<State>| rt.state.toasts.iter().find(|t| t.text.contains(part)).map(|t| t.text.clone());
        wait(&mut self.rt, |rt| found(rt).is_some());
        found(&self.rt).unwrap()
    }

    /// Ask for an editor that draws in a terminal, as the core does.
    fn edit(&mut self) {
        self.change(|s, tx| {
            let app = s.app_mut().unwrap();
            app.editor_request =
                Some(EditorCommand { program: "/usr/bin/vim".into(), args: vec!["+4".into(), "app.go".into()], in_terminal: true });
            s.tick(tx);
        });
    }

    fn opened(&self) -> Vec<(Kind, Launch, Place)> {
        self.machine.opened.lock().unwrap().clone()
    }

    fn interface(&mut self) {
        self.change(|s, _| s.open_in_terminal_interface());
    }
}

#[test]
fn an_editor_that_draws_in_a_terminal_opens_in_the_terminal_that_is_preferred() {
    let mut w = window(both(), Args::default(), "terminal = \"rex\"\n");
    w.edit();
    w.said("vim opened in a new window in Rex");
    let [(kind, launch, place)] = &w.opened()[..] else { panic!("one opening") };
    assert_eq!((*kind, *place), (Kind::Rex, Place::Window));
    assert_eq!(launch.program, Path::new("/usr/bin/vim"));
    assert_eq!(words(launch), ["+4", "app.go"]);
    assert_eq!(launch.cwd, w.project);
    // The file is read each time.
    std::fs::write(w.config.path().join("config.toml"), "terminal = \"ghostty\"\n").unwrap();
    w.edit();
    w.said("vim opened in a new window in Ghostty");
}

#[test]
fn without_a_terminal_the_editor_is_refused_with_what_to_do() {
    let mut w = window(Machine::default(), Args::default(), "");
    w.edit();
    let said = w.said("vim draws in a terminal");
    for part in ["Set VISUAL", "Neither Ghostty nor Rex was found", "in the settings"] {
        assert!(said.contains(part), "{said}");
    }
    assert!(w.opened().is_empty());

    let mut w = window(both(), Args::default(), "terminal = \"off\"\n");
    w.edit();
    assert!(w.said("vim draws in a terminal").contains("The terminal is off (config.toml)"));
    assert!(w.opened().is_empty());

    let machine = Machine { variable: Some("iterm".into()), ..both() };
    let mut w = window(machine, Args::default(), "");
    w.edit();
    assert!(w.said("vim draws in a terminal").contains("auto, ghostty, rex, tmux or off"));
    assert!(w.opened().is_empty());
}

#[test]
fn what_the_terminal_says_when_it_fails_is_shown() {
    let machine = Machine { refuses: Some("Rex: the server is not there"), ..both() };
    let mut w = window(machine, Args { terminal: Some(Choice::Rex), ..Default::default() }, "");
    w.edit();
    assert_eq!(w.said("the server"), "Rex: the server is not there");
}

#[test]
fn the_terminal_interface_is_started_on_the_project_with_what_the_window_was_given() {
    let here = std::env::current_dir().unwrap();
    let machine = Machine { inside: Some(Kind::Rex), ..both() };
    let mut w = window(machine, Args::default(), "");
    w.rt.state.args = Args {
        path: Some(w.project.clone()),
        source: Some("code".into()),
        reports_dir: Some("out".into()),
        work_dir: Some("/work".into()),
        engine: Some("chennai-engine-of-mine".into()),
        model: Some("m1".into()),
        api_key: Some("sk-very-secret".into()),
        provider: Some("openai".into()),
        terminal: Some(Choice::Ghostty),
        ..Default::default()
    };
    w.interface();
    w.said("chennai opened in a new window in Ghostty");
    let [(kind, launch, place)] = &w.opened()[..] else { panic!("one opening") };
    assert_eq!((*kind, *place), (Kind::Ghostty, Place::Window));
    let args = words(launch);
    assert_eq!(args[args.len() - 2..], ["--".to_string(), w.project.display().to_string()]);
    let full = |name: &str| here.join(name).display().to_string();
    assert_eq!(option(launch, "--source"), Some(full("code")));
    assert_eq!(option(launch, "--reports-dir"), Some(full("out")));
    assert_eq!(option(launch, "--work-dir").as_deref(), Some("/work"));
    assert_eq!(option(launch, "--engine").as_deref(), Some("chennai-engine-of-mine"));
    assert_eq!(option(launch, "--terminal").as_deref(), Some("ghostty"));
    // The key is in the environment of the program only, and no argument holds it.
    assert!(!args.iter().any(|a| a.contains("sk-very-secret")), "{args:?}");
    let set = |name: &str| launch.env.iter().find(|(n, _)| n == name).map(|(_, v)| v.to_string_lossy().into_owned());
    assert_eq!(set("OPENAI_API_KEY").as_deref(), Some("sk-very-secret"));
    assert_eq!(set("CHENNAI_MODEL").as_deref(), Some("m1"));
    assert_eq!(set("CHENNAI_PROVIDER").as_deref(), Some("openai"));
    // No analysis is open here.
    assert_eq!(option(launch, "--atom-copy"), None);
}

#[test]
fn the_source_and_the_reports_of_the_command_line_are_not_given_to_another_project() {
    let mut w = window(both(), Args::default(), "");
    w.rt.state.args = Args { path: Some("/another".into()), source: Some("code".into()), reports_dir: Some("out".into()), ..Default::default() };
    w.interface();
    w.said("chennai opened");
    let launch = &w.opened()[0].1;
    assert_eq!(words(launch), ["--".to_string(), w.project.display().to_string()]);
}

/// The window has the atom open and locked, so the terminal interface works on a copy of it.
#[test]
fn an_analysis_that_is_open_is_given_as_a_copy() {
    let mut w = window(both(), Args::default(), "");
    let atom = w.project.join("app.atom");
    std::fs::write(&atom, "the analysis").unwrap();
    let path = atom.display().to_string();
    w.change(move |s, _| {
        let app = s.app_mut().unwrap();
        (app.non_atom, app.atom_path) = (false, path);
    });
    w.interface();
    w.said("chennai opened");
    w.interface();
    wait(&mut w.rt, |_| w.machine.opened.lock().unwrap().len() == 2);
    let copies: Vec<PathBuf> =
        w.opened().iter().map(|(_, launch, _)| option(launch, "--atom-copy").expect("a copy").into()).collect();
    // One for each, so that none is written over while it is open.
    assert_ne!(copies[0], copies[1]);
    assert!(copies.iter().all(|c| c.ends_with("session.atom") && c.starts_with(&w.project) && c.is_file()));
    assert_eq!(*w.machine.copied.lock().unwrap(), ["the analysis", "the analysis"]);
}

#[test]
fn a_copy_that_nothing_opens_is_removed() {
    let machine = Machine { refuses: Some("Ghostty was not found"), ..both() };
    let mut w = window(machine, Args::default(), "");
    let atom = w.project.join("app.atom");
    std::fs::write(&atom, "the analysis").unwrap();
    let path = atom.display().to_string();
    w.change(move |s, _| {
        let app = s.app_mut().unwrap();
        (app.non_atom, app.atom_path) = (false, path);
    });
    w.interface();
    w.said("Ghostty was not found");
    let copy = option(&w.opened()[0].1, "--atom-copy").unwrap();
    assert!(!Path::new(&copy).exists() && !Path::new(&copy).parent().unwrap().exists());
}

#[test]
fn the_menu_and_the_palette_offer_the_terminal_interface() {
    let mut w = window(both(), Args::default(), "");
    let titles: Vec<String> = chennai_gui::menu::items(&[]).iter().map(|i| i.title().to_string()).collect();
    assert!(titles.iter().any(|t| t == "Open in the terminal interface"), "{titles:?}");
    w.change(|s, _| {
        s.open_palette();
        s.palette.open.as_mut().unwrap().query.text = "terminal interface".into();
        s.search_palette();
    });
    let items = w.rt.state.palette.open.as_ref().unwrap().items.clone();
    let at = items.iter().position(|i| i.does == Does::Own(Own::TerminalInterface)).expect("an entry");
    w.change(move |s, _| s.palette.open.as_mut().unwrap().at = at);
    press(&mut w.rt, rune::Key::Enter, rune::Mods::default());
    w.said("chennai opened in a new window in Ghostty");
}

fn page(w: &mut Window) {
    w.change(|s, _| s.show_preferences());
    wait(&mut w.rt, |rt| rt.state.preferences.as_ref().is_some_and(|p| p.read.is_some()));
}

#[test]
fn the_settings_page_says_what_is_there_and_writes_the_choice() {
    let machine = Machine { inside: Some(Kind::Rex), ..both() };
    let mut w = window(machine, Args::default(), "# mine\nmodel = \"m1\"\n");
    page(&mut w);
    let shown = tree(&w.rt);
    for part in ["Found Ghostty and Rex.", "The window was started from Rex.", "Rex is used."] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    let file = w.config.path().join("config.toml");
    let text = || std::fs::read_to_string(&file).unwrap();
    click(&mut w.rt, "terminal-1");
    wait(&mut w.rt, |rt| text().contains("terminal") && tree(rt).contains("Ghostty is used."));
    assert_eq!(text(), "# mine\nmodel = \"m1\"\nterminal = \"ghostty\"\n");
    click(&mut w.rt, "terminal-3");
    wait(&mut w.rt, |rt| text().contains("\"tmux\"") && tree(rt).contains("tmux is used."));
    click(&mut w.rt, "terminal-4");
    wait(&mut w.rt, |rt| text().contains("\"off\"") && tree(rt).contains("No terminal is opened."));
    // What is chosen counts for the next editor.
    w.change(|s, _| s.show_preferences());
    w.edit();
    w.said("The terminal is off");
}

#[test]
fn the_settings_page_says_what_wins_over_the_file() {
    let mut w = window(both(), Args { terminal: Some(Choice::Rex), ..Default::default() }, "terminal = \"off\"\n");
    page(&mut w);
    assert!(tree(&w.rt).contains("--terminal is rex and wins over the file."), "{}", tree(&w.rt));

    let machine = Machine { variable: Some("ghostty".into()), ..both() };
    let mut w = window(machine, Args::default(), "");
    page(&mut w);
    assert!(tree(&w.rt).contains("CHENNAI_TERMINAL is ghostty and wins over the file."));

    let mut w = window(both(), Args::default(), "terminal = \"kitty\"\n");
    page(&mut w);
    assert!(tree(&w.rt).contains("auto, ghostty, rex, tmux or off"), "{}", tree(&w.rt));
}
