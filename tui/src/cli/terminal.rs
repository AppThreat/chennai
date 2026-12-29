//! The terminal: its screen and keys, and the questions that are asked before it is taken. Nothing
//! of this is in the library, so that another interface never touches the terminal.

use super::sessions::{self, View};
use chennai::findings::editor::EditorCommand;
use chennai::hub::Hub;
use chennai::outside;
use chennai::hub::recent::Recent;
use chennai::projects::{Page, Places as ProjectPlaces, Said, is_project};
use chennai::shared;
use chennai::startup::{Host, Notice};
use chennai::app::Rescan;
use chennai::config::Config;
use chennai::terminals::background::{self, Answer, Late};
use chennai::themes::Places;
use chennai::ui::theme::{Asked, Terminal, Wanted};
use chennai::ui::theme_picker::Appearance;
use chennai::agent_pane::AgentPane;
use chennai::terminals::{Kind, Launch, OpenProject, Opened, Place, Presence};
use crossterm::{
    event::{
        self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event, KeyEventKind,
        MouseButton, MouseEventKind,
    },
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Asks on standard error and reads the answer from standard input.
pub struct Prompts;

impl Host for Prompts {
    fn confirm(&self, question: &str) -> bool {
        // A run that an interface started has no person to ask.
        if chennai::events::enabled() {
            chennai::events::emit(chennai::events::Event::Question { text: question.to_string() });
            return false;
        }
        prompt_yes_no(question)
    }

    fn notice(&self, notice: Notice) {
        match notice {
            Notice::Installing => {
                eprint!("Installing cdxgen, atom, and atom-parsetools... ");
                let _ = io::stderr().flush();
            }
            Notice::Installed => eprintln!("done."),
            Notice::Tip(tip) => eprintln!("Tip: {tip}"),
        }
    }
}

/// Prompt the user on stderr for a yes/no answer and return the boolean.
///
/// The prompt is printed on stderr, then a single line is read from stdin.
/// An empty response, `y`, `Y`, `yes`, or `Yes` are all treated as affirmative;
/// everything else is `false`.
fn prompt_yes_no(prompt: &str) -> bool {
    eprint!("{} [Y/n] ", prompt);
    // Flush stderr so the prompt appears before we block on stdin.
    let _ = std::io::stderr().flush();
    let mut input = String::new();
    match std::io::stdin().read_line(&mut input) {
        Ok(_) => {
            let trimmed = input.trim().to_lowercase();
            trimmed.is_empty() || trimmed == "y" || trimmed == "yes"
        }
        Err(_) => false,
    }
}

/// Show the list of all projects where a start names none: when several were open the last time,
/// or when the current folder holds no code. Returns what is to be opened, the first on screen;
/// none means the current folder. Leaving the list ends chennai.
pub fn choose_start(asked: &Asked) -> Vec<PathBuf> {
    let Ok(here) = std::env::current_dir() else { return Vec::new() };
    let terminal = io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal();
    let has_code = is_project(&here);
    if !terminal || !list_wanted(&chennai::hub::recent::load(), has_code) {
        return Vec::new();
    }
    let mut page = Page::new(ProjectPlaces::of_user());
    page.here = Some(here);
    match list_alone(asked, &mut page) {
        Ok(Some(paths)) => paths,
        Ok(None) => std::process::exit(0),
        Err(why) => {
            eprintln!("chennai: the list of projects could not be shown: {why}");
            Vec::new()
        }
    }
}

/// One project is opened from its own folder as quickly as it is chosen from a list, so that
/// whoever goes from folder to folder is not shown it at every start.
fn list_wanted(known: &Recent, here_has_code: bool) -> bool {
    known.open.len() > 1 || (!here_has_code && !known.recent.is_empty())
}

/// The list on a screen of its own, before there is any session. `None` when it was left.
fn list_alone(asked: &Asked, page: &mut Page) -> io::Result<Option<Vec<PathBuf>>> {
    restore_on_panic();
    enable_raw_mode()?;
    let mut answer = ask_background(&asked.wanted);
    let (mut appearance, _) = appearance(asked, answer.color);
    let mut typed = std::mem::take(&mut answer.typed).into_iter();
    let mut late = answer.late.then(|| Late::new(answer.begun));
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let mut terminal = ratatui::Terminal::new(outside::screen::Screen::new(stdout))?;
    let shown = run_list(&mut terminal, page, &mut appearance, &mut typed, &mut late);
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, DisableMouseCapture)?;
    terminal.show_cursor()?;
    shown
}

fn run_list<B: ratatui::backend::Backend<Error = io::Error>>(
    terminal: &mut ratatui::Terminal<B>,
    page: &mut Page,
    appearance: &mut Appearance,
    typed: &mut impl Iterator<Item = crossterm::event::KeyEvent>,
    late: &mut Option<Late>,
) -> io::Result<Option<Vec<PathBuf>>> {
    let mut changed = true;
    let mut said = Said::Nothing;
    for key in typed {
        said = page.key(key);
        if said != Said::Nothing {
            break;
        }
    }
    loop {
        match said {
            Said::Open(paths) => return Ok(Some(paths)),
            Said::Leave => return Ok(None),
            Said::Nothing => {}
        }
        said = Said::Nothing;
        changed |= page.poll();
        if std::mem::take(&mut changed) {
            let theme = appearance.shown().clone();
            terminal.draw(|frame| {
                chennai::ui::projects::render(frame, &theme, frame.area(), page);
                chennai::ui::paint(frame, &theme);
            })?;
        }
        if !event::poll(Duration::from_millis(50))? {
            continue;
        }
        match event::read()? {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                if !late.as_mut().is_some_and(|late| late.takes(&key)) {
                    said = page.key(key);
                    changed = true;
                }
            }
            Event::Mouse(m) => {
                let by = match m.kind {
                    MouseEventKind::ScrollDown => 1,
                    MouseEventKind::ScrollUp => -1,
                    _ => continue,
                };
                page.choose(page.chosen.saturating_add_signed(by));
                changed = true;
            }
            Event::Resize(..) => changed = true,
            _ => {}
        }
    }
}

/// Have a text that is pasted arrive as one event, so that a line end or a letter in it is not taken
/// for a key. A terminal that cannot do this sends it as keys.
fn paste_as_one(on: bool) {
    let _ = match on {
        true => execute!(io::stdout(), EnableBracketedPaste),
        false => execute!(io::stdout(), DisableBracketedPaste),
    };
}

/// Give the terminal back, when the interface has it.
pub fn restore() {
    if !crossterm::terminal::is_raw_mode_enabled().unwrap_or(false) {
        return;
    }
    // Let a frame that is being drawn finish.
    thread::sleep(Duration::from_millis(60));
    outside::leave();
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture, crossterm::cursor::Show);
    paste_as_one(false);
}

/// Ask the terminal for its background, unless nothing is colored or it cannot be asked.
pub(super) fn ask_background(wanted: &Wanted) -> Answer {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        // The console of Linux takes the question for a command about its palette.
        let can = !matches!(std::env::var("TERM").as_deref(), Ok("linux" | "dumb"));
        if can && *wanted != Wanted::NoColor && io::stdin().is_terminal() && io::stdout().is_terminal() {
            return background::ask(io::stdin().as_fd(), io::stdout().as_fd(), background::WAIT);
        }
    }
    let _ = (wanted, background::WAIT);
    Answer::default()
}

/// The colors for a terminal with the background `color`, and why they are not those asked for.
pub(super) fn appearance(asked: &Asked, color: Option<u32>) -> (Appearance, Option<String>) {
    let env = |name: &str| std::env::var(name).ok();
    let terminal = Terminal::new(env, color);
    let file = Config::config_dir().join("config.toml");
    let (appearance, problem) = Appearance::new(asked.wanted.clone(), terminal, Places::of_user(), file);
    (appearance.with_no_color(env("NO_COLOR").is_some_and(|v| !v.is_empty())), problem)
}

/// Give the screen back before the message of a panic of this thread is written.
pub(super) fn restore_on_panic() {
    // The message of a panic is lost on the other screen, and the shell gets a raw terminal.
    let drawing = thread::current().id();
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        if thread::current().id() == drawing {
            restore();
        }
        before(panic);
    }));
}

/// Take the screen, show the sessions until they are left, and give the screen back. An editor that
/// draws in a terminal opens in a split of `split`, where there is one.
pub fn run(
    mut hub: Hub,
    asked: Asked,
    split: Option<Kind>,
    presence: Option<Presence>,
    listed: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    restore_on_panic();
    enable_raw_mode()?;
    // Before the interface takes input, so that what is typed meanwhile is not lost.
    let mut answer = ask_background(&asked.wanted);
    let (appearance, problem) = appearance(&asked, answer.color);
    if let Some(problem) = asked.problem.or(problem) {
        hub.with_current(|driver| driver.app.status = chennai::views::one_line(&problem).to_string());
    }
    let mut view = View::default();
    view.appearance = Some(appearance);
    if listed {
        sessions::show_projects(&mut view);
    }
    for key in std::mem::take(&mut answer.typed) {
        sessions::key(&mut hub, &mut view, key);
    }
    let late = answer.late.then(|| Late::new(answer.begun));
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    paste_as_one(true);
    let backend = outside::screen::Screen::new(stdout);
    let mut terminal = ratatui::Terminal::new(backend)?;

    let result = run_app(&mut terminal, &mut hub, view, late, split, presence);

    outside::leave();
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, DisableMouseCapture)?;
    paste_as_one(false);
    terminal.show_cursor()?;
    // Workflows that run write what they have to their folders before chennai is gone.
    hub.end();

    result.map_err(|e| Box::new(e) as Box<dyn std::error::Error>)
}

fn run_app<B: ratatui::backend::Backend<Error = io::Error>>(
    terminal: &mut ratatui::Terminal<B>,
    hub: &mut Hub,
    mut view: View,
    mut late: Option<Late>,
    split: Option<Kind>,
    mut presence: Option<Presence>,
) -> io::Result<()> {
    let theme = chennai::ui::theme::Theme::dark();
    // The projects that were written down last, to offer them when chennai is started again.
    let mut remembered = Vec::new();
    let mut frames = Frames::new(Instant::now());
    let mut splitting: Option<Splitting> = None;
    let settings = outside::Settings::load();
    if let Some(problem) = settings.problems.first() {
        let problem = problem.clone();
        hub.with_current(|driver| driver.app.status = problem);
    }
    let rescan = match Config::rescan_on_save() {
        Ok(true) => Rescan::OnSave,
        Ok(false) => Rescan::Ask,
        Err(problem) => {
            hub.with_current(|driver| driver.app.status = problem);
            Rescan::Ask
        }
    };
    if let (_, Some(problem)) = Config::memory_store() {
        hub.with_current(|driver| driver.app.status = problem);
    }
    let links = settings.links && outside::Terminal::here().links;
    let links = links.then(outside::Links::here);
    let (mut teller, mut watch) = (outside::Teller::new(settings.progress), outside::Watch::default());
    let mut said = outside::Said::default();
    let mut pane = PaneOfAgent::default();
    loop {
        shared::run::hold_if_stopping();
        hub.look_after_saves(rescan);
        frames.changed |= hub.tick();
        frames.changed |= sessions::tick(hub, &mut view);
        let copy = |driver: &mut chennai::driver::Driver| {
            driver.app.clipboard_request.take().map(|text| (text, driver.app.context.clone()))
        };
        if let Some((text, context)) = hub.with_current(copy).flatten() {
            // The terminal is asked, and the system where the terminal may not do it.
            let mut out = io::stdout();
            out.write_all(shared::clipboard::osc52(&text).as_bytes())?;
            out.flush()?;
            shared::clipboard::hand_to_helper(context, &text);
        }
        if frames.due(Instant::now(), hub.animating()) {
            hub.spinner = hub.spinner.wrapping_add(1);
            hub.with_current(|driver| driver.app.advance_spinner());
            frames.changed = true;
        }
        if let Some(ended) = splitting.as_ref().and_then(Splitting::ended) {
            let editor = splitting.take().map(|s| s.editor);
            let status = match (ended, editor) {
                (Err(why), Some(editor)) => {
                    let status = edit_here(terminal, &editor, Some(chennai::views::one_line(&why).to_string()))?;
                    teller.again();
                    status
                }
                (Err(why), None) => why,
                (Ok(opened), _) => format!("the editor {}", opened.said),
            };
            hub.with_current(|driver| driver.app.status = status);
            frames.changed = true;
        }
        if std::mem::take(&mut view.agent_pane) {
            let status = pane.open(view.appearance.as_ref().map(Appearance::word));
            hub.with_current(|driver| driver.app.status = status);
            frames.changed = true;
        }
        if let Some(status) = pane.ended() {
            hub.with_current(|driver| driver.app.status = status);
            frames.changed = true;
        }
        pane.follow(hub);

        // A file that was looked up in the meantime can be a link now.
        frames.changed |= links.is_some() && outside::places::found_more();
        if std::mem::take(&mut frames.changed) {
            if let Some(presence) = &mut presence {
                presence.note(open_projects(hub), hub.current_index());
            }
            terminal.draw(|frame| {
                if let Some(links) = &links {
                    outside::places::begin(links);
                }
                sessions::draw(frame, hub, &mut view, &theme);
                outside::places::end(frame.buffer_mut());
            })?;
            said = watch.look(hub);
        }
        teller.tell(&said, Instant::now());

        let open = hub.paths();
        if open != remembered {
            chennai::hub::recent::save(&open);
            remembered = open;
        }

        if view.quit { return Ok(()); }

        if !event::poll(Duration::from_millis(50))? {
            continue;
        }

        let event = event::read()?;
        frames.changed = changes_the_screen(&event);
        match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                if !late.as_mut().is_some_and(|late| late.takes(&key)) {
                    frames.changed |= watch.seen();
                    sessions::key(hub, &mut view, key);
                }
            }
            Event::Mouse(m) => sessions::mouse(hub, &mut view, m),
            Event::Paste(text) => sessions::paste(hub, &mut view, &text),
            _ => {}
        }
        let Some(editor) = hub.with_current(|driver| driver.app.editor_request.take()).flatten() else { continue };
        frames.changed = true;
        let status = match split {
            _ if !editor.in_terminal => editor.run().map_or_else(|why| why, |()| "opened in the editor".into()),
            Some(_) if splitting.is_some() => "an editor is still being opened".into(),
            Some(kind) => {
                splitting = Some(Splitting::start(kind, editor)?);
                format!("opening the editor in {}", kind.title())
            }
            None => {
                let status = edit_here(terminal, &editor, None)?;
                teller.again();
                status
            }
        };
        hub.with_current(|driver| driver.app.status = status);
    }
}

/// The pane that follows the transcript of the agent, when one was asked for.
#[derive(Default)]
struct PaneOfAgent {
    pane: Option<AgentPane>,
    opening: Option<mpsc::Receiver<Result<Opened, String>>>,
}

impl PaneOfAgent {
    /// Open one in a split beside this one, with the colors that were named here. Says what happens.
    fn open(&mut self, theme: Option<&str>) -> String {
        if self.opening.is_some() || self.pane.as_mut().is_some_and(AgentPane::alive) {
            return "the agent pane is open".into();
        }
        let Some(kind) = chennai::terminals::inside() else {
            return "the agent pane needs chennai to run in tmux, Rex or Ghostty".into();
        };
        let made = AgentPane::new().and_then(|pane| Ok((pane, std::env::current_exe()?)));
        let (pane, program) = match made {
            Ok(made) => made,
            Err(why) => return format!("the agent pane could not be made: {why}"),
        };
        let theme = theme.map(|t| format!("--theme={t}").into()).into_iter();
        let args = theme.chain(["agent-pane".into(), pane.folder().into()]).collect();
        let mut launch = Launch::new(program, args);
        launch.keep_focus = true;
        launch.label = "chennai-agent".into();
        // The pane only reads a file, so it needs no secret.
        launch.env.retain(|(name, value)| {
            !chennai::agent::redact::is_secret_variable(&name.to_string_lossy(), &value.to_string_lossy())
        });
        let (tell, opening) = mpsc::channel();
        thread::spawn(move || tell.send(chennai::terminals::open(kind, &launch, Place::Beside)));
        (self.pane, self.opening) = (Some(pane), Some(opening));
        format!("opening the agent pane in {}", kind.title())
    }

    /// What came of the opening, once that is known.
    fn ended(&mut self) -> Option<String> {
        let ended = match self.opening.as_ref()?.try_recv() {
            Ok(ended) => ended,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => Err("the agent pane could not be opened".into()),
        };
        self.opening = None;
        Some(match ended {
            Ok(opened) => format!("the agent pane {}", opened.said),
            Err(why) => {
                self.pane = None;
                chennai::views::one_line(&why).to_string()
            }
        })
    }

    /// Hand the pane what changed in the conversation that is shown, and forget one that was closed.
    fn follow(&mut self, hub: &Hub) {
        let Some(pane) = &mut self.pane else { return };
        if self.opening.is_none() && !pane.alive() {
            self.pane = None;
            return;
        }
        if let Some(driver) = hub.current().and_then(chennai::hub::Session::driver) {
            pane.follow(&driver.app.chat);
        }
    }
}

/// What the list of the interfaces that run says about each project here.
fn open_projects(hub: &Hub) -> Vec<OpenProject> {
    let project = |session: &chennai::hub::Session| {
        let findings = session.driver().map(|d| &d.app.findings).filter(|f| f.complete || !f.all.is_empty());
        OpenProject {
            path: session.path.clone(),
            findings: findings.map(|f| f.open_count()),
            working: session.row().working.map(str::to_string),
        }
    };
    hub.sessions().iter().map(project).collect()
}

/// An editor that is being opened in a split. Another terminal can take its time, such as when macOS
/// asks the user whether it may be controlled, so the interface goes on meanwhile.
struct Splitting {
    editor: EditorCommand,
    opened: mpsc::Receiver<Result<Opened, String>>,
}

impl Splitting {
    fn start(kind: Kind, editor: EditorCommand) -> io::Result<Self> {
        let dir = std::env::current_dir()?;
        let (tell, opened) = mpsc::channel();
        let asked = editor.clone();
        thread::spawn(move || tell.send(asked.open_in(kind, Place::Beside, &dir)));
        Ok(Splitting { editor, opened })
    }

    /// What came of it, once that is known.
    fn ended(&self) -> Option<Result<Opened, String>> {
        match self.opened.try_recv() {
            Ok(ended) => Some(ended),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err("the editor could not be opened in a split".into())),
        }
    }
}

/// Give the screen to an editor that draws in the terminal until it ends. `no_split` is why it did
/// not get a split, which is said after that.
fn edit_here<B: ratatui::backend::Backend<Error = io::Error>>(
    terminal: &mut ratatui::Terminal<B>,
    editor: &EditorCommand,
    no_split: Option<String>,
) -> io::Result<String> {
    // The editor has a title of its own.
    outside::leave_screen();
    disable_raw_mode()?;
    execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture, crossterm::cursor::Show)?;
    paste_as_one(false);
    let ran = editor.run();
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen, EnableMouseCapture)?;
    paste_as_one(true);
    // The screen holds nothing of what was drawn before.
    terminal.clear()?;
    Ok(ran.err().or(no_split).unwrap_or_else(|| "back from the editor".into()))
}

/// How long a frame of the spinner stays.
const SPIN: Duration = Duration::from_millis(100);

/// When the screen is drawn again: after something changed, and for the spinner. Nothing is
/// drawn, and so nothing is written to the terminal, while nothing happens.
struct Frames {
    changed: bool,
    spun: Instant,
}

impl Frames {
    fn new(now: Instant) -> Self {
        Frames { changed: true, spun: now }
    }

    /// Whether the spinner is to show its next frame.
    fn due(&mut self, now: Instant, animating: bool) -> bool {
        let due = animating && now.duration_since(self.spun) >= SPIN;
        if due {
            self.spun = now;
        }
        due
    }
}

/// Whether what is shown can differ after `event`. The pointer moving over it changes nothing.
fn changes_the_screen(event: &Event) -> bool {
    match event {
        Event::Key(key) => key.kind == KeyEventKind::Press,
        Event::Mouse(m) => matches!(
            m.kind,
            MouseEventKind::Down(MouseButton::Left) | MouseEventKind::ScrollDown | MouseEventKind::ScrollUp
        ),
        Event::Resize(..) | Event::Paste(_) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent};

    #[test]
    fn only_keys_clicks_the_wheel_and_a_new_size_draw_again() {
        let mouse = |kind| Event::Mouse(MouseEvent { kind, column: 0, row: 0, modifiers: KeyModifiers::NONE });
        assert!(changes_the_screen(&Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE))));
        assert!(changes_the_screen(&Event::Resize(80, 24)));
        assert!(changes_the_screen(&Event::Paste("a".into())));
        assert!(changes_the_screen(&mouse(MouseEventKind::ScrollDown)));
        assert!(!changes_the_screen(&mouse(MouseEventKind::Moved)));
        assert!(!changes_the_screen(&Event::FocusGained));
    }

    #[test]
    fn the_spinner_alone_is_timed() {
        let start = Instant::now();
        let mut frames = Frames::new(start);
        assert!(!frames.due(start + SPIN * 5, false));
        assert!(!frames.due(start + SPIN / 2, true));
        assert!(frames.due(start + SPIN, true));
        assert!(!frames.due(start + SPIN + SPIN / 2, true));
    }
}

#[cfg(test)]
mod recent_tests {
    use super::*;

    #[test]
    fn the_list_is_shown_for_several_and_for_a_folder_without_code() {
        let known = |open: &[&str], recent: &[&str]| Recent {
            open: open.iter().map(PathBuf::from).collect(),
            recent: recent.iter().map(PathBuf::from).collect(),
        };
        assert!(!list_wanted(&known(&[], &[]), false));
        assert!(!list_wanted(&known(&["/a"], &["/a"]), true));
        assert!(list_wanted(&known(&["/a"], &["/a"]), false));
        assert!(list_wanted(&known(&["/a", "/b"], &[]), true));
    }
}
