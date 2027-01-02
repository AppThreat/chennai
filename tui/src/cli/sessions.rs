//! The keys and the mouse of an interface with sessions. Everything about one session goes to that
//! session. Ctrl+T leads the commands about sessions, because no key of a session uses it, a
//! terminal does not take it and tmux passes it on.

use chennai::hub::{Hub, Kind, Request, Start, parse_command};
use chennai::fuzz::page::Job as Fuzz;
use chennai::hub::workflow::Status;
use chennai::keys;
use chennai::projects::{Page, Places, Said};
use chennai::reviews::{self, github};
use chennai::shared::programs::RealPath;
use chennai::ui::sessions::{self, AskedReview, Job, Named, Over};
use chennai::ui::theme::Theme;
use chennai::ui::theme_picker::Appearance;
use chennai::ui;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use std::path::{Path, PathBuf};
use std::sync::mpsc;

/// What the interface keeps beside the hub.
#[derive(Default)]
pub struct View {
    pub over: Over,
    /// Where the strip that was drawn last names each session.
    named: Named,
    pub quit: bool,
    /// A pane for the transcript of the agent was asked for.
    pub agent_pane: bool,
    /// The first shown line of the page of a session that is not open, with the session.
    page: (chennai::hub::SessionId, usize),
    /// The theme and its picker. Without it the theme that is drawn with stays.
    pub appearance: Option<Appearance>,
    /// The line of the workflows to go back to when the page of a run's patches is closed.
    fix_back: Option<usize>,
    /// The list of all projects, while it is shown.
    projects: Option<Page>,
    /// The open pull requests that the question what to review waits for.
    pulls: Option<mpsc::Receiver<Result<Vec<github::Open>, String>>>,
}

/// Show the list of all projects over the session.
pub fn show_projects(view: &mut View) {
    view.projects = Some(Page::new(Places::of_user()));
    view.over = Over::Projects;
}

pub fn draw(frame: &mut ratatui::Frame, hub: &mut Hub, view: &mut View, theme: &Theme) {
    let theme = &view.appearance.as_ref().map_or_else(|| theme.clone(), |a| a.shown().clone());
    let (strip, area) = sessions::areas(frame.area(), hub);
    let mut over_strip = (false, false);
    let drawn = hub.with_current(|driver| {
        driver.app.under_strip = strip.is_some();
        ui::render_in(frame, &mut driver.app, theme, area);
        over_strip = (driver.app.help.is_some(), driver.app.palette.is_some());
    });
    if drawn.is_none() {
        let id = hub.current().map_or(0, |s| s.id);
        if view.page.0 != id {
            view.page = (id, 0);
        }
        sessions::render_page(frame, hub, theme, area, &mut view.page.1);
    }
    let (help, palette) = over_strip;
    // The help covers the whole screen, and the strip is not drawn into it.
    view.named = match strip.filter(|_| !help) {
        Some(strip) => sessions::render_strip(frame, hub, theme, strip),
        None => Named::new(),
    };
    // Under the palette the strip is pushed back with everything else.
    if let Some(strip) = strip.filter(|_| palette) {
        sessions::push_back(frame, theme, strip);
    }
    sessions::render_over(frame, hub, theme, &view.over);
    if let Some(page) = view.projects.as_mut().filter(|_| view.over == Over::Projects) {
        page.open_here = hub.paths();
        chennai::ui::projects::render(frame, theme, frame.area(), page);
    }
    if let Some(appearance) = &mut view.appearance {
        appearance.render(frame);
    }
    ui::paint(frame, theme);
}

/// Take what the theme, its picker and the list of projects have to say. Returns whether the
/// screen changed.
pub fn tick(hub: &mut Hub, view: &mut View) -> bool {
    if view.projects.as_mut().is_some_and(Page::poll) {
        return true;
    }
    if take_pulls(view) {
        return true;
    }
    let Some(said) = view.appearance.as_mut().and_then(Appearance::tick) else { return false };
    say(hub, said);
    true
}

/// Give the open pull requests to the question what to review. Returns whether they arrived.
fn take_pulls(view: &mut View) -> bool {
    let found = match view.pulls.as_ref().map(mpsc::Receiver::try_recv) {
        None | Some(Err(mpsc::TryRecvError::Empty)) => return false,
        Some(Ok(found)) => found,
        Some(Err(mpsc::TryRecvError::Disconnected)) => Err("The open pull requests are not known.".into()),
    };
    view.pulls = None;
    if let Over::Review(asked) = &mut view.over {
        asked.pulls = Some(found);
    }
    true
}

fn say(hub: &mut Hub, said: Option<String>) {
    if let Some(said) = said {
        hub.with_current(|driver| driver.app.status = said);
    }
}

pub fn mouse(hub: &mut Hub, view: &mut View, event: MouseEvent) {
    let wheel = match event.kind {
        MouseEventKind::ScrollDown => Some(3_isize),
        MouseEventKind::ScrollUp => Some(-3),
        _ => None,
    };
    if let (Over::Read { top, lines, .. }, Some(by)) = (&mut view.over, wheel) {
        *top = top.saturating_add_signed(by).min(lines.len().saturating_sub(1));
        return;
    }
    if let Over::List { chosen, search } = &mut view.over {
        let last = sessions::found(hub, search).len().saturating_sub(1);
        match event.kind {
            MouseEventKind::ScrollDown => *chosen = (*chosen + 1).min(last),
            MouseEventKind::ScrollUp => *chosen = chosen.saturating_sub(1),
            _ => {}
        }
        return;
    }
    if view.over == Over::Projects {
        if let (Some(page), Some(by)) = (&mut view.projects, wheel) {
            page.choose(page.chosen.saturating_add_signed(by.signum()));
        }
        return;
    }
    if view.over == Over::Themes {
        if let Some(appearance) = &mut view.appearance {
            match wheel {
                Some(by) => appearance.scroll(by > 0),
                None if event.kind == MouseEventKind::Down(MouseButton::Left) => appearance.click(event.column, event.row),
                None => {}
            }
        }
        return;
    }
    if view.over != Over::Nothing {
        return;
    }
    // The page of a session that is not open scrolls with the wheel.
    if let Some(by) = wheel.filter(|_| hub.current().is_some_and(|s| s.driver().is_none())) {
        view.page.1 = view.page.1.saturating_add_signed(by);
    }
    if !view.named.is_empty() && event.row == 0 {
        if event.kind == MouseEventKind::Down(MouseButton::Left)
            && let Some((_, at)) = view.named.iter().find(|(columns, _)| columns.contains(&event.column))
        {
            hub.switch_to(*at);
        }
        return;
    }
    hub.with_current(|driver| keys::handle_mouse(&mut driver.app, event));
    requested(hub, view);
}

/// A text that was pasted. It is one text where the words of a remark or what to review is typed,
/// and everywhere else it is as if it had been typed.
pub fn paste(hub: &mut Hub, view: &mut View, text: &str) {
    if let Over::Review(asked) = &mut view.over {
        asked.typed.extend(chennai::app::typed(text.trim_end()));
        asked.why = None;
        return;
    }
    if view.over == Over::Nothing && hub.with_current(|driver| keys::handle_paste(&mut driver.app, text)) == Some(true) {
        return;
    }
    for c in text.replace("\r\n", "\n").chars() {
        let code = match c {
            '\r' | '\n' => KeyCode::Enter,
            '\t' => KeyCode::Tab,
            c if c.is_control() => continue,
            c => KeyCode::Char(c),
        };
        key(hub, view, KeyEvent::new(code, KeyModifiers::NONE));
        // The rest of it could post the remarks of a review that it opened.
        let review = hub.current().and_then(|s| s.driver()).is_some_and(|d| d.app.review.is_some());
        if view.quit || review {
            return;
        }
    }
}

pub fn key(hub: &mut Hub, view: &mut View, key: KeyEvent) {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match std::mem::take(&mut view.over) {
        Over::Nothing => {}
        Over::Leader => return after_leader(hub, view, key),
        Over::Themes => return in_themes(hub, view, key),
        Over::Projects => return in_projects(hub, view, key),
        Over::List { search, chosen } => return in_list(hub, view, key, search, chosen),
        Over::Open(typed) => return typing_path(hub, view, key, typed),
        Over::Ask { question, typed } => return typing_ask(hub, view, key, question, typed),
        Over::Review(asked) => return typing_review(hub, view, key, asked),
        Over::Workflows { chosen } => return in_workflows(hub, view, key, chosen),
        Over::Read { title, lines, top, back } => {
            let last = lines.len().saturating_sub(1);
            let top = match key.code {
                KeyCode::Esc | KeyCode::Char('q') => return view.over = Over::Workflows { chosen: back },
                KeyCode::Up | KeyCode::Char('k') => top.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => (top + 1).min(last),
                KeyCode::PageUp => top.saturating_sub(20),
                KeyCode::PageDown | KeyCode::Char(' ') => (top + 20).min(last),
                KeyCode::Home => 0,
                KeyCode::End => lines.len().saturating_sub(20),
                _ => top,
            };
            view.over = Over::Read { title, lines, top, back };
            return;
        }
        Over::Close(id) => {
            match key.code {
                KeyCode::Char('w') => {
                    if let Some(at) = hub.index_of(id) {
                        close(hub, view, at);
                    }
                }
                KeyCode::Esc => {}
                _ => view.over = Over::Close(id),
            }
            return;
        }
        Over::Quit => {
            match key.code {
                KeyCode::Char('q') => view.quit = true,
                KeyCode::Char('c') if ctrl => view.quit = true,
                KeyCode::Esc => {}
                _ => view.over = Over::Quit,
            }
            return;
        }
    }
    if ctrl && key.code == KeyCode::Char('t') {
        view.over = Over::Leader;
        return;
    }
    if hub.current().is_some_and(|s| s.driver().is_none()) {
        match key.code {
            KeyCode::Char('y') => hub.answer(true),
            KeyCode::Char('n') => hub.answer(false),
            // A start that failed or was declined, once more.
            KeyCode::Char('r') => {
                hub.open_again(hub.current_index());
            }
            KeyCode::Char('q') => leave(hub, view),
            KeyCode::Char('c') if ctrl => leave(hub, view),
            // A reason or a question that is longer than the page.
            KeyCode::Up | KeyCode::Char('k') => view.page.1 = view.page.1.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => view.page.1 = view.page.1.saturating_add(1),
            KeyCode::PageUp => view.page.1 = view.page.1.saturating_sub(10),
            KeyCode::PageDown | KeyCode::Char(' ') => view.page.1 = view.page.1.saturating_add(10),
            KeyCode::Home => view.page.1 = 0,
            KeyCode::End => view.page.1 = usize::MAX / 2,
            _ => {}
        }
        return;
    }
    let elsewhere = hub.current().and_then(|s| s.driver()).is_some_and(|d| d.app.palette.is_none());
    hub.with_current(|driver| {
        let reports_dir = driver.reports_dir().to_path_buf();
        keys::handle_key(&mut driver.app, key, &reports_dir);
    });
    // The palette has just been opened.
    if elsewhere && hub.current().and_then(|s| s.driver()).is_some_and(|d| d.app.palette.is_some()) {
        let entries = hub.elsewhere();
        hub.with_current(|driver| {
            if let Some(palette) = &mut driver.app.palette {
                palette.add(entries);
            }
        });
    }
    let quit = hub.with_current(|driver| std::mem::take(&mut driver.app.should_quit));
    requested(hub, view);
    let closed = hub.current().and_then(|s| s.driver()).is_some_and(|d| {
        d.app.fix.is_none() && d.app.compare.is_none() && d.app.review.is_none() && d.app.fuzz.is_none()
    });
    if closed && let Some(chosen) = view.fix_back.take() {
        view.over = Over::Workflows { chosen };
    }
    if quit == Some(true) {
        leave(hub, view);
    }
}

/// Do what the current session asked of the interface as a whole.
fn requested(hub: &mut Hub, view: &mut View) {
    let request = hub.with_current(|driver| driver.app.requested.take()).flatten();
    match request.and_then(|request| hub.act(request)) {
        Some(Request::Open) => view.over = Over::Open(String::new()),
        Some(Request::List) => view.over = Over::List { search: String::new(), chosen: hub.current_index() },
        Some(Request::Close) => ask_to_close(hub, view, hub.current_index()),
        Some(Request::Workflows) => open_workflows(hub, view),
        Some(Request::Theme(name)) => {
            if let Some(appearance) = &mut view.appearance {
                match name {
                    Some(name) => appearance.choose(&name),
                    None => {
                        appearance.open();
                        view.over = Over::Themes;
                    }
                }
            }
        }
        Some(Request::AgentPane) => view.agent_pane = true,
        Some(Request::Compare(file)) => {
            hub.with_current(|driver| {
                let reports_dir = driver.reports_dir().to_path_buf();
                driver.app.open_compare(&reports_dir, file.map_or(chennai::compare::Chosen::Latest, |file| {
                    chennai::compare::Chosen::File(file.into())
                }));
            });
        }
        Some(Request::Fuzz) => drop(open_fuzz(hub)),
        Some(Request::Projects) => show_projects(view),
        _ => {}
    }
}

fn in_themes(hub: &mut Hub, view: &mut View, key: KeyEvent) {
    let Some(appearance) = &mut view.appearance else { return };
    let said = appearance.key(key);
    if appearance.is_picking() {
        view.over = Over::Themes;
    }
    say(hub, said);
}

fn in_projects(hub: &mut Hub, view: &mut View, key: KeyEvent) {
    let Some(page) = &mut view.projects else { return view.over = Over::Nothing };
    let said = page.key(key);
    let paths = match said {
        Said::Nothing => return view.over = Over::Projects,
        Said::Leave => Vec::new(),
        Said::Open(paths) => paths,
    };
    (view.over, view.projects) = (Over::Nothing, None);
    let places: Vec<usize> = paths.iter().map(|path| session_for(hub, path)).collect();
    if let Some(&first) = places.first() {
        hub.switch_to(first);
    }
}

/// The session that has `path` open, or a new one for it.
fn session_for(hub: &mut Hub, path: &std::path::Path) -> usize {
    let real = path.real_path().unwrap_or_else(|_| path.to_path_buf());
    let open = hub.sessions().iter().position(|s| s.path == real);
    open.unwrap_or_else(|| {
        let id = hub.open(path);
        hub.index_of(id).unwrap_or_default()
    })
}

fn open_workflows(hub: &Hub, view: &mut View) {
    hub.load_past(hub.current_index());
    view.over = Over::Workflows { chosen: first_chosen(hub.workflows().iter().map(|w| w.status)) };
}

/// The line to begin with: the first workflow that has not ended, or else the latest one. The keys
/// that stop one or open its result are mostly for these.
fn first_chosen(statuses: impl ExactSizeIterator<Item = Status> + Clone) -> usize {
    let latest = statuses.len().saturating_sub(1);
    statuses.clone().position(|status| !status.is_over()).unwrap_or(latest)
}

/// Leave, after saying what still runs in other sessions.
fn leave(hub: &Hub, view: &mut View) {
    let current = hub.current().map(|s| s.id);
    // The question of a session itself does not know of its workflows.
    let workflows = hub.workflows().iter().any(|w| !w.status.is_over());
    let others = hub.sessions().iter().map(|s| s.id).filter(|id| Some(*id) != current);
    match workflows || others.into_iter().any(|id| hub.loses_work(id)) {
        true => view.over = Over::Quit,
        false => view.quit = true,
    }
}

fn ask_to_close(hub: &mut Hub, view: &mut View, at: usize) {
    let Some(session) = hub.sessions().get(at) else { return };
    if hub.loses_work(session.id) {
        view.over = Over::Close(session.id);
    } else {
        close(hub, view, at);
    }
}

fn close(hub: &mut Hub, view: &mut View, at: usize) {
    // Without a session there is nothing left to show.
    if hub.sessions().len() == 1 {
        view.quit = true;
    } else {
        hub.close(at);
    }
}

fn after_leader(hub: &mut Hub, view: &mut View, key: KeyEvent) {
    let KeyCode::Char(c) = key.code else { return };
    match c {
        't' if key.modifiers.contains(KeyModifiers::CONTROL) => hub.switch_back(),
        't' => view.over = Over::List { search: String::new(), chosen: hub.current_index() },
        'n' => hub.switch_by(1),
        'p' => hub.switch_by(-1),
        '1'..='9' => hub.switch_to(c as usize - '1' as usize),
        'o' => view.over = Over::Open(String::new()),
        'w' => ask_to_close(hub, view, hub.current_index()),
        's' => start(hub, Start::Scan),
        'r' => start(hub, Start::Patch),
        'b' => start(hub, Start::Bom),
        'c' => ask_review(hub, view),
        'a' => view.over = Over::Ask { question: false, typed: String::new() },
        'q' => view.over = Over::Ask { question: true, typed: String::new() },
        'f' => drop(open_fuzz(hub)),
        'j' => open_workflows(hub, view),
        'v' => view.agent_pane = true,
        'k' => {
            let here = hub.current().map(|s| s.id);
            let going = hub.workflows().iter().filter(|w| Some(w.session) == here && !w.status.is_over());
            let numbers: Vec<u32> = going.map(|w| w.number).collect();
            numbers.into_iter().for_each(|number| hub.stop(number));
        }
        _ => {}
    }
}

/// What a key did to a line that is typed.
enum Typed {
    Changed,
    Enter,
    /// The line is given up.
    Leave,
    /// The key does nothing to the line.
    Other,
}

fn edit(typed: &mut String, key: KeyEvent) -> Typed {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Esc => Typed::Leave,
        KeyCode::Char('c') if ctrl => Typed::Leave,
        KeyCode::Char('u') if ctrl => {
            typed.clear();
            Typed::Changed
        }
        KeyCode::Char(c) if !ctrl => {
            typed.push(c);
            Typed::Changed
        }
        KeyCode::Backspace => {
            typed.pop();
            Typed::Changed
        }
        KeyCode::Enter => Typed::Enter,
        _ => Typed::Other,
    }
}

fn in_list(hub: &mut Hub, view: &mut View, key: KeyEvent, mut search: String, mut chosen: usize) {
    let found = sessions::found(hub, &search);
    match edit(&mut search, key) {
        Typed::Leave => return,
        Typed::Changed => chosen = 0,
        Typed::Enter => {
            if let Some(&at) = found.get(chosen) {
                hub.switch_to(at);
            }
            return;
        }
        Typed::Other => match key.code {
            KeyCode::Up => chosen = chosen.saturating_sub(1),
            KeyCode::Down => chosen = (chosen + 1).min(found.len().saturating_sub(1)),
            KeyCode::Delete => {
                if let Some(&at) = found.get(chosen) {
                    ask_to_close(hub, view, at);
                    if view.over != Over::Nothing {
                        return;
                    }
                    chosen = chosen.min(sessions::found(hub, &search).len().saturating_sub(1));
                }
            }
            _ => {}
        },
    }
    view.over = Over::List { search, chosen };
}

fn start(hub: &mut Hub, what: Start) {
    hub.act(Request::Start(what));
}

/// Ask what to review, and have a thread ask GitHub for the open pull requests.
fn ask_review(hub: &Hub, view: &mut View) {
    let Some(session) = hub.current() else { return };
    let Some(driver) = session.driver() else { return };
    let root = driver.source_root().map_or_else(|| session.path.clone(), PathBuf::from);
    let (tx, pulls) = mpsc::channel();
    driver.app.context.spawn(move || {
        let found = match reviews::source::repo_of(&root) {
            Some(repo) => github::open_pulls(&repo).map_err(|why| format!("The open pull requests are not known: {why}")),
            None => Err("The project has no remote on GitHub.".into()),
        };
        // The question can have been closed.
        let _ = tx.send(found);
    });
    view.pulls = Some(pulls);
    view.over = Over::Review(AskedReview::default());
}

fn typing_review(hub: &mut Hub, view: &mut View, key: KeyEvent, mut asked: AskedReview) {
    match edit(&mut asked.typed, key) {
        Typed::Leave => return,
        Typed::Enter => match reviews::Target::parse(&asked.typed) {
            Ok(_) => return start(hub, Start::Review(asked.typed)),
            Err(why) => asked.why = Some(why),
        },
        Typed::Changed => asked.why = None,
        Typed::Other if matches!(key.code, KeyCode::Up | KeyCode::Down) => {
            asked.step(key.code == KeyCode::Down);
            asked.why = None;
        }
        Typed::Other => {}
    }
    view.over = Over::Review(asked);
}

fn typing_ask(hub: &mut Hub, view: &mut View, key: KeyEvent, question: bool, mut typed: String) {
    match edit(&mut typed, key) {
        Typed::Leave => return,
        Typed::Enter => {
            if question && typed.trim().is_empty() {
                return;
            }
            let line = format!(":run {} {}", if question { "ask" } else { "audit" }, typed.trim());
            match parse_command(&line) {
                Some(Ok(request)) => {
                    hub.act(request);
                }
                Some(Err(why)) => {
                    hub.with_current(|driver| driver.app.status = why);
                }
                None => {}
            }
            return;
        }
        Typed::Changed | Typed::Other => {}
    }
    view.over = Over::Ask { question, typed };
}

fn in_workflows(hub: &mut Hub, view: &mut View, key: KeyEvent, mut chosen: usize) {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let jobs = sessions::jobs(hub);
    let job = jobs.get(chosen);
    let now = match job {
        Some(Job::Now(number)) => hub.workflows().iter().find(|w| w.number == *number),
        _ => None,
    };
    let number = now.map(|w| w.number);
    match key.code {
        KeyCode::Esc => return,
        KeyCode::Char('c') if ctrl => return,
        KeyCode::Up | KeyCode::Char('k') => chosen = chosen.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => chosen = (chosen + 1).min(jobs.len().saturating_sub(1)),
        KeyCode::Char('x') => number.into_iter().for_each(|n| hub.stop(n)),
        KeyCode::Delete => {
            number.into_iter().for_each(|n| {
                hub.remove(n);
            });
            chosen = chosen.min(sessions::jobs(hub).len().saturating_sub(1));
        }
        KeyCode::Char('r') => {
            if let Some(number) = number
                && let Err(why) = hub.again(number)
            {
                hub.with_current(|driver| driver.app.status = why);
            }
        }
        KeyCode::Char('d') => {
            let run = match job {
                Some(Job::Past(past)) => Some((past.kind().to_string(), past.folder.clone(), !past.running)),
                _ => now.map(|w| (w.kind.name().to_string(), w.folder.clone(), w.status.is_over())),
            };
            match run {
                Some((kind, folder, true)) if matches!(kind.as_str(), "scan" | "audit") => {
                    // A workflow of now can be of another project, whose reports are compared there.
                    if let Some(at) = now.and_then(|w| hub.index_of(w.session)) {
                        hub.switch_to(at);
                    }
                    open_comparison(hub, view, folder, chosen);
                    return;
                }
                _ => {
                    hub.with_current(|driver| driver.app.status = "only a finished scan or audit can be compared".into());
                }
            }
        }
        KeyCode::Char('l') => {
            let folder = match job {
                Some(Job::Past(past)) => Some(past.folder.clone()),
                _ => now.map(|w| w.folder.clone()),
            };
            if let Some(folder) = folder {
                let log = folder.join(chennai::hub::workflow::LOG);
                view.over = read("log", &[log], chosen);
                return;
            }
        }
        KeyCode::Enter => match job {
            Some(Job::Past(past)) if past.kind() == "patch" => {
                open_patches(hub, view, past.folder.clone(), &past.about(), chosen);
                return;
            }
            Some(Job::Past(past)) if past.kind() == "review" && !past.running => {
                open_review(hub, view, &past.folder, chosen);
                return;
            }
            Some(Job::Past(past)) => {
                view.over = read(past.kind(), &first(chennai::hub::workflow::results(&past.folder)), chosen);
                return;
            }
            _ => {
                if let Some(workflow) = now.filter(|w| w.status.is_over()) {
                    open_result(hub, view, workflow.number, chosen);
                    return;
                }
            }
        },
        _ => {}
    }
    view.over = Over::Workflows { chosen };
}

/// Show the patches of a run with what each changes, and come back here afterwards.
fn open_patches(hub: &mut Hub, view: &mut View, folder: PathBuf, about: &str, back: usize) {
    let shown = hub.with_current(|driver| driver.app.open_run_fix(folder, about));
    view.fix_back = shown.map(|()| back);
}

/// Show the review that the run in `folder` left, and come back here afterwards. A run without one
/// says why and shows its log.
fn open_review(hub: &mut Hub, view: &mut View, folder: &Path, back: usize) {
    match hub.with_current(|driver| driver.app.open_review(folder)) {
        Some(Ok(())) => view.fix_back = Some(back),
        Some(Err(why)) => {
            view.over = read("review", &first(chennai::hub::workflow::results(folder)), back);
            if let Over::Read { lines, .. } = &mut view.over {
                lines.splice(0..0, [chennai::views::one_line(&why), String::new()]);
            }
        }
        None => view.over = Over::Workflows { chosen: back },
    }
}

/// Show the fuzz targets and runs of the current project.
fn open_fuzz(hub: &mut Hub) -> Option<()> {
    let root = hub.current().map(|s| s.driver().and_then(|d| d.source_root()).map_or_else(|| s.path.clone(), PathBuf::from))?;
    hub.with_current(|driver| driver.app.open_fuzz(&root.real_path().unwrap_or(root)))
}

/// Compare the run in `folder` with the one before it, and come back here afterwards.
fn open_comparison(hub: &mut Hub, view: &mut View, folder: PathBuf, back: usize) {
    let shown = hub.with_current(|driver| {
        let reports_dir = driver.reports_dir().to_path_buf();
        driver.app.open_compare(&reports_dir, chennai::compare::Chosen::Run(folder));
    });
    view.fix_back = shown.map(|()| back);
}

fn read(title: &str, files: &[PathBuf], back: usize) -> Over {
    Over::Read { title: title.to_string(), lines: sessions::read(files), top: 0, back }
}

fn first(files: Vec<PathBuf>) -> Vec<PathBuf> {
    files.into_iter().take(1).collect()
}

/// Open what an ended workflow made: findings and the SBOM in its session, and the rest as text.
fn open_result(hub: &mut Hub, view: &mut View, number: u32, back: usize) {
    let Some(workflow) = hub.workflows().iter().find(|w| w.number == number) else { return };
    let (kind, session, taken) = (workflow.kind.clone(), workflow.session, workflow.taken);
    let files = workflow.results();
    let shown = match kind {
        Kind::Scan | Kind::Audit { .. } | Kind::Bom if taken => hub.index_of(session).is_some_and(|at| {
            hub.switch_to(at);
            hub.with_current(|driver| match kind {
                Kind::Bom => driver.app.execute("bom"),
                _ => driver.app.show_findings(),
            })
            .is_some()
        }),
        _ => false,
    };
    if shown {
        return;
    }
    if let Kind::Patch(finding) = &kind {
        let Some((folder, at)) = hub.workflows().iter().find(|w| w.number == number).zip(hub.index_of(session))
            .map(|(w, at)| (w.folder.clone(), at))
        else {
            return;
        };
        // The paths of the patch are those of the project that the run was for.
        hub.switch_to(at);
        open_patches(hub, view, folder, &finding.title, back);
        return;
    }
    // What one input did when it was tried again is only in the log.
    let listed = !matches!(&kind, Kind::Fuzz(Fuzz::Repeat { .. } | Fuzz::Minimize { .. }));
    if let (Kind::Fuzz(_), true, Some(at)) = (&kind, listed, hub.index_of(session)) {
        hub.switch_to(at);
        view.fix_back = open_fuzz(hub).map(|()| back);
        return;
    }
    if let (Kind::Review(_), Some(at)) = (&kind, hub.index_of(session)) {
        let Some(folder) = hub.workflows().iter().find(|w| w.number == number).map(|w| w.folder.clone()) else { return };
        // Its files are those of the project that the run was for.
        hub.switch_to(at);
        open_review(hub, view, &folder, back);
        return;
    }
    view.over = read(kind.name(), &first(files), back);
}

fn typing_path(hub: &mut Hub, view: &mut View, key: KeyEvent, mut typed: String) {
    match edit(&mut typed, key) {
        Typed::Leave => return,
        Typed::Changed => {}
        Typed::Enter => {
            let path = typed_path(typed.trim());
            if typed.trim().is_empty() {
                return;
            }
            if path.exists() {
                hub.open(&path);
                hub.switch_to(hub.sessions().len() - 1);
                return;
            }
            let name = chennai::views::one_line(&path.display().to_string());
            hub.with_current(|driver| driver.app.status = format!("there is no file or folder {name}"));
            return;
        }
        // The arrows choose among the projects of earlier times.
        Typed::Other => {
            if matches!(key.code, KeyCode::Up | KeyCode::Down) {
                let recent = sessions::not_open(hub, chennai::hub::recent::load().recent);
                let at = recent.iter().position(|path| path.display().to_string() == typed);
                let at = match (key.code, at) {
                    (KeyCode::Down, Some(at)) => (at + 1).min(recent.len() - 1),
                    (KeyCode::Up, Some(at)) => at.saturating_sub(1),
                    _ => 0,
                };
                if let Some(path) = recent.get(at) {
                    typed = path.display().to_string();
                }
            }
        }
    }
    view.over = Over::Open(typed);
}

/// A path as it is typed, where `~` stands for the home folder.
fn typed_path(typed: &str) -> PathBuf {
    let home = || std::env::home_dir();
    match typed.strip_prefix('~') {
        Some("") => home().unwrap_or_else(|| typed.into()),
        Some(rest) => match (rest.strip_prefix(['/', '\\']), home()) {
            (Some(rest), Some(home)) => home.join(rest),
            _ => typed.into(),
        },
        None => typed.into(),
    }
}

#[cfg(test)]
mod tests;
