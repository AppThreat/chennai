//! The application: the window, its fonts and keys.

use std::time::Duration;
use crate::args::Args;
use crate::state::notify;
use crate::state::settings::Settings;
use chennai::config::Config;
use chennai::themes::Places;
use crate::state::projects::{self, Sessions};
use crate::state::{Section, State};
use crate::{bridge, environment, menu, views};
use rune::{App, AppSpec, Chrome, Key, KeyEvent, Tx};
use rune_kit::PaneState;

/// The frame of the window. The middle of the traffic lights is as high as that of the button beside them,
/// which hides the sidebar.
pub const CHROME: Chrome = Chrome { full_size_content: true, traffic_lights: Some((16.0, 17.0)), drag_regions: true };

/// The width of the sidebar.
const SIDEBAR: f32 = 208.0;

/// The size of the first window.
pub const SIZE: (f32, f32) = (1200.0, 760.0);
/// The smallest window that everything fits in.
pub const MIN: (f32, f32) = (860.0, 560.0);

const FONTS: &[&[u8]] = &[
    include_bytes!("../assets/Inter-Regular.ttf"),
    include_bytes!("../assets/Inter-Medium.ttf"),
    include_bytes!("../assets/Inter-SemiBold.ttf"),
    include_bytes!("../assets/IBMPlexMono-Regular.ttf"),
];

const ICON: &[u8] = include_bytes!("../assets/icon/icon-256.png");

/// What a chord of the window asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Chord {
    OpenFolder,
    Palette,
    Go(Section),
    /// To the project at this place of the list.
    Project(usize),
    /// To the next project, or the one before.
    Step(isize),
    Travel(bool),
    Sidebar,
    Export,
    /// Larger or smaller code, or the usual size.
    CodeSize(i8),
    Preferences,
    NewTab,
    CloseTab,
    /// To the next tab, or the one before.
    Tab(isize),
}

fn chord(ev: &KeyEvent) -> Option<Chord> {
    if ev.key == Key::Tab && ev.mods.ctrl {
        return Some(Chord::Step(if ev.mods.shift { -1 } else { 1 }));
    }
    let digit = |i: usize| char::from(b'1' + i as u8);
    // The sections have the Option or Alt key with them; off macOS that types text.
    let typed = |c: char| matches!(&ev.key, Key::Text(t) if t.chars().eq([c]));
    let section = |c: char| ev.mods.alt && (ev.is_command(c) || (!cfg!(target_os = "macos") && typed(c)));
    if let Some(at) = (0..Section::ALL.len()).find(|i| section(digit(*i))) {
        return Some(Chord::Go(Section::ALL[at]));
    }
    if ev.mods.alt {
        return None;
    }
    // Tabs step as in a browser: the brackets with Shift, or the Page keys.
    let primary = if cfg!(target_os = "macos") { ev.mods.cmd } else { ev.mods.ctrl };
    let bracket = |a, b| ev.mods.shift && (ev.is_command(a) || ev.is_command(b));
    if bracket('[', '{') || (primary && ev.key == Key::PageUp) {
        return Some(Chord::Tab(-1));
    }
    if bracket(']', '}') || (primary && ev.key == Key::PageDown) {
        return Some(Chord::Tab(1));
    }
    if let Some(at) = (0..9).find(|i| ev.is_command(digit(*i))) {
        return Some(Chord::Project(at));
    }
    if ev.is_command('o') {
        Some(Chord::OpenFolder)
    } else if ev.is_command('k') {
        Some(Chord::Palette)
    } else if ev.is_command('e') {
        Some(Chord::Export)
    } else if ev.is_command('=') || ev.is_command('+') {
        Some(Chord::CodeSize(1))
    } else if ev.is_command('-') {
        Some(Chord::CodeSize(-1))
    } else if ev.is_command('0') {
        Some(Chord::CodeSize(0))
    } else if ev.is_command(',') {
        Some(Chord::Preferences)
    } else if ev.is_command('t') {
        Some(Chord::NewTab)
    } else if ev.is_command('w') {
        Some(Chord::CloseTab)
    } else if ev.is_command('[') || ev.is_command(']') {
        Some(Chord::Travel(ev.is_command(']')))
    } else {
        // Rune's own chord has Shift with it.
        (ev.is_command('b') || rune_kit::shell::is_sidebar_toggle(ev)).then_some(Chord::Sidebar)
    }
}

/// The chords of the window, which work wherever the focus is. While something modal is open they
/// do nothing, except that the one of the palette also closes it.
fn keys(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let Some(chord) = chord(ev) else { return false };
    if s.modal() {
        if chord == Chord::Palette {
            s.palette.open = None;
        }
        if chord == Chord::Preferences {
            s.preferences = None;
        }
        return true;
    }
    if chord == Chord::CloseTab {
        return s.close_tab_or_window(tx);
    }
    if !s.ready() && !matches!(chord, Chord::OpenFolder | Chord::Project(_) | Chord::Step(_) | Chord::Preferences) {
        return false;
    }
    if matches!(chord, Chord::NewTab | Chord::Tab(_)) && !s.has_tabs() {
        return false;
    }
    match chord {
        Chord::Project(at) => s.switch_project(at, tx),
        Chord::Step(by) => s.step_project(by, tx),
        Chord::OpenFolder => views::start::choose_folder(tx),
        Chord::Palette => s.open_palette(),
        Chord::Export => s.open_export(tx),
        Chord::Go(section) => s.visit(section, tx),
        Chord::Travel(forward) => s.travel(forward, tx),
        Chord::Sidebar => s.sidebar.toggle(),
        Chord::CodeSize(step) => s.size_code(step, tx),
        Chord::Preferences => s.show_preferences(),
        Chord::NewTab => s.new_tab(tx),
        Chord::Tab(by) => s.step_tab(by, tx),
        Chord::CloseTab => {}
    }
    true
}

/// Keys that nothing else took.
fn unhandled(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if s.modal() {
        return false;
    }
    if !s.ready() {
        if views::start::key(s, ev, tx) {
            return true;
        }
        // The question of a start is part of its page.
        let no = ev.key == Key::Escape && s.question().is_some();
        if no {
            s.answer(false, tx);
        }
        return no;
    }
    if ev.key == Key::Text("?".into()) {
        s.keys_shown = true;
        return true;
    }
    if ev.key == Key::Text("w".into()) {
        s.toggle_wrap(tx);
        return true;
    }
    views::key(s, ev, tx)
}

/// Rune calls this on each wake, never on a timer of its own.
fn poll(s: &mut State, now: f64, tx: &mut Tx) -> bool {
    s.deadline_passed(now, tx)
}

fn spec() -> AppSpec<State> {
    AppSpec {
        on_key: Some(unhandled),
        poll: Some(poll),
        min_size: Some(MIN),
        // A Linux machine may have no monospaced font at all, and Rune's embedded one is used on
        // the web only, so the app brings its own as the last choice.
        fonts: FONTS,
        families: ("Inter", "ui-monospace, IBM Plex Mono"),
        ..AppSpec::new("chennai", SIZE, State::default, views::view)
    }
}

/// The app with `state`, connected so that jobs and the core's threads reach it.
pub fn app(state: State) -> App<State> {
    app_sized(state, SIZE)
}

/// How long the window is waited for after it was closed. A workflow that is told to end writes
/// what it has for some seconds.
const TIME_TO_END: Duration = Duration::from_secs(30);

/// The window is remembered as it was left.
fn quit(s: &mut State, _: &mut Tx) {
    s.save_settings();
    s.remember_projects();
    s.save_all_tabs();
}

/// Everything that runs for any project is ended, on a thread: the window is gone by then, and
/// nothing draws or waits for it.
fn end(s: &mut State, done: rune::QuitCleanup, _: &mut Tx) {
    // A question that waits is answered with no, and the agent and the driver stop.
    let closing = s.end_projects();
    std::thread::spawn(move || {
        for thread in closing {
            thread.join().ok();
        }
        // The program leaves after this, so what it started is ended now.
        chennai::shared::run::end_all();
        done.finish();
    });
}

/// [`app`] with a window of another size, such as the smallest one.
pub fn app_sized(mut state: State, size: (f32, f32)) -> App<State> {
    // The names of the sections are short, and the page wants the width.
    state.sidebar = PaneState::new(SIDEBAR);
    let jobs = state.jobs.clone();
    state.waker = bridge::waker(jobs.clone());
    // No project is open yet, and the hub is what their threads wake.
    state.hub = Sessions::new(projects::template(&state.args), state.waker.clone());
    let spec = AppSpec { size, ..spec() };
    state.menu = menu::items(&state.settings.recent);
    let entries = state.menu.clone();
    let app = App::new(spec)
        .with_state(state)
        // Without a graphics processor, or with a slow one, nothing is blurred.
        .blur_policy(rune::BlurPolicy::Auto)
        // The command line is chennai's own and was read already.
        .args(Vec::<String>::new())
        .on_quit(quit)
        .on_quit_cleanup(TIME_TO_END, end)
        // Folders dropped on the icon of chennai.app and "Open With", at the start or later. macOS
        // gives them to the window that runs. Elsewhere they are arguments.
        .on_open_files(|s, paths, _| bridge::open_given(s, paths))
        .chrome(CHROME)
        .on_key_capture(keys);
    let app = entries.into_iter().fold(app, App::menu_item);
    jobs.connect(app.handle());
    app
}

fn has_display(set: impl Fn(&str) -> bool) -> bool {
    ["DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"].into_iter().any(set)
}

/// Open the window and run it until it is closed.
pub fn run(args: Args) -> Result<(), String> {
    if cfg!(target_os = "linux") && !has_display(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty())) {
        return Err("there is no display (neither DISPLAY nor WAYLAND_DISPLAY is set). Use `chennai` in a terminal here.".into());
    }
    let _process = chennai::startup::prepare_process(args.sandbox, || {})?;
    chennai::shared::places::configure(args.work_dir.as_deref())?;
    chennai::startup::use_rules(&[])?;
    // chennai.app has its icon in the bundle.
    if !cfg!(target_os = "macos") {
        rune::set_app_icon(ICON.to_vec()).ok();
    }
    let path = args.path.clone();
    let theme = args.theme.clone();
    let mut state = State::new(args);
    state.themes.places = Places::of_user();
    state.remember_in(Settings::file());
    state.notifier = std::sync::Arc::new(notify::System);
    if let Some(word) = theme {
        state.settings.theme_word(&word);
        state.load_theme();
        if let Some(why) = state.themes.problem.take() {
            return Err(format!("--theme is light, dark, system, ghostty or the name of a theme. {why}"));
        }
    } else if let Some(Ok(word)) = Config::theme()
        && state.settings.follow_config(&word)
    {
        state.load_theme();
    }
    state.shell = environment::ask_in_background();
    let (width, height) = (state.settings.width, state.settings.height);
    let size = if width >= MIN.0 && height >= MIN.1 { (width, height) } else { SIZE };
    let notifier = state.notifier.clone();
    let app = app_sized(state, size);
    let handle = app.handle();
    // Before the app runs, so that a click that comes early is not lost.
    let clicks = handle.clone();
    notifier.listen(Box::new(move |target| clicks.update(move |s, tx| s.come_to(target, tx))));
    app.on_ready(move |_| {
        handle.update(State::say_theme_problem);
        handle.update(|s, _| s.read_projects());
        if let Some(path) = path.clone() {
            handle.update(move |s, _| bridge::open(s, path));
        } else {
            handle.update(|s, _| s.look_here());
        }
    })
    .try_run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_chord_of_the_window_is_in_the_list_of_keys() {
        use crate::views::keys::{KEYS, name};
        let listed: Vec<&str> = KEYS.iter().filter(|l| l.section.is_none()).flat_map(|l| l.keys.iter().copied()).collect();
        let taken: Vec<String> = ('!'..='~')
            .flat_map(|c| [false, true].map(|alt| (c, alt)))
            .filter_map(|(c, alt)| {
                let mut mods = rune::Mods::default();
                (mods.cmd, mods.ctrl) = (cfg!(target_os = "macos"), !cfg!(target_os = "macos"));
                mods.alt = alt;
                let ev = KeyEvent { key: Key::Command(c), mods };
                chord(&ev)?;
                let name = name(&ev.key)?;
                Some(if alt { name.replace("mod+", "alt+") } else { name })
            })
            .collect();
        for chord in &taken {
            assert!(listed.contains(&chord.as_str()), "{chord} is not listed");
        }
        for chord in listed {
            assert!(taken.iter().any(|t| t == chord), "{chord} is listed and does nothing");
        }
    }

    #[test]
    fn a_display_is_one_of_x_or_wayland() {
        assert!(has_display(|name| name == "WAYLAND_DISPLAY"));
        assert!(has_display(|name| name == "DISPLAY"));
        assert!(!has_display(|_| false));
    }
}
