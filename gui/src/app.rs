//! The application: the window, its fonts and keys.

use crate::args::Args;
use crate::state::State;
use crate::{bridge, views};
use rune::{App, AppSpec, Chrome, KeyEvent, Tx};

const FONTS: &[&[u8]] = &[
    include_bytes!("../assets/Inter-Regular.ttf"),
    include_bytes!("../assets/Inter-Medium.ttf"),
    include_bytes!("../assets/Inter-SemiBold.ttf"),
    include_bytes!("../assets/IBMPlexMono-Regular.ttf"),
];

fn keys(s: &mut State, ev: &KeyEvent, _tx: &mut Tx) -> bool {
    if rune_kit::shell::is_sidebar_toggle(ev) {
        s.sidebar.toggle();
        return true;
    }
    false
}

fn unhandled(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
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
        min_size: Some((820.0, 520.0)),
        // A Linux machine may have no monospaced font at all, and Rune's embedded one is used on
        // the web only, so the app brings its own as the last choice.
        fonts: FONTS,
        families: ("Inter", "ui-monospace, IBM Plex Mono"),
        ..AppSpec::new("chennai", (1200.0, 760.0), State::default, views::view)
    }
}

/// The app with `state`, connected so that jobs and the core's threads reach it.
pub fn app(state: State) -> App<State> {
    app_sized(state, (1200.0, 760.0))
}

/// [`app`] with a window of another size, such as the smallest one.
pub fn app_sized(mut state: State, size: (f32, f32)) -> App<State> {
    let jobs = state.jobs.clone();
    state.waker = bridge::waker(jobs.clone());
    let spec = AppSpec { size, ..spec() };
    let app = App::new(spec)
        .with_state(state)
        // The command line is chennai's own and was read already.
        .args(Vec::<String>::new())
        .chrome(Chrome { full_size_content: true, traffic_lights: Some((16.0, 25.0)), drag_regions: true })
        .on_key_capture(keys);
    jobs.connect(app.handle());
    app
}

/// Open the window and run it until it is closed.
pub fn run(args: Args) -> Result<(), String> {
    let _process = chennai::startup::prepare_process(args.sandbox, || {})?;
    chennai::startup::use_rules(&[])?;
    let path = args.path.clone();
    let app = app(State::new(args));
    let handle = app.handle();
    app.on_ready(move |_| {
        if let Some(path) = path.clone() {
            handle.update(move |s, _| bridge::open(s, path));
        }
    })
    .try_run()
}
