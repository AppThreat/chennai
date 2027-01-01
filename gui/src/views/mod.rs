//! The window: the start, or the sidebar with the chosen section, and what floats above them.

pub mod agent;
pub mod common;
pub mod code;
pub mod components;
pub mod depscan;
mod dependencies;
mod detail;
mod history;
pub mod dialogs;
pub mod explore;
pub mod export;
pub mod files;
pub mod findings;
pub mod fuzz;
pub mod keys;
pub mod look;
pub mod marks;
pub mod rich;
pub mod overview;
mod projects;
mod result;
mod themes;
pub mod settings;
pub mod sidebar;
pub mod start;
pub mod tabs;
pub mod triage;
pub mod compare;
pub mod comparison;
pub mod review;
pub mod workflows;

use crate::state::settings::Theme;
use crate::state::{Section, State};
use rune::{Cx, El, KeyEvent, Spring, SpringPair, Transition, Tx, col};
use rune_kit::shell::SplitView;
use rune_kit::{Kit, Spinner, root};
use look::Look;
use std::rc::Rc;

/// The look of this frame: that of the chosen theme, or the terminal light or dark one, which
/// follows the system unless one was chosen.
fn look(s: &State, cx: &mut Cx<State>) -> Rc<Look> {
    let system = cx.system_dark();
    let colors = s.themes.scheme.map(|scheme| scheme.of(system));
    let dark = colors.map_or(
        match s.settings.theme {
            Theme::System => system,
            Theme::Light => false,
            Theme::Dark => true,
        },
        |c| c.dark(),
    );
    s.look.of(colors, dark, s.settings.code_size, s.effects.get())
}

/// A light that moves while something runs. It holds still under reduced motion.
pub fn running(k: &Kit) -> El {
    Spinner::new().size(14.0).color(k.c.text_accent).build(k).a11y_hidden()
}

fn page(s: &State, k: &Kit, cx: &mut Cx<State>) -> El {
    match s.section {
        Section::Overview => overview::view(s, k, cx),
        Section::Findings => findings::view(s, k, cx),
        Section::Files => files::view(s, k, cx),
        Section::Explore => explore::view(s, k, cx),
        Section::Components => depscan::page(s, k, cx),
        Section::Workflows => workflows::view(s, k, cx),
        Section::Agent => agent::view(s, k, cx),
    }
}

/// A key that nothing else took goes to the open section.
pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    match s.section {
        Section::Overview => overview::key(s, ev, tx),
        Section::Findings => findings::key(s, ev, tx),
        Section::Files => files::key(s, ev, tx),
        Section::Explore => explore::key(s, ev, tx),
        Section::Components => depscan::key(s, ev, tx),
        Section::Workflows => workflows::key(s, ev, tx),
        Section::Agent => agent::key(s, ev, tx),
    }
}

/// `el`, which takes the place of another that is gone at once. Rune by itself fades one out while
/// the other fades in, and the text of both cannot be read.
pub fn arrives(s: &State, el: El) -> El {
    if !s.effects.get() {
        return el.transition(Transition::none());
    }
    let fade = Transition::opacity();
    // A transition has one pair of springs, which `asymmetric` takes from what arrives.
    let springs = SpringPair::new(fade.springs.enter, Spring::NONE);
    el.transition(Transition::asymmetric(fade, Transition::none()).springs(springs))
}

/// The menu bar, where the system draws none.
fn window_menu(s: &State, k: &Kit, cx: &mut Cx<State>, layer: &mut Vec<El>) -> Option<El> {
    if cfg!(target_os = "macos") || cx.has_native_menubar() {
        return None;
    }
    rune_kit::native_menu_bar("menubar", &s.menu, &s.menubar, |s: &mut State| &mut s.menubar, cx, k, layer)
}

pub fn view(s: &State, cx: &mut Cx<State>) -> El {
    s.effects.set(!cx.is_reduced_motion() && !cx.system_reduced_transparency() && cx.blur_allowed());
    s.scrolls.set_fading(s.effects.get());
    let look = look(s, cx);
    let k = &look.kit;
    s.window.set(cx.window_size());
    let mut layer = Vec::new();
    let body = if s.shown.is_some() {
        let content = if s.ready() { page(s, k, cx) } else { start::view(s, k) };
        let content = col().key(format!("page-{}", s.section.title())).w_full().h_full().min_h(0.0).min_w(0.0).child(content);
        let content = arrives(s, content);
        // Keys of its own for each project, so that nothing of one is kept for another's.
        let main = col().key(format!("main-{}", s.shown.unwrap_or_default())).w_full().h_full().min_h(0.0).min_w(0.0).child(content);
        SplitView::new(main)
            .sidebar(&s.sidebar, |s: &mut State| &mut s.sidebar, sidebar::view(s, k))
            .titlebar_inset(cx.titlebar_inset())
            .frame_inset(8.0)
            .build(k)
    } else {
        start::view(s, k)
    };
    // What is modal is drawn over the messages, which would else cover its buttons.
    dialogs::toasts(s, k, &mut layer);
    let messages = layer.len();
    dialogs::view(s, k, &mut layer);
    let menu = window_menu(s, k, cx, &mut layer);
    debug_assert!(layer.len() == messages || s.modal(), "something floats above the page that the keys do not know of");
    let body = col()
        .key("window")
        .w_full()
        .h_full()
        .fill(k.c.bg_base)
        .children(menu)
        .on_drop_files(|s: &mut State, paths: &[std::path::PathBuf], _| {
            if let Some(path) = paths.first() {
                s.save_settings();
                crate::bridge::open(s, path.clone());
            }
        })
        // Under a menu bar of the window the page has the rest of the height, not all of it.
        .child(col().key("below-menu").w_full().grow(1.0).min_h(0.0).child(body));
    root(body, layer).on_window_focus(|s: &mut State, focused, _| s.window_in_front(focused))
}
