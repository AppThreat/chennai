//! The window: the start, or the sidebar with the chosen section, and what floats above them.

pub mod agent;
pub mod common;
pub mod components;
pub mod explore;
pub mod files;
pub mod findings;
pub mod overview;
pub mod sidebar;

use crate::state::{Section, State};
use rune::{Cx, El, KeyEvent, Tx, col};
use rune_kit::shell::SplitView;
use rune_kit::{Kit, root};

/// The kit of this frame, which follows the system's light or dark.
pub fn kit(cx: &mut Cx<State>) -> Kit {
    Kit::neutral(cx.system_dark())
}

fn page(s: &State, k: &Kit, cx: &mut Cx<State>) -> El {
    match s.section {
        Section::Overview => overview::view(s, k, cx),
        Section::Findings => findings::view(s, k, cx),
        Section::Files => files::view(s, k, cx),
        Section::Explore => explore::view(s, k, cx),
        Section::Components => components::view(s, k, cx),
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
        Section::Components => components::key(s, ev, tx),
        Section::Agent => agent::key(s, ev, tx),
    }
}

pub fn view(s: &State, cx: &mut Cx<State>) -> El {
    let k = kit(cx);
    let main = col().key("main").w_full().h_full().min_h(0.0).min_w(0.0).child(page(s, &k, cx));
    let body = SplitView::new(main)
        .sidebar(&s.sidebar, |s: &mut State| &mut s.sidebar, sidebar::view(s, &k))
        .titlebar_inset(cx.titlebar_inset())
        .frame_inset(8.0)
        .build(&k);
    let mut layer = Vec::new();
    match s.section {
        Section::Overview => overview::overlays(s, &k, cx, &mut layer),
        Section::Findings => findings::overlays(s, &k, cx, &mut layer),
        Section::Files => files::overlays(s, &k, cx, &mut layer),
        Section::Explore => explore::overlays(s, &k, cx, &mut layer),
        Section::Components => components::overlays(s, &k, cx, &mut layer),
        Section::Agent => agent::overlays(s, &k, cx, &mut layer),
    }
    root(body, layer)
}
