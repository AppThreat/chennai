//! The effects of the window: a blur behind a dialog, which the system's wish for less motion or
//! transparency and drawing without a graphics processor turn off, and no frames while it waits.

mod support;

use chennai_gui::state::State;
use rune::{Key, Mods, RendererKind, Runtime};
use support::*;

fn window() -> (tempfile::TempDir, Runtime<State>) {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, scanned(dir.path()));
    (dir, rt)
}

/// Whether the window behind the list of keys is blurred.
fn blurred(rt: &mut Runtime<State>) -> bool {
    text(rt, "?");
    let out = has(rt, "backdrop");
    press(rt, Key::Escape, Mods::default());
    wait(rt, |rt| !has(rt, "backdrop"));
    out
}

#[test]
fn the_window_behind_a_dialog_is_blurred_unless_the_system_wants_it_plain() {
    let (_dir, mut rt) = window();
    assert!(blurred(&mut rt) && rt.state.effects.get());
    rt.set_system_reduced_motion(true);
    assert!(!blurred(&mut rt) && !rt.state.effects.get());
    rt.set_system_reduced_motion(false);
    rt.set_system_reduced_transparency(true);
    assert!(!blurred(&mut rt));
    rt.set_system_reduced_transparency(false);
    assert!(blurred(&mut rt));
    rt.set_renderer_kind(RendererKind::Cpu);
    assert!(!blurred(&mut rt));
}

#[test]
fn a_window_that_waits_draws_no_frames() {
    let (_dir, mut rt) = window();
    for key in ['4', '1', '7', '2'] {
        section(&mut rt, key);
        // What fades and springs has ended within two seconds.
        for _ in 0..120 {
            rt.frame(1.0 / 60.0);
        }
        assert!(!rt.frame(1.0 / 60.0), "still moving in section {key}");
    }
}
