//! What is painted, on a real graphics adapter: Metal on macOS, lavapipe on Linux. Without one
//! these tests say so and pass.

mod support;

use chennai_gui::app::app;
use chennai_gui::state::State;
use rune::{Key, Mods, Runtime};
use support::*;

#[test]
fn what_was_scrolled_and_changed_is_drawn_as_a_fresh_window_draws_it() {
    let dir = tempfile::tempdir().unwrap();
    let end = |rt: &mut Runtime<State>| {
        for _ in 0..4 {
            press(rt, Key::Down, Mods::default());
        }
        press(rt, Key::Up, Mods::default());
        press(rt, Key::Right, Mods::default());
    };
    let draw = |way: &dyn Fn(&mut Runtime<State>)| -> Option<Vec<u8>> {
        let mut stepper = match app(State::default()).headless_stepper(Default::default()) {
            Ok(stepper) => stepper,
            Err(why) => {
                eprintln!("nothing is drawn here: {why}");
                return None;
            }
        };
        let project = scanned(dir.path());
        // A stepper takes what is posted to it between its own frames.
        macro_rules! until {
            ($done:expr) => {
                for turn in 0.. {
                    stepper.step_frame().unwrap();
                    let rt = stepper.runtime_mut();
                    if turn > 2 && $done(rt) {
                        break;
                    }
                    assert!(turn < 1000, "it did not happen");
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            };
        }
        until!(|rt: &mut Runtime<State>| rt.state.jobs.handle().is_some());
        let handle = stepper.runtime_mut().state.jobs.handle().unwrap();
        handle.update(move |s, tx| s.opened(project, tx));
        until!(|rt: &mut Runtime<State>| rt.state.findings.doc.is_some());
        way(stepper.runtime_mut());
        for _ in 0..90 {
            stepper.step_frame().unwrap();
        }
        Some(stepper.read_rgba_buffer().unwrap().bytes)
    };
    // Drawn after every step, and drawn once at the end of the same steps.
    let stepped = draw(&|rt| end(rt));
    let at_once = draw(&|rt| {
        let handle = rt.state.jobs.handle().unwrap();
        handle.update(|s, tx| {
            for _ in 0..4 {
                s.move_finding(1, tx);
            }
            s.move_finding(-1, tx);
            s.move_step(1, tx);
        });
        settle(rt);
    });
    // The same window a step behind: what it would show if it kept what it had drawn.
    let stale = draw(&|rt| {
        let handle = rt.state.jobs.handle().unwrap();
        handle.update(|s, tx| {
            for _ in 0..4 {
                s.move_finding(1, tx);
            }
        });
        settle(rt);
    });
    if let (Some(stepped), Some(at_once), Some(stale)) = (stepped, at_once, stale) {
        let differing = differing(&stepped, &at_once);
        if differing != 0
            && let Some(folder) = std::env::var_os("CHENNAI_GUI_SHOTS")
        {
            save(std::path::Path::new(&folder), &stepped, &at_once);
        }
        assert_eq!(differing, 0, "pixels differ: {}", place(&stepped, &at_once));
        let seen = self::differing(&stale, &at_once);
        assert!(seen > 1000, "a window that is a step behind is told apart by {seen} pixels only");
    }
}

/// The most by which a channel of a glyph's edge differs between two windows that show the same.
///
/// A window that has drawn other frames before has its glyphs in other places of the texture they
/// are taken from, and software renderers round their edges differently there: by 1 of 255 with Mesa
/// on Linux, and by up to 5 with the one of Windows. Nobody can see that. What was drawn and is out
/// of date differs by far more, as the check on a window a step behind shows.
const ROUNDING: u8 = 8;

/// The pixels that show something else.
fn differing(a: &[u8], b: &[u8]) -> usize {
    a.chunks(4).zip(b.chunks(4)).filter(|(a, b)| a.iter().zip(*b).any(|(a, b)| a.abs_diff(*b) > ROUNDING)).count()
}

/// Where the pictures differ, and by how much, for a computer that nobody can look at.
fn place(a: &[u8], b: &[u8]) -> String {
    let (mut most, mut from, mut to) = (0, (usize::MAX, usize::MAX), (0, 0));
    for (at, (a, b)) in a.chunks(4).zip(b.chunks(4)).enumerate() {
        let by = a.iter().zip(b).map(|(a, b)| a.abs_diff(*b)).max().unwrap_or(0);
        if by > ROUNDING {
            let (x, y) = (at % SIZE.0 as usize, at / SIZE.0 as usize);
            most = most.max(by);
            from = (from.0.min(x), from.1.min(y));
            to = (to.0.max(x), to.1.max(y));
        }
    }
    format!("by up to {most} of 255, from {from:?} to {to:?}")
}

/// Both pictures, and where they differ at all, for someone to look at.
fn save(folder: &std::path::Path, stepped: &[u8], at_once: &[u8]) {
    let marked: Vec<u8> = stepped
        .chunks(4)
        .zip(at_once.chunks(4))
        .flat_map(|(a, b)| if a == b { [a[0] / 3, a[1] / 3, a[2] / 3, 255] } else { [255, 0, 255, 255] })
        .collect();
    for (name, bytes) in [("stepped", stepped), ("at-once", at_once), ("difference", &marked[..])] {
        let png = rune::encode_png_rgba8(SIZE.0 as u32, SIZE.1 as u32, bytes).unwrap();
        std::fs::write(folder.join(format!("drawn-{name}.png")), png).unwrap();
    }
}
