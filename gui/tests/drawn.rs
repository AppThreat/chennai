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
    if let (Some(stepped), Some(at_once)) = (stepped, at_once) {
        let differing = stepped.chunks(4).zip(at_once.chunks(4)).filter(|(a, b)| a != b).count();
        assert_eq!(differing, 0, "pixels differ");
    }
}
