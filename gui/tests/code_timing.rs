//! How long a frame of a long file takes. It is a measurement, not a check, so it is only run
//! when asked for:
//!
//! ```text
//! cargo test --release --test code_timing -- --ignored --nocapture
//! ```

mod support;

use chennai_gui::state::{Section, State};
use rune::{Key, Mods};
use std::time::Instant;
use support::*;

#[test]
#[ignore = "a measurement; see the top of the file"]
fn a_frame_of_a_file_of_twenty_thousand_lines() {
    let dir = tempfile::tempdir().unwrap();
    let line = |i: usize| format!("    public String name{i}(int a) {{ return \"v\" + a + {i}; }} // note {i}");
    let code: Vec<String> = (0..20_000).map(line).collect();
    std::fs::write(dir.path().join("Big.java"), code.join("\n")).unwrap();
    let mut rt = start(State::default());
    open(&mut rt, project(dir.path()));
    let handle = rt.state.jobs.handle().unwrap();
    handle.update(|s, _| s.open_code("Big.java", Some(10_000)));
    wait(&mut rt, |rt| rt.state.files.doc.is_some() && has(rt, "L10000"));
    assert_eq!(rt.state.section, Section::Files);
    press(&mut rt, Key::Down, Mods::default());
    let mut times: Vec<f64> = (0..200)
        .map(|i| {
            let handle = rt.state.jobs.handle().unwrap();
            // Each frame shows other lines, so that nothing is taken from the one before.
            handle.update(move |_, tx| tx.scroll_by_f64("file-code", None, Some(if i % 2 == 0 { 400.0 } else { -400.0 })));
            let begun = Instant::now();
            rt.frame(1.0 / 60.0);
            begun.elapsed().as_secs_f64() * 1000.0
        })
        .collect();
    times.sort_by(f64::total_cmp);
    println!("median {:.2} ms, 95th {:.2} ms, most {:.2} ms", times[100], times[190], times[199]);
}
