//! Runs a program on many inputs, inside the container that chennai made for it.
//!
//! The one argument is a plan, a file of lines `key value`. What is found is said on standard output,
//! a line for each fact with tabs between its parts. The protocol is described in
//! `tui/src/fuzz/runner.rs`, which reads it.

#[cfg(unix)]
mod run;

#[cfg(unix)]
fn main() {
    if run::canary::is_called() {
        return;
    }
    let plan = std::env::args().nth(1).unwrap_or_default();
    if let Err(why) = run::plan(&plan) {
        println!("error\t{}", run::escaped(&why));
        std::process::exit(2);
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("chennai-fuzz-runner runs in a Linux container");
    std::process::exit(2);
}
