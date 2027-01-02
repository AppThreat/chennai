//! The parts of the command line.

pub mod agent_pane;
pub mod args;
mod audit;
pub mod commands;
mod fuzz;
pub mod gui;
pub mod headless;
mod memory;
pub mod projects;
mod review;
mod scan_many;
pub mod running;
pub mod sessions;
mod setup_terminal;
mod shell_files;
pub mod terminal;
mod watch;

use std::path::{Path, PathBuf};

/// Add the user's own rule file and `files` to the built-in rules.
pub fn use_rules(files: &[PathBuf]) {
    chennai::startup::use_rules(files).unwrap_or_else(|e| exit_unreadable(&e));
}

/// A command that analyzes begins: name its project, and remove what runs that are over left.
fn begin(path: &Path) {
    chennai::startup::begin_analysis(path).unwrap_or_else(|e| exit_unreadable(&e));
}

/// Leave with status 2 when a report cannot be read, apart from the 1 of `--fail-on`.
pub fn exit_unreadable(error: &str) -> ! {
    eprintln!("error: {error}");
    chennai::events::finished(2, Some(error.to_string()));
    chennai::shared::run::exit(2);
}
