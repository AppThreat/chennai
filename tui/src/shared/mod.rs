pub mod backend;
pub mod clipboard;
pub mod console;
pub mod context;
pub mod environment;
pub mod facts;
pub mod flow_proof;
pub mod offline;
pub mod places;
pub mod programs;
pub mod run;
pub mod sandbox;
pub mod slice_fmt;
pub mod slots;

use run::Errors;
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether the interface has the screen, or is about to.
static SCREEN_IN_USE: AtomicBool = AtomicBool::new(false);

/// Keep what analyzers print off the screen from now on.
pub fn keep_screen_clean() {
    SCREEN_IN_USE.store(true, Ordering::Relaxed);
}

pub fn screen_in_use() -> bool {
    SCREEN_IN_USE.load(Ordering::Relaxed)
}

/// Where an analyzer writes its messages: to standard error, or nowhere while the interface is
/// drawn, because they would be written across it.
pub fn messages() -> Errors {
    if screen_in_use() { Errors::Null } else { Errors::Inherit }
}

/// Say `line` about a program or a file of the project, unless an interface is open.
pub fn remark(line: &str) {
    if !screen_in_use() {
        eprintln!("{line}");
    }
}

/// Whether a line that a program printed names what went wrong.
pub fn names_an_error(line: &str) -> bool {
    ["Error", "Exception", "error:", "Failure", "OutOfMemory"].iter().any(|word| line.contains(word))
}

/// The line of what a program printed that says why it failed: the first one that names an error,
/// or else the last one. Colors and other control characters are taken out or made visible.
pub fn complaint(said: &str) -> Option<String> {
    let lines: Vec<String> = said.lines().map(without_colors).collect();
    // Indented lines are those of a stack trace.
    let named = lines.iter().find(|l| {
        !l.starts_with(char::is_whitespace) && !l.starts_with("WARNING") && !l.starts_with("at ") && names_an_error(l)
    });
    let line = named.or_else(|| lines.iter().rev().find(|l| !l.trim().is_empty()))?;
    let line: String = line.trim().chars().take(200).collect();
    Some(crate::agent::markdown::visible(&line).to_string())
}

fn without_colors(line: &str) -> String {
    let mut chars = line.chars().peekable();
    let mut plain = String::new();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.next_if_eq(&'[').is_some() {
            chars.by_ref().find(|c| c.is_ascii_alphabetic());
        } else if c != '\r' {
            plain.push(c);
        }
    }
    plain
}

pub use slice_fmt::{
    field_i64, field_str, make_tool, pattern_match, ListHeader, LoadedReport,
};
