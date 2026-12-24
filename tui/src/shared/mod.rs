pub mod backend;
pub mod facts;
pub mod flow_proof;
pub mod offline;
pub mod programs;
pub mod run;
pub mod sandbox;
pub mod slice_fmt;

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

pub use slice_fmt::{
    field_i64, field_str, make_tool, pattern_match, ListHeader, LoadedReport,
};
