//! The desktop interface: a window over the library of chennai.
//!
//! [`state::State`] holds what is shown, one type for each section, and [`views`] draws it. The
//! core decides what there is to show: nothing here analyzes, filters findings or keeps decisions.

pub mod app;
pub mod args;
pub mod bridge;
pub mod environment;
pub mod menu;
pub mod state;
pub mod views;

#[cfg(all(test, unix))]
#[path = "../../tui/tests/common/program.rs"]
mod test_program;
