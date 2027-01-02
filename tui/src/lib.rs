//! Everything of chennai but its command line, for the interfaces that show it.
//!
//! [`startup::start`] opens a project and gives a [`driver::Driver`], which holds the state
//! ([`app::App`]) and does the work that goes on beside the keys. The terminal interface draws that
//! state with [`ui::render`]; another interface draws it in its own way.

pub mod agent;
pub mod agent_pane;
pub mod analysis;
pub mod app;
#[cfg(test)]
mod bench;
mod blint;
pub mod bom;
pub mod commands;
pub mod compare;
pub mod config;
pub mod depscan;
pub mod diff;
mod dosai;
pub mod driver;
pub mod engine;
pub mod events;
pub mod evidence;
pub mod export;
pub mod findings;
pub mod fix;
pub mod flows;
pub mod flow_related;
pub mod fuzz;
pub mod highlight;
pub mod hub;
mod golem;
pub mod graph;
pub mod layout;
pub mod keys;
mod kosi;
pub mod lsp;
mod machine;
pub mod marks;
pub mod memory;
#[cfg(test)]
mod many_sessions_tests;
#[cfg(all(test, unix))]
#[path = "../tests/common/program.rs"]
mod test_program;
pub mod mcp;
pub mod model;
pub mod outside;
pub mod overview;
pub mod palette;
mod pool;
pub mod present;
pub mod projects;
pub mod repl;
pub mod reviews;
mod rusi;
pub mod scan;
pub mod session;
pub mod setup;
pub mod shared;
pub mod startup;
pub mod terminals;
pub mod themes;
pub mod tree;
pub mod trend;
pub mod ui;
pub mod views;
pub mod wake;

/// Print to stderr only when debug mode is active.
#[macro_export]
#[doc(hidden)]
macro_rules! debug_eprintln {
    ($cond:expr, $($arg:tt)*) => {
        if $cond {
            eprintln!($($arg)*);
        }
    };
}
