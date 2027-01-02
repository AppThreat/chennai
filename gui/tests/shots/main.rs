//! Pictures of the window, for looking at. They are not compared with anything, so they are only made
//! when asked for. Each module says how. They are one program, because every program of tests holds
//! the whole window and takes hundreds of megabytes.

#[cfg(unix)]
#[path = "../support/made_review.rs"]
mod made;
#[path = "../support/model.rs"]
mod model;
#[path = "../support/mod.rs"]
mod support;

mod compare;
mod explainer;
mod explore;
mod flows;
mod front_door;
mod fuzz;
mod graph;
mod look;
mod projects;
mod review;
mod sections;
mod sessions;
mod start_page;
mod tabs;
mod terminal;
mod triage;
