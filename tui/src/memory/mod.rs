//! What chennai knows about a project, kept in the notes of its git repository, where people can
//! share it with each other.
//!
//! [`repo`] and [`remote`] move bytes and trust none of them. [`record`] tells which of them somebody
//! signed, and [`trust`] whose the user wants to read. [`notes`] puts these together into the facts of
//! a project, [`show`] words them, [`tool`] and [`command`] do what an agent and a user ask for, and
//! [`store`] chooses between the notes and the files of [`crate::agent::memory`]. Everything else asks
//! [`store`].

pub mod command;
pub mod notes;
pub mod record;
pub mod remote;
pub mod repo;
pub mod show;
pub mod store;
pub mod tool;
pub mod trust;
