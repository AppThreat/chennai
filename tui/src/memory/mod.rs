//! What chennai knows about a project, kept in the notes of its git repository, where people can
//! share it with each other.
//!
//! [`repo`] and [`remote`] move bytes and trust none of them. [`record`] tells which of them somebody
//! signed, and [`trust`] whose the user wants to read.

pub mod record;
pub mod remote;
pub mod repo;
pub mod trust;
