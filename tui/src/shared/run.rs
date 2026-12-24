//! What a run of chennai leaves in the temp folder when it does not end normally.

use std::path::PathBuf;

/// A folder of a run that has ended without removing it.
#[allow(dead_code)]
pub struct Leftover {
    pub path: PathBuf,
    pub project: Option<PathBuf>,
    pub bytes: u64,
}

pub fn leftovers() -> Vec<Leftover> {
    Vec::new()
}

pub fn remove_leftover(_leftover: &Leftover) -> std::io::Result<()> {
    Ok(())
}
