//! The welcome page and the steps of opening a project.

/// Where the start is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Phase {
    /// No project was asked for yet.
    #[default]
    Welcome,
    Starting,
    /// Why no project was opened.
    Failed(String),
    Open,
}

#[derive(Default)]
pub struct Start {
    pub phase: Phase,
}

impl Start {
    pub fn done(&mut self) {
        self.phase = Phase::Open;
    }
}
