//! The welcome page and the steps of opening a project.

use chennai::app::{BgStatus, BgTaskInfo};
use std::path::PathBuf;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepState {
    Running,
    Done,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub title: String,
    pub state: StepState,
}

#[derive(Default)]
pub struct Start {
    pub phase: Phase,
    /// What is being opened.
    pub path: Option<PathBuf>,
    pub steps: Vec<Step>,
    /// What can be done by hand, as the start says it.
    pub tips: Vec<String>,
}

impl Start {
    /// Begin to open `path`.
    pub fn begin(&mut self, path: PathBuf) {
        *self = Start { phase: Phase::Starting, path: Some(path), ..Default::default() };
    }

    /// A step begins, and the one before it is done.
    pub fn step(&mut self, title: &str) {
        for step in &mut self.steps {
            if step.state == StepState::Running {
                step.state = StepState::Done;
            }
        }
        self.steps.push(Step { title: title.to_string(), state: StepState::Running });
    }

    /// Show the background tasks of the core as steps.
    pub fn tasks(&mut self, tasks: &[BgTaskInfo]) {
        for task in tasks {
            let title = task_words(&task.name);
            let state = match &task.status {
                BgStatus::Running => StepState::Running,
                BgStatus::Done => StepState::Done,
                BgStatus::Failed(why) => StepState::Failed(why.clone()),
            };
            match self.steps.iter_mut().find(|s| s.title == title) {
                Some(step) => step.state = state,
                None => {
                    // The step that started the tasks is over.
                    for step in self.steps.iter_mut().filter(|s| s.state == StepState::Running) {
                        if !tasks.iter().any(|t| task_words(&t.name) == step.title) {
                            step.state = StepState::Done;
                        }
                    }
                    self.steps.push(Step { title, state });
                }
            }
        }
    }

    pub fn failed(&mut self, why: String) {
        for step in &mut self.steps {
            if step.state == StepState::Running {
                step.state = StepState::Failed(String::new());
            }
        }
        self.phase = Phase::Failed(why);
    }

    fn atom_step(&self) -> Option<&Step> {
        let words = task_words("atom");
        self.steps.iter().find(|step| step.title == words)
    }

    /// Whether the atom of the project was begun, so that its owner has agreed to it.
    pub fn atom_was_begun(&self) -> bool {
        self.atom_step().is_some()
    }

    /// Whether the atom is being made now. A project can have its dependencies listed without one.
    pub fn is_making_atom(&self) -> bool {
        self.atom_step().is_some_and(|step| step.state == StepState::Running)
    }

    pub fn done(&mut self) {
        self.phase = Phase::Open;
    }
}

fn task_words(name: &str) -> String {
    match name {
        "cdxgen" => "List the dependencies (cdxgen)".into(),
        "atom" => "Make the atom of the code (atom)".into(),
        other => format!("Analyze the code ({other})"),
    }
}
