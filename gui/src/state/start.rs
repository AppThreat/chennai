//! The welcome page and the steps of opening a project.

use chennai::app::{BgStatus, BgTaskInfo};
use std::path::PathBuf;
use std::sync::mpsc::Sender;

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

/// A question of the start that waits for an answer.
pub struct Question {
    pub text: String,
    answer: Sender<bool>,
}

#[derive(Default)]
pub struct Start {
    pub phase: Phase,
    /// What is being opened.
    pub path: Option<PathBuf>,
    pub steps: Vec<Step>,
    /// What can be done by hand, as the start says it.
    pub tips: Vec<String>,
    pub question: Option<Question>,
    /// Counts the starts, so that the answer of one that was given up is not taken.
    pub generation: u64,
}

impl Start {
    /// Begin to open `path`. A question of an earlier start is answered with no.
    pub fn begin(&mut self, path: PathBuf) -> u64 {
        *self = Start { phase: Phase::Starting, path: Some(path), generation: self.generation + 1, ..Default::default() };
        self.generation
    }

    /// Back to the welcome page. A start that is running is given up.
    pub fn shut(&mut self) {
        *self = Start { generation: self.generation + 1, ..Default::default() };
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

    pub fn ask(&mut self, text: String, answer: Sender<bool>) {
        self.question = Some(Question { text, answer });
    }

    pub fn answer(&mut self, yes: bool) {
        if let Some(question) = self.question.take() {
            // The start that asked may be gone.
            let _ = question.answer.send(yes);
        }
    }

    pub fn failed(&mut self, why: String) {
        for step in &mut self.steps {
            if step.state == StepState::Running {
                step.state = StepState::Failed(String::new());
            }
        }
        self.question = None;
        self.phase = Phase::Failed(why);
    }

    pub fn done(&mut self) {
        self.question = None;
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
