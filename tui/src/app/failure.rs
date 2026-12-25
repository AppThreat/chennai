//! What did not work, kept so that it can be shown in full.

use super::*;

/// A command or a question to the engine that failed.
#[derive(Debug, Clone)]
pub struct Failure {
    /// What was asked for.
    pub what: String,
    /// The whole answer, which may have several lines.
    pub message: String,
    /// The first line of the message that is shown.
    pub scroll: usize,
}

impl App {
    pub(crate) fn fail(&mut self, message: String) {
        self.failure = Some(Failure { what: views::one_line(&self.asked), message, scroll: 0 });
    }

    /// Scroll the message. Drawing keeps the first line within the text.
    pub fn scroll_failure(&mut self, lines: isize) {
        if let Some(failure) = &mut self.failure {
            failure.scroll = failure.scroll.saturating_add_signed(lines);
        }
    }

    /// Why there is no analysis at all, when the start of the session did not work.
    pub fn start_problem(&self) -> Option<String> {
        if self.engine.is_some() || self.backend.is_some() || self.init_phase == InitPhase::Starting {
            return None;
        }
        let tasks = self.bg_progress.lock().ok()?;
        let mut why: Vec<String> = tasks
            .iter()
            .filter_map(|t| match &t.status {
                BgStatus::Failed(why) => Some(format!("{} failed: {why}", t.name)),
                _ => None,
            })
            .collect();
        if why.is_empty() && self.status.starts_with("engine ") {
            why.push(self.status.clone());
        }
        (!why.is_empty()).then(|| why.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Summary;

    fn app() -> App {
        App::new(None, "x.atom".into(), Summary::default(), None)
    }

    #[test]
    fn a_failed_command_keeps_its_whole_message_and_a_short_line_in_the_repl() {
        let mut app = app();
        app.asked = "atom.method.nmae".into();
        app.repl.record("atom.method.nmae", "running…".into(), true);
        app.pending = Some(Pending { entry_idx: Some(0), focus: false });
        app.settle(Outcome::Error("eval failed: not a member\natom.method.nmae\n           ^".into()));
        let failure = app.failure.as_ref().unwrap();
        assert_eq!(failure.what, "atom.method.nmae");
        assert_eq!(failure.message.lines().count(), 3);
        assert_eq!(app.repl.entries[0].status, "eval failed: not a member");
        assert_eq!(app.status, "eval failed: not a member");
        app.scroll_failure(-5);
        assert_eq!(app.failure.as_ref().unwrap().scroll, 0);
    }

    #[test]
    fn a_start_that_failed_is_told_apart_from_one_without_an_analysis_yet() {
        let mut app = app();
        assert_eq!(app.start_problem(), None);
        app.bg_progress.lock().unwrap().push(BgTaskInfo {
            name: "atom".into(),
            status: BgStatus::Failed("java was not found".into()),
        });
        assert_eq!(app.start_problem().as_deref(), Some("atom failed: java was not found"));
        app.init_phase = InitPhase::Starting;
        assert_eq!(app.start_problem(), None);
    }
}
