//! What is said about the state of an interface outside of it: the title of the window, the short
//! text of tmux, and the progress bar.

use crate::agent::finding::Severity;
use crate::findings::severity_name;
use crate::hub::workflow::Status;
use crate::hub::{Hub, State, Workflow};
use crate::views::one_line;
use std::collections::BTreeSet;

/// The progress bar.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Shown {
    #[default]
    Nothing,
    /// Work runs, and how far it is is not known.
    Busy,
    At(u8),
    Failed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Said {
    pub title: String,
    /// Such as `shop 2 high, scan 40%`.
    pub short: String,
    pub progress: Shown,
}

/// The work of a session that has a progress bar, and the word for it.
fn work(working: Option<&str>) -> Option<&'static str> {
    Some(match working? {
        "opening" | "opening the analysis" => "opening",
        "making the analysis" => "analysis",
        "scanning" => "scan",
        "checking the analysis" => "checking",
        "looking at the rest of the project" => "looking",
        // The agent and a query are not work of this kind.
        _ => return None,
    })
}

/// The longest text that a title or a status holds.
const LONGEST: usize = 80;

fn short(text: String) -> String {
    let text = one_line(&text);
    match text.chars().count() <= LONGEST {
        true => text,
        false => text.chars().take(LONGEST - 1).chain(['\u{2026}']).collect(),
    }
}

/// Sees what fails, which is shown until the user does something.
#[derive(Default)]
pub struct Watch {
    /// The workflows and sessions that had failed when they were looked at last.
    failed: BTreeSet<(bool, u32)>,
    /// What failed since the user did something.
    news: Option<&'static str>,
}

impl Watch {
    /// The user did something, so what failed has been seen.
    pub fn seen(&mut self) -> bool {
        self.news.take().is_some()
    }

    pub fn look(&mut self, hub: &Hub) -> Said {
        let running = |w: &&Workflow| matches!(w.status, Status::Running | Status::Stopping);
        let mut failed = BTreeSet::new();
        for w in hub.workflows().iter().filter(|w| w.status == Status::Failed) {
            failed.insert((true, w.number));
            if !self.failed.contains(&(true, w.number)) {
                self.news = Some(w.kind.name());
            }
        }
        for session in hub.sessions() {
            if matches!(session.state, State::Failed(_)) || session.row().state.starts_with("failed") {
                failed.insert((false, session.id));
                if !self.failed.contains(&(false, session.id)) {
                    self.news = Some("analysis");
                }
            }
        }
        self.failed = failed;

        let current = hub.current();
        let project = current.map(|s| s.name().to_string()).unwrap_or_default();
        // Everything that runs: the project, the word and how far it is.
        let mut runs: Vec<(u32, String, &str, Option<u8>)> = hub
            .workflows()
            .iter()
            .filter(running)
            .map(|w| (w.session, w.project.clone(), w.kind.name(), w.record.percent))
            .collect();
        for session in hub.sessions() {
            if let Some(word) = work(session.working()) {
                runs.push((session.id, session.name().to_string(), word, None));
            }
        }
        let progress = match (self.news, runs.as_slice()) {
            (Some(_), _) => Shown::Failed,
            (None, []) => Shown::Nothing,
            (None, [(.., Some(percent))]) => Shown::At(*percent),
            (None, _) => Shown::Busy,
        };
        // What runs for the project that is looked at comes before what runs for another one.
        let here = current.map(|s| s.id);
        let first = runs.iter().find(|r| Some(r.0) == here).or_else(|| runs.first());
        let words = |word: &str, percent: Option<u8>| match percent {
            Some(percent) => format!("{word} {percent}%"),
            None => word.to_string(),
        };
        let doing = match (self.news, first) {
            (Some(what), _) => Some(format!("{what} failed")),
            (None, Some((session, _, word, percent))) if Some(*session) == here => Some(words(word, *percent)),
            (None, Some((_, name, word, percent))) => Some(format!("{name}: {}", words(word, *percent))),
            (None, None) => None,
        };

        let findings = current.and_then(|s| s.driver()).map(|d| &d.app.findings);
        let open = findings.map_or(0, |f| f.open_count());
        // The findings of the highest severity that there is.
        let worst = findings.and_then(|f| {
            let levels = [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info];
            levels.into_iter().find_map(|level| {
                let counted = f.all.iter().filter(|f| !crate::findings::set_aside(f) && f.severity == level).count();
                (counted > 0).then(|| format!("{counted} {}", severity_name(&level).to_ascii_lowercase()))
            })
        });
        let found = match open {
            0 => None,
            1 => Some("1 finding".to_string()),
            n => Some(format!("{n} findings")),
        };
        let title = match doing.clone().or(found) {
            Some(what) => format!("chennai: {project}, {what}"),
            None => format!("chennai: {project}"),
        };
        let mut text = project;
        if let Some(worst) = worst {
            text = format!("{text} {worst}");
        }
        if let Some(doing) = doing {
            text = format!("{text}, {doing}");
        }
        Said { title: short(title), short: short(text), progress }
    }
}

#[cfg(test)]
mod tests;
