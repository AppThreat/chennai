//! A round of triage: the undecided findings of the list, one at a time. A round records what was
//! decided and skipped in it, so that it can say how far it is and go back a step. The decisions
//! themselves are made and written as everywhere else.

use super::{Pane, found_by_audit, set_aside};
use crate::agent::explain::{Kind, Line, explanation, whose};
use crate::agent::finding::Finding;
use crate::agent::triage::TriageState;
use crate::app::{App, Panel};
use crate::views::one_line;

/// What was done with a finding of the round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Did {
    Accepted,
    Dismissed,
    Postponed,
    Skipped,
}

/// How many findings were handled in each way.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub accepted: usize,
    pub dismissed: usize,
    pub postponed: usize,
    pub skipped: usize,
}

impl Counts {
    pub fn decided(&self) -> usize {
        self.accepted + self.dismissed + self.postponed
    }

    /// The counts as one line, such as "2 accepted · 0 dismissed · 0 postponed · 1 skipped".
    pub fn words(&self) -> String {
        format!(
            "{} accepted \u{b7} {} dismissed \u{b7} {} postponed \u{b7} {} skipped",
            self.accepted, self.dismissed, self.postponed, self.skipped
        )
    }
}

struct Step {
    at: usize,
    id: String,
    did: Did,
}

/// Where the list was when the round began.
struct Place {
    id: Option<String>,
    selected: usize,
    top: usize,
    pane: Pane,
}

pub struct Round {
    /// The ids of the findings that were undecided when the round began, in the order of the list,
    /// starting with the chosen one.
    queue: Vec<String>,
    at: usize,
    steps: Vec<Step>,
    /// The end of the round is shown: what was done in it.
    summary: bool,
    start: Place,
    /// Why the finding is one and how such a weakness is fixed.
    pub words: Vec<Line>,
    /// The first line of `words` that is shown.
    pub scroll: usize,
    /// Whether `words` takes the room of the path and the code too.
    pub full: bool,
}

impl Round {
    /// The number of the finding that is shown, from 1, and how many the round has.
    pub fn position(&self) -> (usize, usize) {
        ((self.at + 1).min(self.queue.len()), self.queue.len())
    }

    /// How many findings of the round were decided or skipped.
    pub fn handled(&self) -> usize {
        self.at.min(self.queue.len())
    }

    pub fn counts(&self) -> Counts {
        let mut counts = Counts::default();
        for step in &self.steps {
            match step.did {
                Did::Accepted => counts.accepted += 1,
                Did::Dismissed => counts.dismissed += 1,
                Did::Postponed => counts.postponed += 1,
                Did::Skipped => counts.skipped += 1,
            }
        }
        counts
    }

    pub fn at_end(&self) -> bool {
        self.summary
    }

    /// How many findings of the round are still undecided.
    pub fn undecided(&self) -> usize {
        self.queue.len().saturating_sub(self.counts().decided())
    }

    /// The id of the finding that the round is at. None at the end of the round.
    pub fn current(&self) -> Option<&str> {
        self.queue.get(self.at).filter(|_| !self.summary).map(String::as_str)
    }

    /// What the end of the round says first.
    pub fn headline(&self) -> String {
        let (handled, of) = (self.handled(), self.position().1);
        let mut headline = match handled == of {
            true => format!("All {of} findings of this round are done"),
            false => format!("Left after {handled} of {of} findings"),
        };
        match self.undecided() {
            0 => {}
            1 => headline.push_str(". 1 is still undecided."),
            n => headline.push_str(&format!(". {n} are still undecided.")),
        }
        headline
    }
}

/// What is said of a finding beside its place: the CWE and how far it is proven.
pub fn about_words(finding: &Finding) -> String {
    let mut about: Vec<String> = finding.cwe.iter().map(|c| one_line(c).to_string()).collect();
    if found_by_audit(finding) {
        about.push("found by an audit".into());
    } else if !finding.asserted {
        about.push("uncertain".into());
    } else if super::has_path(finding) {
        about.push("path found, not reviewed".into());
    }
    about.join(" \u{b7} ")
}

/// The part of the explanation that the path and the code do not show: why the call is dangerous,
/// how it is usually fixed and what is known.
fn words_of(finding: &Finding, root: Option<&str>) -> Vec<Line> {
    let all = explanation(finding, root, "");
    let from = all.iter().position(|l| l.kind == Kind::Heading && l.text == "Why it is dangerous").unwrap_or(0);
    let mut lines: Vec<Line> =
        all.into_iter().skip(from).filter(|l| !l.text.starts_with("Then record it:")).collect();
    if let Some(tag) = finding.source.tag.as_deref().filter(|_| super::has_path(finding)) {
        let text = whose(tag).to_string();
        let line = Line { kind: Kind::Text, indent: 2, text };
        lines.insert(lines.len().min(1), line);
    }
    while lines.last().is_some_and(|l| l.kind == Kind::Blank) {
        lines.pop();
    }
    lines
}

impl App {
    /// Whether a round of triage is on the screen.
    pub fn in_triage(&self) -> bool {
        self.round.is_some() && self.showing_findings()
    }

    /// Go through the undecided findings of the list one at a time.
    pub fn start_triage(&mut self) {
        if self.chat_in_front() {
            self.status = "the agent is still running; press Esc to stop it".into();
            return;
        }
        self.failure = None;
        self.show_findings();
        self.focus = Panel::Output;
        if self.round.is_some() {
            return;
        }
        let findings = &self.findings;
        let undecided = |i: &&usize| findings.all[**i].triage.is_none();
        let mut queue: Vec<String> =
            findings.visible.iter().filter(undecided).map(|i| findings.all[*i].id.clone()).collect();
        if queue.is_empty() {
            self.status = match (findings.all.is_empty(), findings.filter.is_empty()) {
                (true, _) => "there is no finding to triage".into(),
                (false, true) => "every listed finding is decided".into(),
                (false, false) => "no undecided finding matches the search (Esc: all)".into(),
            };
            return;
        }
        let chosen = findings.selected().map(|f| f.id.clone());
        let first = chosen.as_ref().and_then(|id| queue.iter().position(|q| q == id)).unwrap_or(0);
        queue.rotate_left(first);
        let start = Place { id: chosen, selected: findings.list.selected, top: findings.list_top, pane: findings.pane };
        self.findings.filtering = false;
        self.findings.asking = None;
        let round = Round { queue, at: 0, steps: Vec::new(), summary: false, start, words: Vec::new(), scroll: 0, full: false };
        self.round = Some(Box::new(round));
        self.show_of_round();
        self.status = "triage: decide, or s to skip; Esc leaves".into();
    }

    /// Choose the finding that the round is at, or show the end of the round.
    fn show_of_round(&mut self) {
        let Some(round) = &mut self.round else { return };
        // A finding can be gone when the code was analyzed again.
        let all = &self.findings.all;
        while round.queue.get(round.at).is_some_and(|id| !all.iter().any(|f| f.id == *id)) {
            round.queue.remove(round.at);
        }
        let Some(id) = round.queue.get(round.at).cloned() else {
            round.summary = true;
            return;
        };
        round.summary = false;
        round.scroll = 0;
        self.findings.set_pane(Pane::List);
        self.findings.pick(&id);
        self.findings.code_offset = 0;
        self.findings.code_column = 0;
        let root = self.findings.root().map(|r| r.to_string_lossy().into_owned());
        let words = self.findings.selected().map(|f| words_of(f, root.as_deref())).unwrap_or_default();
        if let Some(round) = &mut self.round {
            round.words = words;
        }
    }

    /// Bring the round in line with findings that were replaced, such as by a new analysis. What
    /// is said is about the code as it is now, and a finding that is gone is passed over.
    pub(super) fn refresh_round(&mut self) {
        let Some(id) = self.round.as_ref().and_then(|r| r.current()) else { return };
        let Some(finding) = self.findings.all.iter().find(|f| f.id == id) else {
            return self.show_of_round();
        };
        let root = self.findings.root().map(|r| r.to_string_lossy().into_owned());
        let words = words_of(finding, root.as_deref());
        if let Some(round) = &mut self.round {
            round.words = words;
        }
    }

    /// Choose the finding of the round again, for an interface in which another one can be
    /// chosen while a round goes on.
    pub fn triage_return(&mut self) {
        let Some(id) = self.round.as_ref().and_then(|r| r.current()) else { return };
        if self.findings.selected().is_none_or(|f| f.id != id) {
            self.show_of_round();
        }
    }

    /// The finding of the round, when it is the chosen one.
    fn of_round(&self) -> Option<&Finding> {
        let round = self.round.as_ref().filter(|r| !r.summary)?;
        let id = round.queue.get(round.at)?;
        self.findings.selected().filter(|f| f.id == *id)
    }

    fn advance(&mut self, id: String, did: Did) {
        let Some(round) = &mut self.round else { return };
        round.steps.push(Step { at: round.at, id, did });
        round.at += 1;
        self.show_of_round();
    }

    /// Go on when `id` now has the decision of `state`.
    fn decided(&mut self, id: String, state: TriageState, did: Did) {
        let taken = self.findings.all.iter().any(|f| f.id == id && f.triage.as_ref().is_some_and(|t| t.state == state));
        if taken {
            let said = std::mem::take(&mut self.status);
            self.advance(id, did);
            self.status = said;
        }
    }

    pub fn triage_accept(&mut self) {
        let Some(id) = self.of_round().map(|f| f.id.clone()) else { return };
        self.accept_finding();
        self.decided(id, TriageState::Accepted, Did::Accepted);
    }

    pub fn triage_postpone(&mut self) {
        let Some(id) = self.of_round().map(|f| f.id.clone()) else { return };
        self.postpone_finding();
        self.decided(id, TriageState::Postponed, Did::Postponed);
    }

    /// Dismiss the finding of the round for the reason that was typed.
    pub fn triage_dismiss(&mut self) {
        let Some(id) = self.of_round().map(|f| f.id.clone()) else { return };
        self.dismiss_finding();
        self.decided(id, TriageState::Dismissed, Did::Dismissed);
    }

    pub fn triage_skip(&mut self) {
        if let Some(id) = self.of_round().map(|f| f.id.clone()) {
            self.advance(id, Did::Skipped);
        }
    }

    /// Take back the last step of this round and go to its finding.
    pub fn triage_undo(&mut self) {
        let Some(step) = self.round.as_ref().and_then(|r| r.steps.last()) else {
            self.status = "nothing to undo in this round".into();
            return;
        };
        let (at, id, did) = (step.at, step.id.clone(), step.did);
        if did != Did::Skipped {
            if self.findings.last_decided() != Some(id.as_str()) {
                self.status = "another decision was made since; leave triage and use u in the list".into();
                return;
            }
            let steps = self.findings.undo_steps();
            self.undo_decision();
            // Nothing was taken back, and the status says why.
            if self.findings.undo_steps() == steps {
                return;
            }
        }
        let said = std::mem::take(&mut self.status);
        if let Some(round) = &mut self.round {
            round.steps.pop();
            round.at = at;
        }
        self.show_of_round();
        self.status = if did == Did::Skipped { "back to the skipped finding".into() } else { said };
    }

    /// Esc: the end of the round when something was done in it, else back to the list.
    pub fn triage_leave(&mut self) {
        match &mut self.round {
            Some(round) if !round.summary && !round.steps.is_empty() => round.summary = true,
            _ => self.end_triage(),
        }
    }

    /// Leave the round and put the list back where it was.
    pub fn end_triage(&mut self) {
        let Some(round) = self.round.take() else { return };
        let counts = round.counts();
        self.findings.asking = None;
        let start = round.start;
        let still = start.id.as_ref().filter(|id| self.findings.all.iter().any(|f| f.id == **id && !set_aside(f)));
        match still {
            Some(id) => self.findings.pick(id),
            None => {
                let last = self.findings.visible_open().saturating_sub(1);
                self.findings.list.selected = start.selected.min(last);
                self.findings.landed();
            }
        }
        self.findings.set_pane(start.pane);
        self.findings.list_top = start.top;
        self.findings.code_offset = 0;
        self.findings.sync();
        self.status = match round.steps.is_empty() {
            true => "triage left".into(),
            false => format!("triage: {}", counts.words()),
        };
    }

    /// Scroll what is said about the finding of the round.
    pub fn scroll_triage(&mut self, by: isize) {
        if let Some(round) = &mut self.round {
            round.scroll = round.scroll.saturating_add_signed(by);
        }
    }

    pub fn toggle_triage_words(&mut self) {
        if let Some(round) = &mut self.round {
            round.full = !round.full;
            round.scroll = 0;
        }
    }
}

#[cfg(test)]
mod tests;
