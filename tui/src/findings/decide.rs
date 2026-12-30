//! What a person decides about findings, and taking it back.

use super::text::short_title;
use super::{Findings, Pane, set_aside};
use crate::agent::explain::explain_with;
use crate::agent::finding::Finding;
use crate::agent::triage::{Decisions, POSTPONE_DAYS, Triage, TriageState};
use crate::app::{App, Panel};
use crate::shared::programs::RealPath;
use crate::views::one_line;
use std::path::{MAIN_SEPARATOR, Path};

/// The most characters of a reason.
pub(crate) const MAX_REASON: usize = 500;
/// The most decisions that can be taken back.
const MAX_UNDO: usize = 100;

/// A decision that can be taken back: the finding, and what was decided about it before.
pub struct Undo {
    pub(super) id: String,
    pub(super) before: Option<Triage>,
    /// The digest of the code that the decision was about.
    code: Option<String>,
    /// Decided in one step with the decision before it, so both are taken back together.
    together: bool,
}

/// One decision about several findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    Accept,
    /// With the reason.
    Dismiss(String),
    Postpone,
}

impl Findings {
    /// How many decisions of this session can be taken back.
    pub fn undo_steps(&self) -> usize {
        self.undo.len()
    }

    /// The finding of the decision that would be taken back next.
    pub fn last_decided(&self) -> Option<&str> {
        self.undo.last().map(|u| u.id.as_str())
    }
}

/// A reason as it is recorded.
pub(crate) fn cut_reason(reason: &str) -> String {
    reason.trim().chars().take(MAX_REASON).collect()
}

/// The finding in a few words: where it is, which is what a short line keeps, and its title.
pub fn name_of(finding: &Finding) -> String {
    let file = finding.sink.file.rsplit(['/', '\\']).next().unwrap_or_default();
    let line = finding.sink.line.map(|l| format!(":{l}")).unwrap_or_default();
    one_line(&format!("{file}{line} {}", short_title(&finding.title)))
}

/// Keep the decisions of `changes`, or take them back where there is none, and write the file
/// once. Returns how many of them were kept from the first on, and why the next one was not. An
/// error says that nothing was written. With `undoing`, taking back a decision that a finding does
/// not have anyway is no fault.
fn record(
    root: Option<&Path>,
    changes: &[(&Finding, Option<Triage>)],
    undoing: bool,
) -> Result<(usize, Option<String>), String> {
    let root = root.ok_or("the folder with the source code is not known")?;
    let root = root.real_path().map_err(|e| e.to_string())?;
    // The status has one line, and the folder is known.
    let short = |e: String| e.replace(&format!("{}{MAIN_SEPARATOR}", root.display()), "");
    // Another run may have decided about something else in the meantime.
    let mut decisions = Decisions::load(&root).map_err(short)?;
    let (mut kept, mut changed, mut why) = (0, false, None);
    for (finding, triage) in changes {
        match triage {
            Some(triage) => match decisions.decide(finding, triage.clone()) {
                Ok(()) => changed = true,
                Err(e) => why = Some(e),
            },
            None if decisions.clear(finding) => changed = true,
            None if undoing && finding.triage.is_none() => {}
            None => why = Some("there is no decision of yours about this finding".into()),
        }
        if why.is_some() {
            break;
        }
        kept += 1;
    }
    if changed {
        decisions.save(&root).map_err(short)?;
    }
    Ok((kept, why.map(short)))
}

/// [`record`] for one finding.
pub(crate) fn record_one(root: Option<&Path>, finding: &Finding, triage: Option<Triage>) -> Result<(), String> {
    record(root, &[(finding, triage)], false)?.1.map_or(Ok(()), Err)
}

impl App {
    /// Tell the chosen finding in words, or go back to its path and code.
    pub fn explain_finding(&mut self) {
        if self.findings.pane == Pane::Explained {
            self.findings.set_pane(Pane::List);
            self.findings.code_offset = 0;
            return;
        }
        if self.has_chosen() {
            self.tell();
            self.findings.set_pane(Pane::Explained);
            self.findings.code_offset = 0;
        }
    }

    fn tell(&mut self) {
        let root = self.findings.root.as_deref().map(|r| r.to_string_lossy().into_owned());
        let how = "a accepts it, x dismisses it and z postpones it.";
        let text = self.findings.selected().map(|f| explain_with(f, root.as_deref(), how));
        self.findings.explained = text.unwrap_or_default();
    }

    /// Whether there is a finding to act on. The status says so when there is none.
    fn has_chosen(&mut self) -> bool {
        let chosen = self.showing_findings() && self.selected_finding().is_some();
        if chosen {
            self.focus = Panel::Output;
        } else {
            self.status = "choose a finding first".into();
        }
        chosen
    }

    /// Say that the chosen finding is real. It stays in the list.
    pub fn accept_finding(&mut self) {
        self.decide(Some(Triage { state: TriageState::Accepted, reason: None, until: None }));
    }

    pub fn postpone_finding(&mut self) {
        let today = chrono::Local::now().date_naive();
        let until = today.checked_add_days(chrono::Days::new(POSTPONE_DAYS));
        self.decide(Some(Triage { state: TriageState::Postponed, reason: None, until }));
    }

    /// Decide the same about each of the findings `ids`. One undo takes all of it back.
    pub fn decide_findings(&mut self, ids: &[String], choice: Choice) {
        let triage = match choice {
            Choice::Accept => Triage { state: TriageState::Accepted, reason: None, until: None },
            Choice::Dismiss(reason) => {
                let reason = cut_reason(&reason);
                if reason.is_empty() {
                    self.status = "a reason is needed, so that others can follow the decision".into();
                    return;
                }
                Triage { state: TriageState::Dismissed, reason: Some(reason), until: None }
            }
            Choice::Postpone => {
                let today = chrono::Local::now().date_naive();
                let until = today.checked_add_days(chrono::Days::new(POSTPONE_DAYS));
                Triage { state: TriageState::Postponed, reason: None, until }
            }
        };
        let words = triage.words();
        let at = self.findings.list.selected;
        let chosen = self.findings.selected().map(|f| f.id.clone());
        let found: Vec<usize> = ids.iter().filter_map(|id| self.findings.all.iter().position(|f| f.id == *id)).collect();
        let changes: Vec<_> = found.iter().map(|&i| (&self.findings.all[i], Some(triage.clone()))).collect();
        let (done, failed) = match record(self.findings.root.as_deref(), &changes, false) {
            Ok(said) => said,
            Err(why) => (0, Some(why)),
        };
        for (number, &i) in found.iter().take(done).enumerate() {
            let finding = &mut self.findings.all[i];
            let before = finding.triage.clone();
            finding.set_triage(Some(triage.clone()));
            let code = finding.code_digest.clone();
            self.findings.undo.push(Undo { id: finding.id.clone(), before, code, together: number > 0 });
        }
        let over = self.findings.undo.len().saturating_sub(MAX_UNDO.max(done));
        self.findings.undo.drain(..over);
        if done > 0 {
            self.findings.arrange();
            let aside = chosen.as_ref().is_some_and(|id| {
                self.findings.all.iter().any(|f| f.id == *id && set_aside(f))
            });
            if aside {
                // The next open finding is where the chosen one was.
                let open = self.findings.visible_open();
                self.findings.list.selected = at.min(open.saturating_sub(1));
                self.findings.landed();
            }
            self.findings.code_offset = 0;
            self.findings.sync();
        }
        self.status = one_line(&match failed {
            Some(why) => format!("{done} of {} recorded: {why}", ids.len()),
            None => format!("{words}: {done} finding(s); u undoes"),
        });
    }

    /// Give findings back the decisions that they had before, or none, by their ids. The steps of
    /// `u` about them are over. Returns how many were changed.
    pub(crate) fn put_decisions(&mut self, wanted: &[(String, Option<Triage>)]) -> Result<usize, String> {
        let at = |id: &String| self.findings.all.iter().position(|f| f.id == *id);
        let found: Vec<_> = wanted.iter().filter_map(|(id, before)| Some((at(id)?, before.clone()))).collect();
        let changes: Vec<_> = found
            .iter()
            .map(|(at, before)| (&self.findings.all[*at], before.clone().filter(|t| t.state != TriageState::Baseline)))
            .collect();
        let (done, failed) = record(self.findings.root.as_deref(), &changes, false)?;
        for (at, before) in found.into_iter().take(done) {
            let finding = &mut self.findings.all[at];
            finding.set_triage(before);
            let undo = &mut self.findings.undo;
            if let Some(step) = undo.iter().rposition(|u| u.id == finding.id) {
                let first = !undo.remove(step).together;
                // What was decided with it has no step before it any more.
                if let Some(next) = undo.get_mut(step).filter(|_| first) {
                    next.together = false;
                }
            }
        }
        if done > 0 {
            self.findings.arrange();
            self.findings.sync();
        }
        failed.map_or(Ok(done), Err)
    }

    /// Take back the last decision of this session, with those that were made in one step with it,
    /// or without one the decision about the chosen finding.
    pub fn undo_decision(&mut self) {
        if self.findings.undo.is_empty() {
            self.decide(None);
            return;
        }
        let gone = self.findings.last_decided().is_some_and(|id| !self.findings.all.iter().any(|f| f.id == id));
        if gone {
            self.status = "not undone: the finding is not in the new analysis".into();
            return;
        }
        // The last one comes first.
        let mut step = Vec::new();
        for last in self.findings.undo.iter().rev() {
            let Some(at) = self.findings.all.iter().position(|f| f.id == last.id) else { break };
            // What was decided before is not said again about code that has changed since.
            let same = self.findings.all[at].code_digest == last.code;
            step.push((at, last.before.clone().filter(|_| same)));
            if !last.together {
                break;
            }
        }
        let changes: Vec<_> = step
            .iter()
            // What a baseline file says is not a decision to write down.
            .map(|(at, before)| (&self.findings.all[*at], before.clone().filter(|t| t.state != TriageState::Baseline)))
            .collect();
        let (undone, failed) = match record(self.findings.root.as_deref(), &changes, true) {
            Ok(said) => said,
            Err(why) => (0, Some(why)),
        };
        let mut last = None;
        for (at, before) in step.into_iter().take(undone) {
            self.findings.undo.pop();
            self.findings.all[at].set_triage(before);
            last = Some(at);
        }
        let Some(at) = last else {
            if let Some(why) = failed {
                self.status = one_line(&format!("not undone: {why}"));
            }
            return;
        };
        let finding = &self.findings.all[at];
        let words = finding.triage.as_ref().map_or("open again".into(), Triage::words);
        let (id, name) = (finding.id.clone(), name_of(finding));
        self.findings.arrange();
        self.findings.choose(&id);
        self.findings.set_pane(Pane::List);
        self.findings.sync();
        self.focus = Panel::Output;
        self.status = one_line(&match failed {
            Some(why) => format!("{undone} undone, then: {why}"),
            None if undone > 1 => format!("undone: {undone} findings"),
            None => format!("undone, {words}: {name}"),
        });
    }

    /// Ask why the chosen finding is dismissed.
    pub fn ask_reason(&mut self) {
        if self.has_chosen() {
            self.findings.asking = Some(String::new());
        }
    }

    pub fn type_reason(&mut self, c: char) {
        if let Some(reason) = &mut self.findings.asking
            && reason.chars().count() < MAX_REASON
        {
            reason.push(c);
        }
    }

    /// Dismiss the chosen finding for the reason that was typed.
    pub fn dismiss_finding(&mut self) {
        let reason = self.findings.asking.as_deref().unwrap_or_default().trim().to_string();
        if reason.is_empty() {
            self.status = "a reason is needed, so that others can follow the decision".into();
            return;
        }
        self.findings.asking = None;
        self.decide(Some(Triage { state: TriageState::Dismissed, reason: Some(reason), until: None }));
    }

    fn decide(&mut self, triage: Option<Triage>) {
        if !self.has_chosen() {
            return;
        }
        let at = self.findings.list.selected;
        let Some(&index) = self.findings.visible.get(at) else { return };
        let finding = &mut self.findings.all[index];
        let id = finding.id.clone();
        let words = triage.as_ref().map_or("open again".into(), Triage::words);
        if let Err(why) = record_one(self.findings.root.as_deref(), finding, triage.clone()) {
            self.status = one_line(&format!("not recorded: {why}"));
            return;
        }
        let was_aside = set_aside(finding);
        let before = finding.triage.clone();
        finding.set_triage(triage);
        let aside = set_aside(finding);
        let name = name_of(finding);
        let code = finding.code_digest.clone();
        self.findings.undo.push(Undo { id: id.clone(), before, code, together: false });
        if self.findings.undo.len() > MAX_UNDO {
            self.findings.undo.remove(0);
        }
        self.findings.arrange();
        if aside && !was_aside {
            // The next open finding is where this one was.
            let open = self.findings.visible_open();
            self.findings.list.selected = at.min(open.saturating_sub(1));
            self.findings.landed();
        } else {
            self.findings.choose(&id);
        }
        if self.findings.pane == Pane::Explained && !aside {
            self.tell();
        } else {
            self.findings.set_pane(Pane::List);
        }
        self.findings.code_offset = 0;
        self.findings.sync();
        self.status = one_line(&format!("{words} (u undoes): {name}"));
    }

    /// The finding that is chosen in the findings view, for what acts on one.
    pub fn selected_finding(&self) -> Option<&Finding> {
        self.findings.selected()
    }
}
