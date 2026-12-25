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
const MAX_REASON: usize = 500;
/// The most decisions that can be taken back.
const MAX_UNDO: usize = 100;

/// A decision that can be taken back: the finding, and what was decided about it before.
pub struct Undo {
    pub(super) id: String,
    pub(super) before: Option<Triage>,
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
}

/// The finding in a few words: where it is, which is what a short line keeps, and its title.
pub fn name_of(finding: &Finding) -> String {
    let file = finding.sink.file.rsplit(['/', '\\']).next().unwrap_or_default();
    let line = finding.sink.line.map(|l| format!(":{l}")).unwrap_or_default();
    one_line(&format!("{file}{line} {}", short_title(&finding.title)))
}

/// Keep a decision about `finding`, or take it back without one.
fn record(root: Option<&Path>, finding: &Finding, triage: Option<Triage>) -> Result<(), String> {
    let root = root.ok_or("the folder with the source code is not known")?;
    let root = root.real_path().map_err(|e| e.to_string())?;
    // Another run may have decided about something else in the meantime.
    let change = || {
        let mut decisions = Decisions::load(&root)?;
        match triage {
            Some(triage) => decisions.decide(finding, triage)?,
            None if decisions.clear(finding) => {}
            None => return Err("there is no decision of yours about this finding".into()),
        }
        decisions.save(&root)
    };
    // The status has one line, and the folder is known.
    change().map_err(|e: String| e.replace(&format!("{}{MAIN_SEPARATOR}", root.display()), ""))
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
                let reason: String = reason.trim().chars().take(MAX_REASON).collect();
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
        let (mut done, mut failed) = (0usize, None);
        for id in ids {
            let Some(finding) = self.findings.all.iter_mut().find(|f| f.id == *id) else { continue };
            if let Err(why) = record(self.findings.root.as_deref(), finding, Some(triage.clone())) {
                failed = Some(why);
                break;
            }
            let before = finding.triage.clone();
            finding.set_triage(Some(triage.clone()));
            self.findings.undo.push(Undo { id: id.clone(), before, together: done > 0 });
            done += 1;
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

    /// Take back the last decision of this session, or without one the decision about the chosen
    /// finding.
    pub fn undo_decision(&mut self) {
        let mut taken_back = 0;
        loop {
            let together = self.findings.undo.last().is_some_and(|u| u.together);
            let steps = self.findings.undo.len();
            self.undo_one();
            let undone = steps > self.findings.undo.len();
            taken_back += usize::from(undone);
            if !(together && undone) {
                break;
            }
        }
        if taken_back > 1 {
            self.status = format!("undone: {taken_back} findings");
        }
    }

    fn undo_one(&mut self) {
        let Some(last) = self.findings.undo.last() else {
            self.decide(None);
            return;
        };
        let (id, before) = (last.id.clone(), last.before.clone());
        let Some(at) = self.findings.all.iter().position(|f| f.id == id) else { return };
        // What a baseline file says is not a decision to write down.
        let own = before.clone().filter(|t| t.state != TriageState::Baseline);
        let cleared = own.is_none();
        let finding = &self.findings.all[at];
        if let Err(why) = record(self.findings.root.as_deref(), finding, own)
            && !(cleared && finding.triage.is_none())
        {
            self.status = one_line(&format!("not undone: {why}"));
            return;
        }
        self.findings.undo.pop();
        let finding = &mut self.findings.all[at];
        finding.set_triage(before);
        let words = finding.triage.as_ref().map_or("open again".into(), Triage::words);
        let name = name_of(finding);
        self.findings.arrange();
        self.findings.choose(&id);
        self.findings.set_pane(Pane::List);
        self.findings.sync();
        self.focus = Panel::Output;
        self.status = one_line(&format!("undone, {words}: {name}"));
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
        if let Err(why) = record(self.findings.root.as_deref(), finding, triage.clone()) {
            self.status = one_line(&format!("not recorded: {why}"));
            return;
        }
        let was_aside = set_aside(finding);
        let before = finding.triage.clone();
        finding.set_triage(triage);
        let aside = set_aside(finding);
        let name = name_of(finding);
        self.findings.undo.push(Undo { id: id.clone(), before, together: false });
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
