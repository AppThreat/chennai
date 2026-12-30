//! Working on several flows at once: dismissing them, taking that back, and asking the agent about
//! them as one task.
//!
//! An interface keeps the flows and its [`Work`] with them. The decisions and the undo are here.

use super::*;
use crate::agent::finding::Finding;
use crate::agent::triage::{Triage, TriageState};
use crate::findings::Choice;
use crate::flows::ask::{self, Question};
use crate::flows::decide::{self, Asked, Kept, Plan, Work};
use crate::model::FlowSet;
use crate::reviews::counted;
use crate::views::one_line;
use std::collections::BTreeSet;
use std::path::PathBuf;

/// The most steps that can be taken back.
const MAX_UNDO: usize = 100;

/// A decision about flows that can be taken back.
struct Undo {
    /// The decisions that the flows had of their own before.
    own: Kept,
    findings: Vec<Changed>,
}

/// A finding whose decision was changed with its flow.
struct Changed {
    id: String,
    before: Option<Triage>,
    now: Option<Triage>,
    /// The digest of the code that the decision was about.
    code: Option<String>,
}

/// The flows of the terminal interface and what was decided in this session.
#[derive(Default)]
pub struct FlowWork {
    pub work: Work,
    /// The question why the flows are dismissed, while it is open.
    pub asking: Option<Asked>,
    undo: Vec<Undo>,
}

fn finding<'a>(app: &'a App, id: &str) -> Option<&'a Finding> {
    app.findings.all.iter().find(|f| f.id == id)
}

/// `2 flows`, with the findings that were decided with them.
fn what(flows: usize, findings: usize) -> String {
    match findings {
        0 => counted(flows, "flow"),
        _ => format!("{} and {}", counted(flows, "flow"), counted(findings, "finding")),
    }
}

impl App {
    fn flow_root(&self) -> Option<PathBuf> {
        self.findings.root().map(PathBuf::from).or_else(|| self.source_root.as_ref().map(PathBuf::from))
    }

    /// Look again which flows of `set` are set aside, when the findings or the decisions are others
    /// than before. Returns whether that was done.
    pub fn refresh_flows(&self, set: &FlowSet, work: &mut Work) -> bool {
        let root = self.flow_root();
        let now = Some((self.findings.revision(), root.is_some()));
        if work.made_from == now && work.marks.len() == set.flows.len() {
            return false;
        }
        let before = std::mem::replace(&mut work.marks, decide::marks_of(set, &self.findings.all, root.as_deref()));
        work.made_from = now;
        before != work.marks
    }

    /// Ask why the flows at `chosen` are dismissed. Says why it is not asked.
    pub fn ask_about_flows(&self, set: &FlowSet, work: &Work, listed: &[usize], chosen: Vec<usize>) -> Result<Asked, String> {
        Asked::new(set, work, &self.findings.all, listed, chosen)
    }

    /// Dismiss the flows that were asked about, with the findings that they belong to. One undo
    /// takes all of it back. Returns whether something was dismissed.
    pub fn dismiss_flows(&mut self, set: &FlowSet, plan: &Plan, reason: &str) -> bool {
        let reason = crate::findings::cut_reason(reason);
        if reason.is_empty() {
            self.status = "a reason is needed, so that others can follow the decision".into();
            return false;
        }
        let Some(root) = self.flow_root() else {
            self.status = "not recorded: the folder with the source code is not known".into();
            return false;
        };
        let triage = Triage { state: TriageState::Dismissed, reason: Some(reason.clone()), until: None };
        let wanted = decide::decisions_of(&root, set, plan, &triage);
        let own = match decide::put(&root, &wanted) {
            Ok(before) => before,
            Err(why) => {
                self.status = one_line(&format!("not recorded: {why}"));
                return false;
            }
        };
        let had: Vec<_> = plan.findings.iter().filter_map(|id| Some((id, finding(self, id)?.triage.clone()))).collect();
        let mut said = None;
        if !plan.findings.is_empty() {
            self.decide_findings(&plan.findings, Choice::Dismiss(reason));
            said = Some(std::mem::take(&mut self.status));
        }
        let done = |(id, before): (&String, Option<Triage>)| {
            let now = finding(self, id)?;
            (now.triage.as_ref() == Some(&triage))
                .then(|| Changed { id: id.clone(), before, now: now.triage.clone(), code: now.code_digest.clone() })
        };
        let findings: Vec<Changed> = had.into_iter().filter_map(done).collect();
        let (count, all) = (findings.len(), findings.len() == plan.findings.len());
        if own.is_empty() && findings.is_empty() {
            self.status = said.unwrap_or_default();
            return false;
        }
        self.keep_undo(Undo { own, findings });
        self.status = one_line(&match said.filter(|_| !all) {
            Some(why) => format!("not all was dismissed: {why}"),
            None => format!("dismissed: {}; u undoes", what(plan.flows.len(), count)),
        });
        true
    }

    /// Whether a decision about flows of this session can be taken back.
    pub fn can_undo_flows(&self) -> bool {
        !self.flow_work.undo.is_empty()
    }

    fn keep_undo(&mut self, undo: Undo) {
        let kept = &mut self.flow_work.undo;
        kept.push(undo);
        let over = kept.len().saturating_sub(MAX_UNDO);
        kept.drain(..over);
        self.findings.touch();
    }

    /// Open those of the flows at `chosen` again that are set aside, with the findings that they
    /// belong to, or take back the last decision about flows when there are none.
    pub fn restore_flows(&mut self, set: &FlowSet, work: &Work, chosen: &[usize]) -> bool {
        let aside: Vec<usize> = chosen.iter().copied().filter(|&i| work.aside(i).is_some()).collect();
        if aside.is_empty() {
            return self.undo_flows();
        }
        let Some(root) = self.flow_root() else { return false };
        let mut ids: Vec<&String> = aside.iter().flat_map(|&i| &work.marks[i].findings).collect();
        ids.sort();
        ids.dedup();
        let mut findings: Vec<Changed> = ids
            .into_iter()
            .filter_map(|id| finding(self, id))
            .map(|f| Changed { id: f.id.clone(), before: f.triage.clone(), now: None, code: f.code_digest.clone() })
            .collect();
        let wanted: Vec<_> = findings.iter().map(|f| (f.id.clone(), None)).collect();
        let keys: Kept = decide::keys_of(set, &work.marks, &aside).into_iter().map(|key| (key, None)).collect();
        let (mut own, mut failed) = (Kept::new(), None);
        match decide::put(&root, &keys) {
            Ok(before) => own = before,
            Err(why) => failed = Some(why),
        }
        if failed.is_none() && !wanted.is_empty() {
            failed = self.put_decisions(&wanted).err();
        }
        let open: Vec<bool> = findings.iter().map(|f| finding(self, &f.id).is_some_and(|f| f.triage.is_none())).collect();
        let mut open = open.into_iter();
        findings.retain(|_| open.next() == Some(true));
        let count = findings.len();
        let changed = !own.is_empty() || count > 0;
        if changed {
            self.keep_undo(Undo { own, findings });
        }
        self.status = one_line(&match failed {
            Some(why) if changed => format!("not all is open again: {why}"),
            Some(why) => format!("not open again: {why}"),
            None => format!("open again: {}; u undoes", what(aside.len(), count)),
        });
        changed
    }

    /// Take back the last decision about flows. A finding that was decided about since then keeps
    /// the later decision.
    pub fn undo_flows(&mut self) -> bool {
        while let Some(step) = self.flow_work.undo.pop() {
            let same = |f: &&Changed| {
                finding(self, &f.id).is_some_and(|now| now.triage == f.now && now.code_digest == f.code)
            };
            let wanted: Vec<_> = step.findings.iter().filter(same).map(|f| (f.id.clone(), f.before.clone())).collect();
            if step.own.is_empty() && wanted.is_empty() {
                continue;
            }
            let Some(root) = self.flow_root() else { return false };
            if let Err(why) = decide::put(&root, &step.own) {
                self.status = one_line(&format!("not undone: {why}"));
                self.flow_work.undo.push(step);
                return false;
            }
            let failed = if wanted.is_empty() { None } else { self.put_decisions(&wanted).err() };
            self.findings.touch();
            let left = step.findings.len() - wanted.len();
            self.status = one_line(&match failed {
                Some(why) => format!("not all is undone: {why}"),
                None if left > 0 => format!("undone, but {} decided about since then", match left {
                    1 => "1 finding was".to_string(),
                    _ => format!("{left} findings were"),
                }),
                None => "undone: the last decision about flows".into(),
            });
            return true;
        }
        self.status = "no decision about flows was made in this session; choose one that is set aside to open it again".into();
        false
    }

    /// Give the agent some flows as one task. Returns whether it took them.
    pub fn investigate_flows(&mut self, question: &Question) -> bool {
        if self.chat.active {
            self.status = "the agent is still running; stop it first".into();
            return false;
        }
        if !self.agent_enabled {
            return false;
        }
        self.question_as(&question.shown, &question.full);
        true
    }
}

/// What the keys of the terminal interface do with the flows that are shown.
impl App {
    /// Begin with another set of flows, or come back to one with the flows that were ticked.
    pub(super) fn new_flow_work(&mut self, ticked: BTreeSet<usize>, show_aside: bool) {
        self.flow_work.asking = None;
        self.flow_work.work = Work { ticked, show_aside, ..Default::default() };
        self.with_flows(|app, set, work| app.refresh_flows(set, work));
    }

    fn with_flows<T>(&mut self, act: impl FnOnce(&mut App, &FlowSet, &mut Work) -> T) -> Option<T> {
        let set = self.flows.take()?;
        let mut work = std::mem::take(&mut self.flow_work.work);
        let out = act(self, &set, &mut work);
        self.flows = Some(set);
        self.flow_work.work = work;
        Some(out)
    }

    /// List the flows again when findings or decisions have changed. The chosen flow stays chosen
    /// while it is listed. Returns whether something changed.
    pub(crate) fn follow_flow_decisions(&mut self) -> bool {
        let changed = self.with_flows(|app, set, work| app.refresh_flows(set, work)).unwrap_or(false);
        if changed {
            self.list_flows_again();
        }
        changed
    }

    fn list_flows_again(&mut self) {
        let chosen = self.flow_at();
        self.recompute_flow_visible();
        if let Some(row) = self.flow_visible.iter().position(|i| Some(*i) == chosen) {
            self.flow_state.select(row, self.flow_visible.len());
        }
        self.follow_flow();
    }

    /// Tick the chosen flow, or take its tick away, and go to the next one.
    pub fn tick_flow(&mut self) {
        if let Some(at) = self.flow_at() {
            self.flow_work.work.tick(at);
            self.flow_state.down(self.flow_visible.len());
        }
    }

    pub fn tick_all_flows(&mut self) {
        self.flow_work.work.tick_all(&self.flow_visible);
        self.status = match self.flow_work.work.ticked_words(&self.flow_visible) {
            Some(words) => words,
            None => "no flow is ticked".into(),
        };
    }

    /// List the flows that are set aside too, or leave them out again.
    pub fn toggle_aside_flows(&mut self) {
        let work = &mut self.flow_work.work;
        let count = work.count_aside();
        if count == 0 && !work.show_aside {
            self.status = "no flow is set aside".into();
            return;
        }
        work.show_aside = !work.show_aside;
        let how = if work.show_aside { "listed" } else { "hidden" };
        self.status = format!("{} set aside, {how}", counted(count, "flow"));
        self.list_flows_again();
    }

    /// Ask why the ticked flows, or the chosen one, are dismissed.
    pub fn ask_flow_reason(&mut self) {
        let chosen = self.flow_work.work.subjects(self.flow_at());
        let listed = self.flow_visible.clone();
        match self.with_flows(|app, set, work| app.ask_about_flows(set, work, &listed, chosen)) {
            Some(Ok(asked)) => self.flow_work.asking = Some(asked),
            Some(Err(why)) => self.status = why,
            None => {}
        }
    }

    pub fn type_flow_reason(&mut self, c: char) {
        if let Some(asked) = &mut self.flow_work.asking {
            asked.reason = format!("{}{c}", asked.reason);
            if asked.reason.chars().count() > crate::findings::MAX_REASON {
                asked.reason.pop();
            }
        }
    }

    /// Dismiss the flows for the reason that was typed.
    pub fn dismiss_asked_flows(&mut self) {
        let Some(asked) = self.flow_work.asking.take() else { return };
        if asked.reason.trim().is_empty() {
            self.status = "a reason is needed, so that others can follow the decision".into();
            self.flow_work.asking = Some(asked);
            return;
        }
        let listed = self.flow_visible.clone();
        let done = self.with_flows(|app, set, work| {
            // An analysis can have ended while the reason was typed.
            app.refresh_flows(set, work);
            match app.ask_about_flows(set, work, &listed, asked.chosen.clone()) {
                Ok(now) if now.plan == asked.plan => {
                    let done = app.dismiss_flows(set, &asked.plan, &asked.reason);
                    if done {
                        work.ticked.retain(|i| !asked.plan.flows.contains(i));
                    }
                    done
                }
                _ => {
                    app.status = "nothing was dismissed: what it is about has changed since you were asked".into();
                    false
                }
            }
        });
        if done == Some(true) {
            self.follow_flow_decisions();
        }
    }

    /// Open the ticked flows, or the chosen one, again, or take back the last decision.
    pub fn restore_chosen_flows(&mut self) {
        let chosen = self.flow_work.work.subjects(self.flow_at());
        self.with_flows(|app, set, work| {
            if app.restore_flows(set, work, &chosen) {
                work.ticked.clear();
            }
        });
        self.follow_flow_decisions();
    }

    /// Give the ticked flows, or the chosen one, to the agent as one task.
    pub fn investigate_chosen_flows(&mut self) {
        let chosen = self.flow_work.work.subjects(self.flow_at());
        if chosen.is_empty() {
            self.status = "choose a flow first".into();
        } else if !self.agent_enabled {
            self.status = self.no_model();
        } else if let Some(question) = self.with_flows(|_, set, work| ask::question(set, &work.marks, &chosen)) {
            self.investigate_flows(&question);
        }
    }
}
