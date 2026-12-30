//! Working on several flows at once: dismissing them, taking that back, and asking the agent about
//! them as one task.
//!
//! An interface keeps the flows and its [`Work`] with them. The decisions and the undo are here.

use super::*;
use crate::agent::finding::Finding;
use crate::agent::triage::{Decisions, FROM_FILE, Swap, Triage, TriageState};
use crate::findings::Choice;
use crate::flows::ask::{self, Question};
use crate::flows::decide::{self, Asked, Plan, Work};
use crate::model::FlowSet;
use crate::reviews::counted;
use crate::shared::programs::RealPath;
use crate::views::one_line;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The most steps that can be taken back.
const MAX_UNDO: usize = 100;

/// A decision about flows that can be taken back.
struct Undo {
    /// The entries of the flows that have one of their own, as they were changed.
    own: Vec<Swap>,
    findings: Vec<Changed>,
}

/// A finding whose decision was changed with its flow.
struct Changed {
    id: String,
    /// What the interface showed before.
    before: Option<Triage>,
    /// The digest of the code that the decision was about.
    code: Option<String>,
    entry: Swap,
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

/// `1 flow was` or `2 flows were`.
fn were(count: usize, name: &str) -> String {
    format!("{} {}", counted(count, name), if count == 1 { "was" } else { "were" })
}

fn are(count: usize, name: &str) -> String {
    format!("{} {}", counted(count, name), if count == 1 { "is" } else { "are" })
}

impl Undo {
    /// The step that puts back what was there before this one.
    fn back(&self) -> Undo {
        let turn = |swap: &Swap| Swap { key: swap.key.clone(), from: swap.to.clone(), to: swap.from.clone() };
        let findings = self.findings.iter().map(|f| Changed {
            id: f.id.clone(),
            before: f.before.clone(),
            code: f.code.clone(),
            entry: turn(&f.entry),
        });
        Undo { own: self.own.iter().map(turn).collect(), findings: findings.collect() }
    }

    /// Write the entries, and keep only those that were changed. Says how many were not, because
    /// they are others than expected by now.
    fn make(&mut self, root: &Path) -> Result<Option<String>, String> {
        let all: Vec<Swap> = self.own.iter().chain(self.findings.iter().map(|f| &f.entry)).cloned().collect();
        let found = Decisions::swap(root, &all)?;
        // One that has the wanted entry already needs nothing.
        let mut fits = all.iter().zip(&found).map(|(swap, there)| *there == swap.from || *there == swap.to);
        let (flows, findings) = (self.own.len(), self.findings.len());
        self.own.retain(|_| fits.next() == Some(true));
        self.findings.retain(|_| fits.next() == Some(true));
        let others = [(flows - self.own.len(), "flow"), (findings - self.findings.len(), "finding")];
        let others: Vec<String> = others.iter().filter(|(n, _)| *n > 0).map(|(n, name)| were(*n, name)).collect();
        Ok((!others.is_empty()).then(|| format!("{} decided about since then", others.join(" and "))))
    }
}

impl App {
    fn flow_root(&self) -> Option<PathBuf> {
        let root = self.findings.root().map(PathBuf::from).or_else(|| self.source_root.as_ref().map(PathBuf::from))?;
        Some(root.real_path().unwrap_or(root))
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
        let stored = Decisions::stored(&root);
        let entry = |key: &str| stored.entry(key).cloned();
        let wanted = decide::decisions_of(&root, set, plan, &triage);
        let own = wanted.into_iter().map(|(key, to)| Swap { from: entry(&key), to: Some(to), key }).collect();
        let mut step = Undo { own, findings: Vec::new() };
        let since = match step.make(&root) {
            Ok(since) => since,
            Err(why) => {
                self.status = one_line(&format!("not recorded: {why}"));
                return false;
            }
        };
        let mut findings: Vec<Changed> = plan
            .findings
            .iter()
            .filter_map(|id| finding(self, id))
            .map(|f| {
                let key = f.fingerprint.clone();
                let entry = Swap { from: entry(&key), to: None, key };
                Changed { id: f.id.clone(), before: f.triage.clone(), code: f.code_digest.clone(), entry }
            })
            .collect();
        let mut said = None;
        if !plan.findings.is_empty() {
            self.decide_findings(&plan.findings, Choice::Dismiss(reason));
            said = Some(std::mem::take(&mut self.status));
            let stored = Decisions::stored(&root);
            findings.retain_mut(|f| {
                f.entry.to = stored.entry(&f.entry.key).cloned();
                finding(self, &f.id).is_some_and(|now| now.triage.as_ref() == Some(&triage))
            });
        }
        let (count, all) = (findings.len(), findings.len() == plan.findings.len());
        if step.own.is_empty() && findings.is_empty() {
            self.status = said.unwrap_or_default();
            return false;
        }
        step.findings = findings;
        self.keep_undo(step);
        self.status = one_line(&match since.or(said.filter(|_| !all)) {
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
        let stored = Decisions::stored(&root);
        let open = |key: &str| Swap { key: key.to_string(), from: stored.entry(key).cloned(), to: None };
        let own: Vec<Swap> = decide::keys_of(&root, set, &work.marks, &aside).iter().map(|key| open(key)).collect();
        let with = ids.into_iter().filter_map(|id| finding(self, id));
        let findings: Vec<Changed> = with
            .map(|f| Changed {
                id: f.id.clone(),
                before: f.triage.clone(),
                code: f.code_digest.clone(),
                entry: open(&f.fingerprint),
            })
            .collect();
        // What only a file of --baseline says is not in the project.
        let (findings, elsewhere): (Vec<_>, Vec<_>) =
            findings.into_iter().partition(|f| f.before.as_ref().is_none_or(|t| t.reason.as_deref() != Some(FROM_FILE)));
        let elsewhere = elsewhere.len();
        let mut step = Undo { own, findings };
        let since = match step.make(&root) {
            Ok(since) => since,
            Err(why) => {
                self.status = one_line(&format!("not open again: {why}"));
                return false;
            }
        };
        self.show_decisions(&step.findings.iter().map(|f| (f.id.clone(), None)).collect::<Vec<_>>());
        let count = step.findings.len();
        let changed = !step.own.is_empty() || count > 0;
        if changed {
            self.keep_undo(step);
        }
        let mut left = Vec::new();
        if elsewhere > 0 {
            left.push(format!("{} in the file of --baseline, which is not changed here", are(elsewhere, "finding")));
        }
        left.extend(since);
        self.status = match (left.is_empty(), changed) {
            (true, _) => format!("open again: {}; u undoes", what(aside.len(), count)),
            (false, true) => format!("not all is open again: {}; u undoes the rest", left.join("; ")),
            (false, false) => format!("not open again: {}", left.join("; ")),
        };
        changed
    }

    /// Take back the last decision about flows. What was decided about since then, here or by
    /// another process, keeps the later decision.
    pub fn undo_flows(&mut self) -> bool {
        let Some(step) = self.flow_work.undo.pop() else {
            self.status = "no decision about flows was made in this session; choose one that is set aside to open it again".into();
            return false;
        };
        let Some(root) = self.flow_root() else {
            self.flow_work.undo.push(step);
            return false;
        };
        let mut back = step.back();
        let since = match back.make(&root) {
            Ok(since) => since,
            Err(why) => {
                self.status = one_line(&format!("not undone: {why}"));
                self.flow_work.undo.push(step);
                return false;
            }
        };
        // A decision about code that has changed since counts for nothing.
        let same = |f: &Changed| finding(self, &f.id).is_some_and(|now| now.code_digest == f.code);
        let now: Vec<_> = back.findings.iter().map(|f| (f.id.clone(), f.before.clone().filter(|_| same(f)))).collect();
        self.show_decisions(&now);
        self.findings.touch();
        let done = !back.own.is_empty() || !back.findings.is_empty();
        self.status = match since {
            Some(since) if done => format!("undone, but {since}"),
            Some(since) => format!("not undone: {since}"),
            None => "undone: the last decision about flows".into(),
        };
        done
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
