//! Which flows a person dismissed.
//!
//! A flow that ends where a finding is, and begins where that finding has its input, belongs to
//! the finding: what was decided about the finding counts for the flow, and to dismiss the flow is
//! to dismiss the finding. Any other flow has a decision of its own, which lies with those about
//! findings in `.chen/triage.json`. It is kept by the code of the steps, with a digest of their
//! statements, so it ends when one of them changes.

use crate::agent::finding::Finding;
use crate::agent::fingerprint::collapse_whitespace;
use crate::agent::proof::same_file;
use crate::agent::triage::{Decision, Decisions, Triage};
use crate::findings::name_of;
use crate::model::{Flow, FlowSet, FlowStep};
use crate::reviews::counted;
use crate::scan::source::Sources;
use crate::shared::programs::RealPath;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

/// The most findings that a question names.
const NAMED: usize = 3;

/// What is known about one flow beside what the analyzer said.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mark {
    /// The decision that sets the flow aside.
    pub aside: Option<Triage>,
    /// The ids of the findings that the flow belongs to.
    pub findings: Vec<String>,
}

fn hex(digest: impl AsRef<[u8]>) -> String {
    digest.as_ref().iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// The name of the decision about a flow: its steps without their lines, so that code which only
/// moved keeps it.
fn key_of(flow: &Flow) -> String {
    let mut digest = Sha256::new();
    for step in &flow.steps {
        for part in [&step.file, &step.method, &collapse_whitespace(&step.code)] {
            digest.update(part.as_bytes());
            digest.update([0]);
        }
    }
    format!("flow:v1:{}", hex(digest.finalize()))
}

fn line_of(step: &FlowStep) -> Option<u32> {
    u32::try_from(step.line).ok().filter(|l| *l > 0)
}

/// A digest over the whole statements of the steps.
fn code_of(flow: &Flow, sources: &mut Sources) -> String {
    let mut digest = Sha256::new();
    for step in &flow.steps {
        let text = line_of(step).map(|l| sources.exact_statement(&step.file, l)).filter(|t| !t.trim().is_empty());
        let text = text.unwrap_or_else(|| step.code.clone());
        digest.update(collapse_whitespace(&text).as_bytes());
        digest.update([0]);
    }
    hex(digest.finalize())
}

/// Whether the flow is a path that `finding` is about.
fn belongs(flow: &Flow, finding: &Finding) -> bool {
    let steps = finding.proof.witness.as_ref().map(|w| w.steps.as_slice()).unwrap_or_default();
    let at = |step: Option<&FlowStep>, file: &str, line: Option<u32>| {
        step.is_some_and(|s| line.is_some() && line_of(s) == line && same_file(&s.file, file))
    };
    let (first, last) = (flow.steps.first(), flow.steps.last());
    let others = finding.other_sinks.iter().map(|l| (l.file.as_str(), l.line));
    let sinks = std::iter::once((finding.sink.file.as_str(), finding.sink.line)).chain(others);
    let sources = std::iter::once(&finding.source).chain(&finding.other_sources).map(|l| (l.file.as_str(), l.line));
    sinks.chain(steps.last().map(|s| (s.file.as_str(), s.line))).any(|(file, line)| at(last, file, line))
        && sources.chain(steps.first().map(|s| (s.file.as_str(), s.line))).any(|(file, line)| at(first, file, line))
}

fn sets_aside(finding: &Finding) -> bool {
    finding.triage.as_ref().is_some_and(Triage::hides)
}

/// What is known about each flow of `set`, in its order.
pub fn marks_of(set: &FlowSet, findings: &[Finding], root: Option<&Path>) -> Vec<Mark> {
    // The findings by the lines that they can end on, so that not each is held against each flow.
    let mut ending: HashMap<u32, Vec<&Finding>> = HashMap::new();
    for finding in findings {
        let last = finding.proof.witness.as_ref().and_then(|w| w.steps.last()).and_then(|s| s.line);
        let lines = finding.other_sinks.iter().map(|l| l.line).chain([finding.sink.line, last]);
        for line in lines.flatten().collect::<BTreeSet<u32>>() {
            ending.entry(line).or_default().push(finding);
        }
    }
    let root = root.and_then(|r| r.real_path().ok());
    let decisions = root.as_deref().map(Decisions::stored).filter(Decisions::has_flows);
    let text = root.as_ref().map(|r| r.to_string_lossy().into_owned());
    let mut sources = Sources::new(text.as_deref());
    let mut mark = |flow: &Flow| {
        let here = flow.steps.last().and_then(line_of).and_then(|line| ending.get(&line));
        let own: Vec<&&Finding> = here.into_iter().flatten().filter(|f| belongs(flow, f)).collect();
        if !own.is_empty() {
            // One finding that is open keeps the flow in the list.
            let all = own.iter().all(|f| sets_aside(f));
            let aside = own.first().and_then(|f| f.triage.clone()).filter(|_| all);
            return Mark { aside, findings: own.iter().map(|f| f.id.clone()).collect() };
        }
        let kept = decisions.as_ref().and_then(|d| d.flow(&key_of(flow)));
        let aside = kept.filter(|(_, code)| *code == code_of(flow, &mut sources)).map(|(triage, _)| triage.clone());
        Mark { aside, findings: Vec::new() }
    };
    set.flows.iter().map(&mut mark).collect()
}

/// What dismissing some flows does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// The flows that were chosen and are not dismissed, as indexes into the set.
    pub flows: Vec<usize>,
    /// Those of them that get a decision of their own.
    own: Vec<usize>,
    /// The ids of the findings that are dismissed with the others.
    pub findings: Vec<String>,
    /// How many flows that were not chosen are set aside as well.
    pub also: usize,
}

impl Plan {
    pub fn new(set: &FlowSet, marks: &[Mark], findings: &[Finding], chosen: &[usize]) -> Self {
        let open = |i: &usize| marks.get(*i).is_some_and(|m| m.aside.is_none());
        let flows: Vec<usize> = chosen.iter().copied().filter(open).collect();
        let own: Vec<usize> = flows.iter().copied().filter(|&i| marks[i].findings.is_empty()).collect();
        let decided: BTreeSet<&str> = findings.iter().filter(|f| sets_aside(f)).map(|f| f.id.as_str()).collect();
        let mut with = Vec::new();
        for id in flows.iter().flat_map(|&i| &marks[i].findings) {
            if !with.contains(id) && !decided.contains(id.as_str()) {
                with.push(id.clone());
            }
        }
        let keys: BTreeSet<String> = own.iter().map(|&i| key_of(&set.flows[i])).collect();
        let goes = |i: &usize| match marks[*i].findings.as_slice() {
            [] => !keys.is_empty() && keys.contains(&key_of(&set.flows[*i])),
            ids => ids.iter().all(|id| with.contains(id) || decided.contains(id.as_str())),
        };
        let also = (0..marks.len().min(set.flows.len())).filter(|i| open(i) && !flows.contains(i) && goes(i)).count();
        Plan { flows, own, findings: with, also }
    }

    /// What else is dismissed, as sentences for the question. Nothing when only the flows are.
    pub fn words(&self, findings: &[Finding]) -> Vec<String> {
        let mut out = Vec::new();
        let with: Vec<&Finding> = findings.iter().filter(|f| self.findings.contains(&f.id)).collect();
        if !with.is_empty() {
            let mut names: Vec<String> = with
                .iter()
                .take(NAMED)
                .map(|f| match f.other_sources.len() {
                    0 => name_of(f),
                    // Those are other paths, about which nothing was said yet.
                    more => format!("{} (with input from {})", name_of(f), counted(more + 1, "place")),
                })
                .collect();
            if with.len() > NAMED {
                names.push(format!("and {} more", with.len() - NAMED));
            }
            out.push(format!("This dismisses {} too: {}.", counted(with.len(), "finding"), names.join("; ")));
        }
        if self.also > 0 {
            let are = if self.also == 1 { "is" } else { "are" };
            out.push(format!(
                "{} that you did not choose {are} dismissed with it, because of the same finding or the same code.",
                counted(self.also, "more flow")
            ));
        }
        out
    }
}

/// Some decisions about flows by their keys, where none stands for an open flow.
pub(crate) type Kept = Vec<(String, Option<Decision>)>;

/// The decisions that `plan` makes about flows that have one of their own.
pub(crate) fn decisions_of(root: &Path, set: &FlowSet, plan: &Plan, triage: &Triage) -> Kept {
    let root = root.real_path().unwrap_or_else(|_| root.to_path_buf());
    let text = root.to_string_lossy().into_owned();
    let mut sources = Sources::new(Some(&text));
    let mut out = Kept::new();
    for flow in plan.own.iter().filter_map(|&i| set.flows.get(i)) {
        let decision = Decision {
            triage: triage.clone(),
            code: code_of(flow, &mut sources),
            title: format!("Data flow from {} to {}", flow.source, flow.sink),
            place: flow.steps.last().map(|s| format!("{}:{}", s.file, s.line)).unwrap_or_default(),
        };
        out.push((key_of(flow), Some(decision)));
    }
    out
}

/// Keep `wanted` in the file of the project. Returns what was there before.
pub(crate) fn put(root: &Path, wanted: &Kept) -> Result<Kept, String> {
    if wanted.is_empty() {
        return Ok(Kept::new());
    }
    let root = root.real_path().map_err(|e| e.to_string())?;
    let mut decisions = Decisions::load(&root)?;
    // The last one comes first, so that a key that is there twice gets back what it had at first.
    let mut before: Kept =
        wanted.iter().map(|(key, decision)| (key.clone(), decisions.put_flow(key, decision.clone()))).collect();
    before.reverse();
    decisions.save(&root)?;
    Ok(before)
}

/// The keys of the decisions that the flows at `chosen` have of their own.
pub(crate) fn keys_of(set: &FlowSet, marks: &[Mark], chosen: &[usize]) -> Vec<String> {
    let own = |i: &&usize| marks.get(**i).is_some_and(|m| m.aside.is_some() && m.findings.is_empty());
    chosen.iter().filter(own).filter_map(|&i| set.flows.get(i)).map(key_of).collect()
}

/// What a person does with the flows of one result: which are ticked, and which are set aside.
#[derive(Debug, Clone, Default)]
pub struct Work {
    /// The ticked flows, as indexes into the set. A flow that is hidden stays ticked.
    pub ticked: BTreeSet<usize>,
    /// Whether the flows that are set aside are listed too.
    pub show_aside: bool,
    /// What is known about each flow, in the order of the set.
    pub marks: Vec<Mark>,
    /// The state of the findings and decisions that the marks were made from.
    pub(crate) made_from: Option<(u64, bool)>,
}

impl Work {
    /// The decision that sets a flow aside.
    pub fn aside(&self, flow: usize) -> Option<&Triage> {
        self.marks.get(flow)?.aside.as_ref()
    }

    /// Whether a flow is left out of the list because it is set aside.
    pub fn hides(&self, flow: usize) -> bool {
        !self.show_aside && self.aside(flow).is_some()
    }

    /// How many flows are set aside.
    pub fn count_aside(&self) -> usize {
        self.marks.iter().filter(|m| m.aside.is_some()).count()
    }

    pub fn tick(&mut self, flow: usize) {
        if !self.ticked.remove(&flow) {
            self.ticked.insert(flow);
        }
    }

    /// Tick all the flows that are listed, or none when all of them are ticked.
    pub fn tick_all(&mut self, listed: &[usize]) {
        if !listed.is_empty() && listed.iter().all(|i| self.ticked.contains(i)) {
            self.ticked.clear();
        } else {
            self.ticked.extend(listed);
        }
    }

    /// The flows that a command is about: the ticked ones, or else the chosen one.
    pub fn subjects(&self, chosen: Option<usize>) -> Vec<usize> {
        match self.ticked.is_empty() {
            true => chosen.into_iter().collect(),
            false => self.ticked.iter().copied().collect(),
        }
    }

    /// How many flows are ticked, and how many of them the list does not show.
    pub fn ticked_words(&self, listed: &[usize]) -> Option<String> {
        let hidden = hidden_of(&self.ticked.iter().copied().collect::<Vec<_>>(), listed);
        match (self.ticked.len(), hidden) {
            (0, _) => None,
            (count, 0) => Some(format!("{count} ticked")),
            (count, hidden) => Some(format!("{count} ticked, {hidden} of them hidden")),
        }
    }
}

/// How many of `flows` are not listed.
fn hidden_of(flows: &[usize], listed: &[usize]) -> usize {
    let listed: BTreeSet<&usize> = listed.iter().collect();
    flows.iter().filter(|i| !listed.contains(i)).count()
}

/// The question why some flows are dismissed, while it is open.
#[derive(Debug, Clone, Default)]
pub struct Asked {
    /// The flows that it was asked about.
    pub chosen: Vec<usize>,
    pub plan: Plan,
    /// How many of the flows are not in the list.
    pub hidden: usize,
    /// What a line of a terminal has typed so far.
    pub reason: String,
}

impl Asked {
    /// The question about `chosen`, or why there is none.
    pub fn new(set: &FlowSet, work: &Work, findings: &[Finding], listed: &[usize], chosen: Vec<usize>) -> Result<Self, String> {
        let plan = Plan::new(set, &work.marks, findings, &chosen);
        if plan.flows.is_empty() {
            return Err(match chosen.len() {
                0 => "choose a flow first".into(),
                1 => "the flow is set aside already".into(),
                _ => "the ticked flows are set aside already".into(),
            });
        }
        Ok(Asked { hidden: hidden_of(&plan.flows, listed), chosen, plan, reason: String::new() })
    }

    pub fn title(&self) -> String {
        let what = match self.plan.flows.len() {
            1 => "Dismiss the flow".to_string(),
            count => format!("Dismiss {count} flows"),
        };
        match self.hidden {
            0 => what,
            hidden => format!("{what}, {hidden} not in the list"),
        }
    }
}

#[cfg(test)]
mod tests;
