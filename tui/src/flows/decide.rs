//! Which flows a person dismissed.
//!
//! A flow that ends where a finding is, and begins where that finding has its input, belongs to
//! the finding: what was decided about the finding counts for the flow, and to dismiss the flow is
//! to dismiss the finding. Any other flow has a decision of its own, which lies with those about
//! findings in `.chen/triage.json`. Its key is made of the statements of the steps, so it ends when
//! one of them changes. Where it is not certain that a decision is about a flow, the flow is listed.

use crate::agent::finding::{Finding, Location};
use crate::agent::fingerprint::{collapse_whitespace, relative_file};
use crate::agent::proof::FlowStep as Proven;
use crate::agent::triage::{Decision, Decisions, Triage};
use crate::findings::name_of;
use crate::model::{Flow, FlowSet, FlowStep};
use crate::reviews::counted;
use crate::scan::source::Sources;
use crate::shared::programs::RealPath;
use crate::views::one_line;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

/// The most of a source or a sink in the title of a question.
const MAX_END: usize = 22;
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

/// What names the decisions about flows.
#[derive(Default)]
struct Names {
    /// The place of a line by its file and number.
    lines: HashMap<(String, u32), String>,
}

impl Names {
    /// The key of the decision about a flow, over its steps with their whole statements and what
    /// tells their lines from others in the file. Line numbers take no part where the file can be read,
    /// so code that only moved keeps it, and code that changed has another.
    fn key_of(&mut self, flow: &Flow, sources: &mut Sources) -> String {
        let mut digest = Sha256::new();
        for step in &flow.steps {
            let place = match line_of(step) {
                Some(line) => {
                    let of = (step.file.clone(), line);
                    self.lines.entry(of).or_insert_with(|| place_in(sources, &step.file, line)).clone()
                }
                None => String::new(),
            };
            for part in [&step.file, &step.method, &collapse_whitespace(&step.code), &place] {
                digest.update(part.as_bytes());
                digest.update([0]);
            }
        }
        let hex: String = digest.finalize().iter().take(16).map(|b| format!("{b:02x}")).collect();
        format!("flow:v1:{hex}")
    }
}

/// The statement on a line, the lines that it is nested in by their indentation, such as the names of
/// its function and class, and which of the equal lines of the file it is. Without the file it is the
/// number of the line.
fn place_in(sources: &mut Sources, file: &str, line: u32) -> String {
    let lines = sources.content(file).0;
    let at = line as usize - 1;
    let Some(own) = lines.get(at).filter(|l| !l.trim().is_empty()) else { return format!("line {line}") };
    let indent = |l: &str| l.len() - l.trim_start().len();
    let mut around = indent(own);
    let mut out = collapse_whitespace(&sources.exact_statement(file, line));
    for outer in lines[..at].iter().rev().filter(|l| !l.trim().is_empty()) {
        if around == 0 {
            break;
        }
        if indent(outer) < around {
            around = indent(outer);
            out.push('\n');
            out.push_str(outer.trim());
        }
    }
    let same = |lines: &[String]| lines.iter().filter(|l| l.trim() == own.trim()).count();
    format!("{out}\n{} of {}", same(&lines[..at]), same(&lines))
}

/// Whether two flows of one set take the same steps, so that one decision is about both.
fn same_steps(a: &Flow, b: &Flow) -> bool {
    let of = |s: &FlowStep| (s.file.clone(), s.line, s.method.clone(), collapse_whitespace(&s.code));
    a.steps.len() == b.steps.len() && a.steps.iter().zip(&b.steps).all(|(a, b)| of(a) == of(b))
}

fn line_of(step: &FlowStep) -> Option<u32> {
    u32::try_from(step.line).ok().filter(|l| *l > 0)
}

/// The names of files relative to the folder of the project.
struct Files<'a> {
    root: Option<&'a str>,
    known: HashMap<String, String>,
}

impl Files<'_> {
    fn name(&mut self, file: &str) -> &str {
        let root = self.root;
        self.known.entry(file.to_string()).or_insert_with(|| relative_file(root, file))
    }

    fn same(&mut self, a: &str, b: &str) -> bool {
        let a = self.name(a).to_string();
        !a.is_empty() && a == self.name(b)
    }
}

/// A file, a line in it, and the tag that a finding names there.
type Tagged<'a> = (&'a str, Option<u32>, Option<&'a str>);

fn place_of(location: &Location) -> Tagged<'_> {
    (&location.file, location.line, location.tag.as_deref())
}

/// One end of a finding: its places, and the step of the proof.
type End<'a> = (Vec<Tagged<'a>>, Option<&'a Proven>);

/// Whether `step`, an end of a flow, is an end of a finding. A line can hold several calls, so the
/// step has to be the same call as that of the proof, or to have the tag that the finding names.
/// What cannot be told is no match.
fn is_end(step: Option<&FlowStep>, tags: &[String], (places, proven): End, files: &mut Files) -> bool {
    let Some((step, line)) = step.and_then(|s| Some((s, line_of(s)?))) else { return false };
    let mut here = |file: &str, at: Option<u32>| at == Some(line) && files.same(&step.file, file);
    if let Some(proven) = proven.filter(|p| here(&p.file, p.line)) {
        let [own, other] = [&step.code, &proven.code].map(|c| collapse_whitespace(c));
        if !own.is_empty() && !other.is_empty() {
            return own == other;
        }
    }
    let tags = if tags.is_empty() { &step.tags } else { tags };
    let tagged = |tag: Option<&str>| tag.is_some_and(|t| t.split_whitespace().any(|t| tags.iter().any(|own| own == t)));
    places.into_iter().any(|(file, at, tag)| tagged(tag) && here(file, at))
}

/// Whether the flow is a path that `finding` is about.
fn belongs(flow: &Flow, finding: &Finding, files: &mut Files) -> bool {
    let steps = finding.proof.witness.as_ref().map(|w| w.steps.as_slice()).unwrap_or_default();
    let others = finding.other_sinks.iter().map(|l| (l.file.as_str(), l.line, l.tag.as_deref()));
    let sinks = std::iter::once(&finding.sink).map(place_of).chain(others).collect();
    let sources = std::iter::once(&finding.source).chain(&finding.other_sources).map(place_of).collect();
    is_end(flow.steps.last(), &flow.sink_tags, (sinks, steps.last()), files)
        && is_end(flow.steps.first(), &flow.source_tags, (sources, steps.first()), files)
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
    let (mut sources, mut names) = (Sources::new(text.as_deref()), Names::default());
    let mut files = Files { root: text.as_deref(), known: HashMap::new() };
    let mut mark = |flow: &Flow| {
        let here = flow.steps.last().and_then(line_of).and_then(|line| ending.get(&line));
        let own: Vec<&&Finding> = here.into_iter().flatten().filter(|f| belongs(flow, f, &mut files)).collect();
        if !own.is_empty() {
            // One finding that is open keeps the flow in the list.
            let all = own.iter().all(|f| sets_aside(f));
            let aside = own.first().and_then(|f| f.triage.clone()).filter(|_| all);
            return Mark { aside, findings: own.iter().map(|f| f.id.clone()).collect() };
        }
        let aside = decisions.as_ref().and_then(|d| d.entry(&names.key_of(flow, &mut sources))).map(|d| d.triage.clone());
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
        let goes = |i: &usize| match marks[*i].findings.as_slice() {
            [] => own.iter().any(|&own| same_steps(&set.flows[own], &set.flows[*i])),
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

/// The keys of the decisions that the flows at `chosen` have of their own, without repetition.
pub(crate) fn keys_of(root: &Path, set: &FlowSet, marks: &[Mark], chosen: &[usize]) -> Vec<String> {
    let own = |i: &&usize| marks.get(**i).is_some_and(|m| m.findings.is_empty());
    let flows = chosen.iter().filter(own).filter_map(|&i| set.flows.get(i));
    named(root, flows).into_iter().map(|(key, _)| key).collect()
}

fn named<'a>(root: &Path, flows: impl Iterator<Item = &'a Flow>) -> Vec<(String, &'a Flow)> {
    let root = root.real_path().unwrap_or_else(|_| root.to_path_buf());
    let text = root.to_string_lossy().into_owned();
    let (mut sources, mut names) = (Sources::new(Some(&text)), Names::default());
    let mut seen = BTreeSet::new();
    flows.map(|f| (names.key_of(f, &mut sources), f)).filter(|(key, _)| seen.insert(key.clone())).collect()
}

/// The decisions that `plan` makes about flows that have one of their own, by their keys.
pub(crate) fn decisions_of(root: &Path, set: &FlowSet, plan: &Plan, triage: &Triage) -> Vec<(String, Decision)> {
    let decision = |flow: &Flow, key: &str| Decision {
        triage: triage.clone(),
        code: key.rsplit(':').next().unwrap_or_default().to_string(),
        title: format!("Data flow from {} to {}", flow.source, flow.sink),
        place: flow.steps.last().map(|s| format!("{}:{}", s.file, s.line)).unwrap_or_default(),
    };
    let own = named(root, plan.own.iter().filter_map(|&i| set.flows.get(i)));
    own.into_iter().map(|(key, flow)| (key.clone(), decision(flow, &key))).collect()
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

    /// What is set aside among `flows`, which are those that are written.
    pub fn aside_among(&self, flows: impl IntoIterator<Item = usize>) -> Aside {
        let words = |(place, flow)| Some((place, self.aside(flow)?.words()));
        let here: BTreeMap<_, _> = flows.into_iter().enumerate().filter_map(words).collect();
        Aside { left_out: self.count_aside().saturating_sub(here.len()), here }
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

/// The flows of a file or a report that a decision sets aside.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Aside {
    /// The decisions in words, by the place of the flow among those that are written.
    pub here: BTreeMap<usize, String>,
    /// How many are not written.
    pub left_out: usize,
}

impl Aside {
    /// That some flows are set aside, or nothing when none is.
    pub fn words(&self) -> Option<String> {
        let are = |count| if count == 1 { "is" } else { "are" };
        let here = (!self.here.is_empty())
            .then(|| format!("{} here {} set aside by a decision.", counted(self.here.len(), "flow"), are(self.here.len())));
        let gone = (self.left_out > 0)
            .then(|| format!("{} that {} set aside by a decision {} left out.", counted(self.left_out, "flow"), are(self.left_out), if self.left_out == 1 { "was" } else { "were" }));
        let all: Vec<String> = here.into_iter().chain(gone).collect();
        (!all.is_empty()).then(|| all.join(" "))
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
    /// The source and the sink, when it is about one flow.
    pub ends: Option<String>,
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
        let ends = match plan.flows[..] {
            [one] => set.flows.get(one).map(|f| {
                let [source, sink] = [&f.source, &f.sink].map(|end| crate::ui::draw::cut(&one_line(end), MAX_END));
                format!("{source} \u{2192} {sink}")
            }),
            _ => None,
        };
        Ok(Asked { hidden: hidden_of(&plan.flows, listed), ends, chosen, plan, reason: String::new() })
    }

    /// What is asked about, with the source and the sink of one flow.
    pub fn title(&self) -> String {
        match &self.ends {
            Some(ends) => self.about(&format!("the flow {ends}")),
            None => self.short_title(),
        }
    }

    /// The same without the ends of the flow, for a place that shows them by themselves.
    pub fn short_title(&self) -> String {
        match self.plan.flows.len() {
            1 => self.about("the flow"),
            count => self.about(&counted(count, "flow")),
        }
    }

    fn about(&self, what: &str) -> String {
        match self.hidden {
            0 => format!("Dismiss {what}"),
            hidden => format!("Dismiss {what}, {hidden} not in the list"),
        }
    }
}

#[cfg(test)]
mod tests;
