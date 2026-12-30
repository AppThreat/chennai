//! What a person decided about findings.
//!
//! A decision is kept by the fingerprint of the finding, with a digest of the code the person
//! looked at: the statements of its path and of its other sources. When one of them changes, the
//! decision no longer counts and the finding is back. Decisions lie sealed in `.chen/triage.json`,
//! so a project cannot come with its own findings dismissed. A baseline file counts only when the
//! user names it. The decisions about data flows that belong to no finding lie in the same file.

use crate::shared::places;
use super::AgentCtx;
use super::finding::{Finding, FindingSet};
use super::report::{Report, write_file};
use super::seal;
use crate::scan::source::Sources;
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const SCHEMA: &str = "chennai.triage.v1";
const MAX_BYTES: u64 = 16 * 1024 * 1024;
/// How long a finding is postponed when no date is given.
pub const POSTPONE_DAYS: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageState {
    /// It is real and stays in the reports.
    Accepted,
    Dismissed,
    Postponed,
    /// It was there when the baseline was recorded.
    Baseline,
}

impl TriageState {
    pub fn words(self) -> &'static str {
        match self {
            TriageState::Accepted => "accepted",
            TriageState::Dismissed => "dismissed",
            TriageState::Postponed => "postponed",
            TriageState::Baseline => "in the baseline",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Triage {
    pub state: TriageState,
    #[serde(default)]
    pub reason: Option<String>,
    /// The first day on which a postponed finding is shown again.
    #[serde(default)]
    pub until: Option<NaiveDate>,
}

impl Triage {
    /// Whether reports leave the finding out.
    pub fn hides(&self) -> bool {
        self.state != TriageState::Accepted
    }

    /// The decision as a sentence without its full stop.
    pub fn words(&self) -> String {
        let until = self.until.map(|d| format!(" until {d}")).unwrap_or_default();
        let reason = self.reason.as_deref().map(|r| format!(": {r}")).unwrap_or_default();
        format!("{}{until}{reason}", self.state.words())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Decision {
    #[serde(flatten)]
    pub(crate) triage: Triage,
    /// [`code_digest`] of the finding when it was decided.
    pub(crate) code: String,
    /// For whoever reads the file. Nothing depends on it.
    pub(crate) title: String,
    pub(crate) place: String,
}

/// A change of one entry of the file, from what it is expected to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Swap {
    pub(crate) key: String,
    pub(crate) from: Option<Decision>,
    pub(crate) to: Option<Decision>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Document {
    schema: String,
    decisions: BTreeMap<String, Decision>,
}

#[cfg(test)]
thread_local! {
    /// How often this thread wrote the decisions.
    pub(crate) static WRITES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The decisions about one project.
#[derive(Debug, Default)]
pub struct Decisions {
    kept: BTreeMap<String, Decision>,
    /// The fingerprints that were decided or cleared here, which [`Decisions::save`] writes.
    changed: BTreeSet<String>,
}

/// What happened to the decisions in a run.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    /// Findings that are back because their code changed or their date has come.
    pub returned: Vec<String>,
    /// How many findings the decisions hide.
    pub hidden: usize,
}

impl Decisions {
    pub fn path(root: &Path) -> PathBuf {
        places::triage(root)
    }

    /// The decisions of this user about the project at `root`.
    pub fn load(root: &Path) -> Result<Self, String> {
        places::open(root)?;
        let path = Self::path(root);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = seal::read(&path).ok_or_else(|| {
            format!("{} was not written by chennai for this user, so it is not used", path.display())
        })?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// [`Decisions::load`] for a look at a project that changes nothing: where a project keeps its
    /// state is not set up, and what cannot be read is no decision.
    pub fn stored(root: &Path) -> Self {
        let path = Self::path(root);
        let small = path.symlink_metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX_BYTES);
        let text = small.then(|| seal::read(&path)).flatten();
        text.and_then(|text| Self::parse(&text).ok()).unwrap_or_default()
    }

    /// A baseline that the user names.
    pub fn read(path: &Path) -> Result<Self, String> {
        let fail = |e: String| format!("{}: {e}", path.display());
        let metadata = std::fs::metadata(path).map_err(|e| fail(e.to_string()))?;
        if !metadata.is_file() || metadata.len() > MAX_BYTES {
            return Err(fail("not a baseline file, or larger than 16 MiB".into()));
        }
        Self::parse(&std::fs::read_to_string(path).map_err(|e| fail(e.to_string()))?).map_err(fail)
    }

    fn parse(text: &str) -> Result<Self, String> {
        let document: Document = serde_json::from_str(text).map_err(|e| format!("not a baseline: {e}"))?;
        if document.schema != SCHEMA {
            return Err(format!("the schema is not {SCHEMA}"));
        }
        Ok(Decisions { kept: document.decisions, changed: BTreeSet::new() })
    }

    fn to_text(&self) -> Result<String, String> {
        let document = Document { schema: SCHEMA.into(), decisions: self.kept.clone() };
        serde_json::to_string_pretty(&document).map(|t| t + "\n").map_err(|e| e.to_string())
    }

    /// Write what was decided here into the file of the project. What others decided in the
    /// meantime stays.
    pub fn save(&self, root: &Path) -> Result<(), String> {
        Self::change(root, |decisions| {
            for key in &self.changed {
                decisions.put(key, self.kept.get(key).cloned());
            }
        })
    }

    /// Put each entry of `swaps` in the place of the one that it expects. One that is no longer there,
    /// because someone else decided since, stays. Returns the entries that were found.
    pub(crate) fn swap(root: &Path, swaps: &[Swap]) -> Result<Vec<Option<Decision>>, String> {
        if swaps.is_empty() {
            return Ok(Vec::new());
        }
        Self::change(root, |decisions| {
            let mut found = Vec::new();
            for swap in swaps {
                let there = decisions.kept.get(&swap.key).cloned();
                if there == swap.from && swap.from != swap.to {
                    decisions.put(&swap.key, swap.to.clone());
                }
                found.push(there);
            }
            found
        })
    }

    /// Change the file of the project, which nobody else does at the same time. Without a change it is
    /// not written.
    fn change<T>(root: &Path, act: impl FnOnce(&mut Self) -> T) -> Result<T, String> {
        let path = Self::path(root);
        seal::refuse_links(&path)?;
        std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| format!("{}: {e}", path.display()))?;
        crate::session::layout::ignore(root);
        let _one_change = seal::lock(&path);
        let mut decisions = Self::load(root)?;
        let done = act(&mut decisions);
        if decisions.changed.is_empty() {
            return Ok(done);
        }
        seal::write(&path, &decisions.to_text()?)?;
        #[cfg(test)]
        WRITES.with(|writes| writes.set(writes.get() + 1));
        seal::read(&path).map(|_| done).ok_or_else(|| {
            "there is no key to seal the decisions with, so they will not be used: the home directory \
             cannot be written"
                .into()
        })
    }

    fn put(&mut self, key: &str, decision: Option<Decision>) {
        self.changed.insert(key.to_string());
        match decision {
            Some(decision) => self.kept.insert(key.to_string(), decision),
            None => self.kept.remove(key),
        };
    }

    /// Write the decisions as a file that `--baseline` takes.
    pub fn write_baseline(&self, path: &Path) -> Result<(), String> {
        write_file(path, &self.to_text()?).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Record a decision about a finding of a report.
    pub fn decide(&mut self, finding: &Finding, triage: Triage) -> Result<(), String> {
        let code = finding.code_digest.clone().ok_or("the report has no digest of the code; scan again")?;
        let line = finding.sink.line.map(|l| format!(":{l}")).unwrap_or_default();
        let decision = Decision {
            triage,
            code,
            title: finding.title.clone(),
            place: format!("{}{line}", finding.sink.file),
        };
        self.changed.insert(finding.fingerprint.clone());
        self.kept.insert(finding.fingerprint.clone(), decision);
        Ok(())
    }

    /// Attach the decisions that count today to the findings of a saved report.
    pub fn show_in(&self, findings: &mut [Finding]) {
        let today = chrono::Local::now().date_naive();
        for finding in findings {
            if let Known::Decided(triage) = self.about(finding, today) {
                finding.set_triage(Some(triage));
            } else if finding.triage.as_ref().is_some_and(|t| t.reason.as_deref() != Some(FROM_FILE)) {
                finding.set_triage(None);
            }
        }
    }

    /// Take a decision back. Returns whether there was one.
    pub fn clear(&mut self, finding: &Finding) -> bool {
        self.changed.insert(finding.fingerprint.clone());
        self.kept.remove(&finding.fingerprint).is_some()
    }

    /// The entry of a finding, by its fingerprint, or of a data flow, whose keys are made by
    /// [`crate::flows::decide`]. Those begin with `flow:`, which no fingerprint does.
    pub(crate) fn entry(&self, key: &str) -> Option<&Decision> {
        self.kept.get(key)
    }

    pub(crate) fn has_flows(&self) -> bool {
        self.kept.keys().any(|key| key.starts_with("flow:"))
    }

    /// Record as known every finding without another decision that reports would show, and those
    /// that a baseline had already. A finding with a refutation that is not verified is an open
    /// question, which a baseline would hide, so it is left for a person to decide.
    pub fn add_baseline(&mut self, report: &Report) -> Result<usize, String> {
        let new: Vec<&Finding> =
            report.findings.iter().filter(|f| match &f.triage {
                Some(triage) => triage.state == TriageState::Baseline && f.set_aside(),
                None => f.asserted && !f.disputed(),
            }).collect();
        for finding in &new {
            self.decide(finding, Triage { state: TriageState::Baseline, reason: None, until: None })?;
        }
        Ok(new.len())
    }

    /// The decision that counts for a finding today.
    fn about(&self, finding: &Finding, today: NaiveDate) -> Known {
        match self.kept.get(&finding.fingerprint) {
            None => Known::Nothing,
            Some(d) if Some(&d.code) != finding.code_digest.as_ref() => Known::Over,
            Some(d) if d.triage.until.is_some_and(|until| until <= today) => Known::Over,
            Some(d) => Known::Decided(d.triage.clone()),
        }
    }
}

/// How many findings a baseline leaves for a person to decide about, see [`Decisions::add_baseline`].
pub fn left_out(report: &Report) -> usize {
    report.findings.iter().filter(|f| f.triage.is_none() && f.asserted && f.disputed()).count()
}

enum Known {
    Nothing,
    /// The code changed or the date has come.
    Over,
    Decided(Triage),
}

/// Attach the user's decisions and those of a named baseline to the findings of a run, and note
/// what no longer counts.
pub fn apply_to(ctx: &AgentCtx) -> Applied {
    let mut notes = Vec::new();
    let own = match ctx.source_root.as_deref().map(|root| Decisions::load(Path::new(root))) {
        Some(Err(e)) => {
            notes.push(format!("Decisions about findings: {e}."));
            Decisions::default()
        }
        Some(Ok(own)) => own,
        None => Decisions::default(),
    };
    let baseline = ctx.run.lock().unwrap().baseline.clone();
    let mut all = vec![&own];
    all.extend(baseline.as_deref());
    let applied = apply(&mut ctx.findings.lock().unwrap(), &all, ctx.source_root.as_deref());
    if !applied.returned.is_empty() {
        notes.push(format!(
            "Decisions that no longer count, because the code changed or their date has come: {}.",
            applied.returned.join(", ")
        ));
    }
    ctx.run.lock().unwrap().scan_notes.extend(notes);
    applied
}

/// The reason that a finding has when a file named with `--baseline` lists it. The decision is not in
/// the project then, and nobody can take it back there.
pub(crate) const FROM_FILE: &str = "listed in the file of --baseline";

/// Attach the decisions to the findings of a run. The first of `all` that has one wins.
pub fn apply(findings: &mut FindingSet, all: &[&Decisions], root: Option<&str>) -> Applied {
    let today = chrono::Local::now().date_naive();
    let mut sources = Sources::new(root);
    let mut applied = Applied::default();
    for finding in &mut findings.findings {
        finding.code_digest = Some(code_digest(finding, &mut sources));
        let mut over = false;
        let mut decided = None;
        for (number, decisions) in all.iter().enumerate() {
            match decisions.about(finding, today) {
                Known::Nothing => {}
                Known::Over => over = true,
                Known::Decided(mut triage) => {
                    if number > 0 {
                        triage.reason = Some(FROM_FILE.into());
                    }
                    decided = Some(triage);
                    break;
                }
            }
        }
        if over && decided.is_none() {
            applied.returned.push(finding.id.clone());
        }
        finding.set_triage(decided);
        applied.hidden += usize::from(finding.triage.as_ref().is_some_and(Triage::hides));
    }
    applied
}

/// A digest over the statements of a finding's path and of its other places. Line numbers take no
/// part, so code that only moved gives the same one.
pub fn code_digest(finding: &Finding, sources: &mut Sources) -> String {
    let steps = finding.proof.witness.iter().flat_map(|w| &w.steps);
    let steps = steps.map(|s| (s.file.as_str(), s.line, s.code.as_str()));
    let ends = [&finding.source, &finding.sink].map(|l| (l.file.as_str(), l.line, ""));
    let mut statement = |(file, line, code): (&str, Option<u32>, &str)| {
        let text = line.map(|l| sources.exact_statement(file, l)).filter(|t| !t.trim().is_empty());
        let text = text.unwrap_or_else(|| code.to_string());
        format!("{file}\0{}\0", text.split_whitespace().collect::<Vec<_>>().join(" "))
    };
    let mut parts: Vec<String> = steps.chain(ends).map(&mut statement).collect();
    let others = finding.other_sources.iter().map(|l| (l.file.as_str(), l.line, ""));
    let sinks = finding.other_sinks.iter().map(|l| (l.file.as_str(), l.line, ""));
    let mut others: Vec<String> = others.chain(sinks).map(statement).collect();
    others.sort();
    parts.extend(others);
    let digest = Sha256::digest(parts.concat().as_bytes());
    digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// The finding that `id` names: its id, or the start of one that no other finding has.
pub fn find<'a>(report: &'a Report, id: &str) -> Result<&'a Finding, String> {
    let wanted = if id.starts_with("F-") { id.to_string() } else { format!("F-{id}") };
    let all: Vec<&Finding> = report.findings.iter().filter(|f| f.id.starts_with(&wanted)).collect();
    match all[..] {
        [one] => Ok(one),
        [] => Err(format!("the report has no finding {id}")),
        _ => Err(format!("{id} is the start of {} findings", all.len())),
    }
}

/// The report of the last run, when chennai wrote it for this user. A project could come with a
/// report that shows one finding and has the fingerprint of another.
pub fn own_report(path: &Path) -> Result<Report, String> {
    if !path.exists() {
        return Err(format!("{} does not exist; run chennai scan first", path.display()));
    }
    if seal::is_foreign(path) {
        return Err(format!("{} was not written by chennai for this user; run chennai scan", path.display()));
    }
    Report::read(path).map(|(report, _)| report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::export::tests::finding;
    use crate::agent::proof::ProofState;

    const CODE: &str = "a = input()\nb = a\nrun(\n  b)\n";

    fn project(code: &str) -> (tempfile::TempDir, FindingSet) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.py"), code).unwrap();
        let set = rescan(dir.path(), 0);
        (dir, set)
    }

    fn rescan(root: &Path, moved: u32) -> FindingSet {
        let mut f = finding("t", "a.py", 3 + moved, ProofState::Proven);
        f.proof.witness = None;
        f.source.file = "a.py".into();
        f.source.line = Some(1 + moved);
        f.settle(root.to_str());
        let mut set = FindingSet::new();
        set.add(f);
        set
    }

    fn triage(state: TriageState) -> Triage {
        Triage { state, reason: Some("checked elsewhere".into()), until: None }
    }

    #[test]
    fn the_end_of_a_long_statement_counts_too() {
        for code in [format!("a = 1\nb = a\nrun(\n{}  b)\n", "  1,\n".repeat(60)), format!("a\nb\nrun({}b)\n", "1, ".repeat(900))] {
            let (dir, mut set) = project(&code);
            apply(&mut set, &[], dir.path().to_str());
            let before = set.findings[0].code_digest.clone().unwrap();
            std::fs::write(dir.path().join("a.py"), code.replace("b)", "c)")).unwrap();
            apply(&mut set, &[], dir.path().to_str());
            assert_ne!(set.findings[0].code_digest.as_ref(), Some(&before));
        }
    }

    #[test]
    fn a_known_finding_is_open_again_once_its_own_decision_is_gone() {
        let (dir, mut set) = project(CODE);
        let root = dir.path().to_str();
        apply(&mut set, &[], root);
        let mut known = Decisions::default();
        known.decide(&set.findings[0], Triage { state: TriageState::Baseline, reason: None, until: None }).unwrap();
        for (all, stays) in [(vec![&known], false), (vec![&Decisions::default(), &known], true)] {
            apply(&mut set, &all, root);
            assert!(set.findings[0].triage.is_some());
            Decisions::default().show_in(&mut set.findings);
            assert_eq!(set.findings[0].triage.is_some(), stays);
        }
    }

    #[test]
    fn a_decision_holds_until_the_code_changes() {
        let (dir, mut set) = project(CODE);
        let root = dir.path().to_str();
        assert_eq!(apply(&mut set, &[], root), Applied::default());
        let mut decisions = Decisions::default();
        decisions.decide(&set.findings[0], triage(TriageState::Dismissed)).unwrap();
        decisions.save(dir.path()).unwrap();

        let load = || Decisions::load(dir.path()).unwrap();
        assert_eq!(apply(&mut set, &[&load()], root).hidden, 1);
        assert!(!set.findings[0].asserted);

        // Moved code is the same code.
        std::fs::write(dir.path().join("a.py"), format!("# new\n{CODE}")).unwrap();
        let mut set = rescan(dir.path(), 1);
        assert_eq!(apply(&mut set, &[&load()], root).hidden, 1);

        // The second line of the statement is not a part of the fingerprint.
        std::fs::write(dir.path().join("a.py"), CODE.replace("  b)", "  b, shell=True)")).unwrap();
        let mut set = rescan(dir.path(), 0);
        let applied = apply(&mut set, &[&load()], root);
        assert_eq!((applied.returned.len(), applied.hidden), (1, 0));
        assert!(set.findings[0].asserted && set.findings[0].triage.is_none());
    }

    #[test]
    fn a_new_source_brings_a_finding_back() {
        let (dir, mut set) = project(CODE);
        let root = dir.path().to_str();
        apply(&mut set, &[], root);
        let mut decisions = Decisions::default();
        decisions.decide(&set.findings[0], triage(TriageState::Dismissed)).unwrap();
        let other = set.findings[0].sink.clone();
        set.findings[0].other_sources.push(other);
        assert_eq!(apply(&mut set, &[&decisions], root).returned.len(), 1);
    }

    #[test]
    fn a_postponed_finding_is_back_on_its_day() {
        let (dir, mut set) = project(CODE);
        let root = dir.path().to_str();
        apply(&mut set, &[], root);
        let today = chrono::Local::now().date_naive();
        for (days, hidden) in [(1, 1), (0, 0)] {
            let mut decisions = Decisions::default();
            let until = today.checked_add_days(chrono::Days::new(days));
            let postponed = Triage { state: TriageState::Postponed, reason: None, until };
            decisions.decide(&set.findings[0], postponed).unwrap();
            assert_eq!(apply(&mut set, &[&decisions], root).hidden, hidden);
        }
    }

    #[test]
    fn an_accepted_finding_stays_and_wins_over_a_baseline() {
        let (dir, mut set) = project(CODE);
        let root = dir.path().to_str();
        apply(&mut set, &[], root);
        let (mut own, mut baseline) = (Decisions::default(), Decisions::default());
        assert_eq!(baseline.add_baseline(&Report::of_findings(set.findings.clone())).unwrap(), 1);
        let file = dir.path().join("baseline.json");
        baseline.write_baseline(&file).unwrap();
        let baseline = || Decisions::read(&file).unwrap();
        assert_eq!(apply(&mut set, &[&Decisions::default(), &baseline()], root).hidden, 1);

        own.decide(&set.findings[0], triage(TriageState::Accepted)).unwrap();
        assert_eq!(apply(&mut set, &[&own, &baseline()], root).hidden, 0);
        assert!(set.findings[0].asserted);
        assert_eq!(set.findings[0].triage.as_ref().unwrap().words(), "accepted: checked elsewhere");
    }

    #[test]
    fn a_baseline_leaves_out_a_finding_whose_refutation_is_not_verified() {
        use crate::agent::record::{GroundCheck, RefutationGround, Review, Verdict};
        let (dir, mut set) = project(CODE);
        apply(&mut set, &[], dir.path().to_str());
        let mut review = Review {
            verdict: Verdict::Refuted,
            ground: Some(RefutationGround::DeadCode),
            reason: "nothing calls it".into(),
            citations: vec![],
            check: Some(GroundCheck::unverified("`run` is called at `b.py:3`")),
        };
        set.findings[0].apply_review(review.clone());
        let report = Report::of_findings(set.findings.clone());
        assert!(report.findings[0].asserted);
        assert_eq!(left_out(&report), 1);
        assert_eq!(Decisions::default().add_baseline(&report).unwrap(), 0);

        // An earlier chennai kept no check, and nothing shows that one was made.
        review.check = None;
        set.findings[0].apply_review(review);
        let report = Report::of_findings(set.findings.clone());
        assert_eq!((report.findings[0].asserted, Decisions::default().add_baseline(&report).unwrap()), (true, 0));
    }

    #[test]
    fn decisions_and_reports_of_a_project_are_refused() {
        let (dir, mut set) = project(CODE);
        apply(&mut set, &[], dir.path().to_str());
        let mut decisions = Decisions::default();
        decisions.decide(&set.findings[0], triage(TriageState::Dismissed)).unwrap();
        let path = Decisions::path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        decisions.write_baseline(&path).unwrap();
        assert!(Decisions::load(dir.path()).unwrap_err().contains("not written by chennai"));

        let report = dir.path().join("report.json");
        assert!(own_report(&report).unwrap_err().contains("run chennai scan first"));
        std::fs::write(&report, "{}").unwrap();
        assert!(own_report(&report).unwrap_err().contains("not written by chennai"));
        assert!(Decisions::parse("{\"schema\":\"x\",\"decisions\":{}}").is_err());
    }

    #[test]
    fn a_finding_is_named_by_the_start_of_its_id() {
        let (_dir, set) = project(CODE);
        let id = set.findings[0].id.clone();
        let report = Report::of_findings(set.findings);
        assert_eq!(find(&report, &id[2..8]).unwrap().id, id);
        assert!(find(&report, "zz").is_err());
        let twice = Report::of_findings(vec![report.findings[0].clone(), report.findings[0].clone()]);
        assert!(find(&twice, &id).unwrap_err().contains("2 findings"));
    }
}
