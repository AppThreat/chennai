//! Structured security finding types, report rendering, and token usage ledger.
//!
//! A [`Finding`] is a claimed weakness with source and sink locations, the [`Proof`] that says
//! what an analyzer made of the claim, and a confidence that follows from it. [`FindingSet`]
//! merges and ranks findings and renders them as Markdown or JSON.
//! [`TokenLedger`] aggregates per-run token usage for the one-line cost summary.
//!
//! [`LedgerSnapshot`] captures a point-in-time copy of the ledger so that
//! [`LedgerDelta`] can compute token/time differences between two snapshots.
//! [`RunProfile`] accumulates per-segment timing and token data for orchestrated runs,
//! giving visibility into each sub-agent's cost and wall-clock duration.

use super::cwe::cwe_family;
use super::fingerprint::{fingerprint, relative_file};
use super::record::{Rating, Reproduction, ReproductionState, Review, Scope, StageStatus, Verdict};
use super::triage::Triage;
use super::proof::{FlowPath, Proof, ProofKind, ProofState, shown_by_data_flow};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Confirmed,
    Plausible,
    Low,
}

// ---------------------------------------------------------------------------
// Location & Finding
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Location {
    pub file: String,
    pub line: Option<u32>,
    pub tag: Option<String>,
}

/// Who found a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    Rules,
    /// An audit or another agent, and the rules do not have it.
    Agent,
    /// A fuzz run, which made the code fail.
    Fuzz,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// `F-` and the start of the fingerprint.
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub fingerprint: String,
    pub title: String,
    pub severity: Severity,
    pub cwe: Option<String>,
    pub confidence: Confidence,
    /// Whether reports show the finding and the benchmark judges it. See [`asserted`].
    #[serde(default)]
    pub asserted: bool,
    pub source: Location,
    pub sink: Location,
    /// Further places from which input reaches the same sink.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_sources: Vec<Location>,
    /// Further places with the same fingerprint, such as a statement that is repeated.
    #[serde(default)]
    pub other_sinks: Vec<OtherSink>,
    pub proof: Proof,
    /// Sanitizer/validation routines the agent checked and found absent (or present).
    #[serde(default)]
    pub sanitizers_checked: Vec<String>,
    /// The analysis tool(s) that produced the evidence, e.g. "atom_flows, atom_callsites".
    #[serde(default)]
    pub grounded_by: Option<String>,
    /// Who found it. Agents write it with their findings, and a finding without it is of the rules.
    /// See [`Finding::origin`] for a record that was kept without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    pub remediation: Option<String>,
    /// What the refuter made of it. `None` when no refuter ran.
    #[serde(default)]
    pub review: Option<Review>,
    #[serde(default)]
    pub reproduction: Option<Reproduction>,
    #[serde(default)]
    pub rating: Option<Rating>,
    /// The id of the group of findings with the same root cause.
    #[serde(default)]
    pub group: Option<String>,
    /// Only findings of the project itself are asserted.
    #[serde(default)]
    pub scope: Scope,
    /// What a person decided about it. Set in every run from the stored decisions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<Triage>,
    /// Names the code of the finding, so that a decision about it ends when the code changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_digest: Option<String>,
}

/// Another place of a merged finding, with the state of its own proof.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OtherSink {
    pub file: String,
    pub line: Option<u32>,
    pub tag: Option<String>,
    pub state: ProofState,
}

/// A proven finding is asserted. One that only a pattern matched, or that could not be checked,
/// is asserted unless its confidence is low.
pub fn asserted(state: ProofState, confidence: &Confidence) -> bool {
    match state {
        ProofState::Proven => true,
        ProofState::Matched | ProofState::Error | ProofState::NotAssessed => *confidence != Confidence::Low,
        ProofState::Refuted | ProofState::Mismatch => false,
    }
}

/// How good a proof is as a reason to keep one record of a finding over another. An answer from
/// an analyzer stands against a later submission that nothing checked.
///
/// A match of a pattern is no answer of an analyzer, so a proof and a refutation go before it.
/// It goes before a mismatch, which says that a claimed path is not the one the analyzer found
/// and nothing about what is written at the place, and before a claim that nothing checked,
/// because a rule did read the code and every run repeats it.
fn proof_rank(state: ProofState) -> u8 {
    match state {
        ProofState::Proven => 0,
        ProofState::Refuted => 1,
        ProofState::Matched => 2,
        ProofState::Mismatch => 3,
        ProofState::NotAssessed => 4,
        ProofState::Error => 5,
    }
}

/// [`proof_rank`] of a finding. Finding no path says nothing about a weakness that a data flow
/// cannot show, such as a weak cipher, so it does not go before a match of the pattern for it.
/// A match with low confidence is a guess of a rule, which takes the place of nothing else.
fn finding_rank(finding: &Finding) -> u8 {
    let unshowable = finding.proof.kind == ProofKind::Dataflow
        && finding.cwe.as_deref().is_some_and(|cwe| !shown_by_data_flow(cwe));
    match finding.proof.state {
        ProofState::Refuted if unshowable => proof_rank(ProofState::Mismatch),
        ProofState::Matched if finding.confidence == Confidence::Low => proof_rank(ProofState::Error) + 1,
        state => proof_rank(state),
    }
}

/// The analyzer that the rules of chennai name in a proof.
pub const OWN_ANALYZER: &str = "chennai";

/// Give a finding of an earlier chennai the state it has now. Those versions called a match of
/// their own rules proven. The fingerprint stays, so what a person decided about it stays.
pub(crate) fn regrade_record(record: &mut serde_json::Value) {
    regrade_match(record);
    // An earlier chennai dismissed what the refuter refuted without a check of the ground.
    let unchecked = record["review"]["verdict"] == "refuted" && record["review"].get("check").is_none();
    if unchecked && let Ok(mut finding) = serde_json::from_value::<Finding>(record.clone()) {
        finding.restore_confidence();
        record["confidence"] = serde_json::json!(finding.confidence);
        record["asserted"] = finding.asserted.into();
    }
}

fn regrade_match(record: &mut serde_json::Value) {
    let proof = &record["proof"];
    let ours = proof["kind"] == "evidence" && proof["state"] == "proven" && proof["analyzer"]["name"] == OWN_ANALYZER;
    if !ours {
        return;
    }
    record["proof"]["state"] = "matched".into();
    for other in record["other_sinks"].as_array_mut().into_iter().flatten() {
        if other["state"] == "proven" {
            other["state"] = "matched".into();
        }
    }
    if record["confidence"] == "Confirmed" {
        record["confidence"] = "Plausible".into();
    }
    if record["confidence"] == "Low" && record["asserted"] == true {
        record["asserted"] = false.into();
    }
}

impl Finding {
    /// Who found it. A record from before findings said so shows it by the evidence of the rules.
    pub fn origin(&self) -> Origin {
        self.origin.unwrap_or_else(|| {
            let by = self.grounded_by.as_deref().unwrap_or("");
            // Lists used to put `audit, ` before what an agent's finding, or one they took for it, said.
            let by = by.strip_prefix("audit, ").unwrap_or(by);
            if by.starts_with("the rule ") { Origin::Rules } else { Origin::Agent }
        })
    }

    /// Whether the finding is dismissed: by a rule of the threat model, or by the refuter on a ground
    /// that code confirmed.
    pub fn refuted(&self) -> bool {
        self.review.as_ref().is_some_and(Review::dismisses)
    }

    /// Whether the refuter refuted the finding on a ground that nothing confirmed. It then stands as if
    /// it had not been refuted, and a person has to decide.
    pub fn disputed(&self) -> bool {
        self.review.as_ref().is_some_and(|r| r.verdict == Verdict::Refuted && !r.dismisses())
    }

    /// Whether the review reached an answer.
    pub fn reviewed(&self) -> bool {
        self.review.as_ref().is_some_and(|r| r.verdict != Verdict::NotAssessed)
    }

    /// Record what the review made of the finding. One that is refuted on a confirmed ground is not
    /// asserted.
    pub fn apply_review(&mut self, review: Review) {
        self.review = Some(review);
        self.cap_confidence();
    }

    /// Undo what a refutation that no longer counts did to the confidence. Only asserted findings are
    /// reviewed, and what they were claimed with is not kept, so they become plausible.
    pub fn restore_confidence(&mut self) {
        if self.disputed() && self.confidence == Confidence::Low {
            self.confidence = Confidence::Plausible;
        }
        self.cap_confidence();
    }

    /// Derive what follows from the proof: the confidence it allows, `asserted`, the fingerprint
    /// and the id. Files inside the source root are then named relative to it.
    pub fn settle(&mut self, source_root: Option<&str>) {
        self.cap_confidence();
        self.fingerprint = fingerprint(self, source_root);
        self.id = format!("F-{}", &self.fingerprint["v1:".len()..][..16]);
        self.source.file = relative_file(source_root, &self.source.file);
        self.sink.file = relative_file(source_root, &self.sink.file);
        let vendored = |file: &str| super::scope::is_dependency(source_root, file);
        if vendored(&self.sink.file) && vendored(&self.source.file) {
            self.set_scope(Scope::Dependency);
        }
    }

    pub fn set_scope(&mut self, scope: Scope) {
        self.scope = scope;
        self.cap_confidence();
    }

    pub fn set_triage(&mut self, triage: Option<Triage>) {
        self.triage = triage;
        self.cap_confidence();
    }

    /// Whether only the decision of a person keeps the finding out of the reports.
    pub fn set_aside(&self) -> bool {
        self.triage.as_ref().is_some_and(Triage::hides) && self.stands()
    }

    /// Whether the finding would be asserted if nobody had decided about it.
    fn stands(&self) -> bool {
        self.scope == Scope::Project && !self.refuted() && asserted(self.proof.state, &self.confidence)
    }

    fn cap_confidence(&mut self) {
        match self.proof.state {
            ProofState::Proven => {}
            ProofState::Matched | ProofState::Error | ProofState::NotAssessed => {
                if self.confidence == Confidence::Confirmed {
                    self.confidence = Confidence::Plausible;
                }
            }
            ProofState::Refuted | ProofState::Mismatch => self.confidence = Confidence::Low,
        }
        if self.refuted() {
            self.confidence = Confidence::Low;
        }
        self.asserted = self.stands() && !self.set_aside();
    }

    /// Read a persisted finding. One written by chennai 1.x was never checked against its claim,
    /// so its `verified` flag counts for nothing and it loads as not assessed.
    fn from_record(mut record: serde_json::Value, source_root: Option<&str>) -> Option<Self> {
        regrade_record(&mut record);
        let proof = record.get_mut("proof")?;
        if proof.get("state").is_none() {
            let expr = proof.get("expr").and_then(|v| v.as_str()).unwrap_or_default();
            let unchecked = Proof::without_witness(
                ProofKind::Dataflow,
                ProofState::NotAssessed,
                expr,
                "recorded by chennai 1.x, which did not check the proof against the claim",
                None,
            );
            *proof = serde_json::to_value(unchecked).ok()?;
        }
        let mut finding: Finding = serde_json::from_value(record).ok()?;
        if finding.scope == Scope::OutsideChange {
            // Which findings a change touches is decided in every run.
            finding.scope = Scope::Project;
        }
        // So are the decisions that count.
        finding.triage = None;
        if finding.review.as_ref().is_some_and(|r| r.check.is_none()) {
            finding.restore_confidence();
        }
        // And so are the rules of the threat model, which can be gone. What they dismissed was asserted.
        if finding.review.as_ref().is_some_and(Review::is_of_a_rule) {
            finding.review = None;
            if finding.confidence == Confidence::Low {
                finding.confidence = Confidence::Plausible;
            }
        }
        if finding.fingerprint.is_empty() {
            finding.settle(source_root);
        } else {
            finding.cap_confidence();
        }
        Some(finding)
    }

    /// Whether `self` is the record to keep of the two. The trailing fields only make the choice
    /// independent of the order of submission.
    fn beats(&self, other: &Finding) -> bool {
        let key = |f: &Finding| (finding_rank(f), f.severity.clone(), f.confidence.clone());
        let tie = |f: &Finding| {
            (f.sink.file.clone(), f.sink.line, f.title.clone(), f.proof.reference.clone())
        };
        (key(self), tie(self)) < (key(other), tie(other))
    }

    /// The same fingerprint, or the same CWE family at the same source and sink lines.
    pub(crate) fn is_same(&self, other: &Finding) -> bool {
        let family = |f: &Finding| f.cwe.as_deref().map(cwe_family);
        self.fingerprint == other.fingerprint
            || (self.sink.line.is_some()
                && family(self) == family(other)
                && self.sources().any(|own| other.sources().any(|theirs| own == theirs))
                && (&self.sink.file, self.sink.line) == (&other.sink.file, other.sink.line))
    }

    /// The places that the value comes from.
    fn sources(&self) -> impl Iterator<Item = (&str, Option<u32>)> {
        std::iter::once(&self.source).chain(&self.other_sources).map(|s| (s.file.as_str(), s.line))
    }

    /// The places where the finding says the weakness takes effect.
    fn places(&self) -> impl Iterator<Item = (&str, Option<u32>)> {
        std::iter::once((self.sink.file.as_str(), self.sink.line))
            .chain(self.other_sinks.iter().map(|s| (s.file.as_str(), s.line)))
    }

    /// Whether what was reviewed for `self` includes every place `other` claims.
    fn covers(&self, other: &Finding) -> bool {
        let witness_end = |f: &Finding| {
            let step = f.proof.witness.as_ref()?.steps.last()?;
            Some((step.file.clone(), step.line))
        };
        other.places().all(|place| self.places().any(|own| own == place))
            || (other.other_sinks.is_empty()
                && witness_end(self).is_some()
                && witness_end(self) == witness_end(other))
    }

    /// Carry what the verification stages recorded for `other`, a record of the same finding, over
    /// to `self`. A refutation stays with the finding however it is reported again. Only a place
    /// that the review did not see opens it again.
    fn inherit(&mut self, other: &Finding) {
        // What the rules have too is theirs, whichever of the two records is kept.
        if self.origin() != other.origin() {
            self.origin = Some(Origin::Rules);
        }
        let strength = |f: &Finding| match f.review.as_ref().map(|r| r.verdict) {
            Some(Verdict::Refuted) if f.refuted() => 4,
            Some(Verdict::Upheld) => 3,
            Some(Verdict::Refuted) => 2,
            Some(Verdict::NotAssessed) => 1,
            None => 0,
        };
        let (reviewed, unreviewed): (&Finding, &Finding) = if strength(other) > strength(self) {
            (other, self)
        } else {
            (self, other)
        };
        let mut review = reviewed.review.clone();
        let mut confidence = None;
        if reviewed.reviewed() && !unreviewed.reviewed() && !reviewed.covers(unreviewed) {
            review = Some(Review {
                verdict: Verdict::NotAssessed,
                ground: None,
                reason: "the finding was reported again at a place the review did not see".into(),
                citations: Vec::new(),
                check: None,
            });
            confidence = Some(unreviewed.confidence.clone());
        }
        let reproduced = |r: &Option<Reproduction>| {
            r.as_ref().is_some_and(|r| r.state == ReproductionState::Reproduced)
        };
        if self.reproduction.is_none() || reproduced(&other.reproduction) && !reproduced(&self.reproduction) {
            self.reproduction = other.reproduction.clone().or(self.reproduction.take());
        }
        if self.rating.is_none() && self.severity == other.severity {
            self.rating = other.rating.clone();
        }
        self.review = review;
        if let Some(confidence) = confidence {
            self.confidence = confidence;
        }
        self.cap_confidence();
    }

    /// Take over what `other`, a record of the same finding, knows about further sinks.
    fn absorb(&mut self, other: Finding) {
        if (&self.sink.file, self.sink.line) == (&other.sink.file, other.sink.line) {
            self.other_sources.extend(other.other_sources.iter().cloned().chain([other.source.clone()]));
            self.other_sources.sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
            self.other_sources.dedup_by(|a, b| (&a.file, a.line) == (&b.file, b.line));
            let own = (&self.source.file, self.source.line);
            self.other_sources.retain(|l| (&l.file, l.line) != own);
        }
        if self.fingerprint != other.fingerprint {
            return;
        }
        self.other_sinks.extend(other.other_sinks);
        self.other_sinks.push(OtherSink {
            file: other.sink.file,
            line: other.sink.line,
            tag: other.sink.tag,
            state: other.proof.state,
        });
        let own = (&self.sink.file, self.sink.line);
        self.other_sinks.retain(|l| (&l.file, l.line) != own);
        self.other_sinks.sort_by(|a, b| {
            (&a.file, a.line, proof_rank(a.state)).cmp(&(&b.file, b.line, proof_rank(b.state)))
        });
        self.other_sinks.dedup_by(|a, b| (&a.file, a.line) == (&b.file, b.line));
    }
}

// ---------------------------------------------------------------------------
// FindingSet
// ---------------------------------------------------------------------------

/// The paths an analyzer returned for an expression, all of them.
#[derive(Debug, Clone)]
pub struct CachedPaths {
    pub paths: Vec<FlowPath>,
    /// The source tags the paths start from.
    pub roots: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FindingSet {
    pub findings: Vec<Finding>,
    /// Complete answers by proof expression, so an expression runs once. The verdict is not
    /// cached, because it depends on the claim.
    pub proof_cache: HashMap<String, CachedPaths>,
}

impl FindingSet {
    pub fn new() -> Self {
        FindingSet {
            findings: Vec::new(),
            proof_cache: HashMap::new(),
        }
    }

    /// Add a settled finding, merging it with a record of the same one, and re-rank. Returns the
    /// record that was kept.
    pub fn add(&mut self, finding: Finding) -> Finding {
        let kept = match self.findings.iter().position(|f| f.is_same(&finding)) {
            Some(i) => {
                let existing = self.findings.remove(i);
                let (mut kept, dropped) = if finding.beats(&existing) {
                    (finding, existing)
                } else {
                    (existing, finding)
                };
                kept.inherit(&dropped);
                kept.absorb(dropped);
                kept
            }
            None => finding,
        };
        self.findings.push(kept.clone());
        self.rank();
        kept
    }

    /// Sort by severity (Critical first), then confidence (Confirmed first), then fingerprint.
    pub fn rank(&mut self) {
        self.findings.sort_by(|a, b| {
            (&a.severity, &a.confidence, &a.fingerprint).cmp(&(&b.severity, &b.confidence, &b.fingerprint))
        });
    }

    /// Return the number of findings with `Confirmed` confidence.
    pub fn confirmed_count(&self) -> usize {
        self.findings.iter().filter(|f| f.asserted && f.confidence == Confidence::Confirmed).count()
    }

    /// The findings reports leave out, counted by proof state, such as `2 refuted, 1 mismatch`.
    /// Empty when all are asserted.
    pub fn hidden_summary(&self) -> String {
        let refuted = self.findings.iter().filter(|f| f.refuted()).count();
        let set_aside = self.findings.iter().filter(|f| f.set_aside()).count();
        let states = [
            (ProofState::Matched, "matched only by a pattern"),
            (ProofState::Refuted, "refuted"),
            (ProofState::Mismatch, "mismatch"),
            (ProofState::Error, "error"),
            (ProofState::NotAssessed, "not assessed"),
        ];
        (refuted > 0)
            .then(|| format!("{refuted} refuted by review"))
            .into_iter()
            .chain((set_aside > 0).then(|| format!("{set_aside} set aside by a person")))
            .chain(states.iter().filter_map(|(state, name)| {
                let count = self
                    .findings
                    .iter()
                    .filter(|f| !f.asserted && !f.refuted() && !f.set_aside() && f.proof.state == *state)
                    .count();
                (count > 0).then(|| format!("{count} {name}"))
            }))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// All findings, asserted or not, with their counts.
    #[cfg(test)]
    pub fn render_json(&self) -> serde_json::Value {
        serde_json::json!({
            "findings": self.findings,
            "total": self.findings.len(),
            "confirmed": self.confirmed_count(),
        })
    }

    /// Load a FindingSet from `<source_root>/.chen/agent-state/findings.json`.
    /// The proof cache starts empty. Returns an empty set when the file is missing,
    /// unparseable or not written by chennai.
    pub fn load(source_root: Option<&str>) -> Self {
        let Some(root) = source_root else {
            return Self::new();
        };
        let path = crate::shared::places::agent_state(std::path::Path::new(root)).join("findings.json");
        Self::read(&path, source_root)
    }

    /// The findings in the file at `path`.
    pub(crate) fn read(path: &std::path::Path, source_root: Option<&str>) -> Self {
        let mut set = Self::new();
        let records: Vec<serde_json::Value> = super::seal::read(path)
            .and_then(|content| serde_json::from_str(&content).ok())
            .unwrap_or_default();
        for finding in records.into_iter().filter_map(|r| Finding::from_record(r, source_root)) {
            set.add(finding);
        }
        set
    }
}

impl Default for FindingSet {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// TokenLedger
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct TokenLedger {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    /// Number of provider turns (each `record_usage` call increments this).
    pub turns: u64,
    #[allow(dead_code)]
    pub per_tool: HashMap<String, u64>,
}

impl TokenLedger {
    pub fn record_usage(&mut self, input_tokens: u32, output_tokens: u32, cache_read_tokens: Option<u32>) {
        self.input += input_tokens as u64;
        self.output += output_tokens as u64;
        if let Some(cr) = cache_read_tokens {
            self.cache_read += cr as u64;
        }
        self.turns += 1;
    }

    /// One-line summary like `tokens: 1234 in / 567 out / 89 cache`.
    pub fn summary(&self) -> String {
        format!("tokens: {} in / {} out / {} cache", self.input, self.output, self.cache_read)
    }

    /// Capture a point-in-time snapshot of the current ledger state. Used to
    /// compute token deltas between two moments (e.g. before/after a sub-agent run).
    pub fn snapshot(&self) -> LedgerSnapshot {
        LedgerSnapshot {
            input: self.input,
            output: self.output,
            cache_read: self.cache_read,
            turns: self.turns,
        }
    }

    /// Compute the token and turn difference between an earlier snapshot and the
    /// current ledger state.
    pub fn delta_since(&self, earlier: &LedgerSnapshot) -> LedgerDelta {
        LedgerDelta {
            input: self.input.saturating_sub(earlier.input),
            output: self.output.saturating_sub(earlier.output),
            cache_read: self.cache_read.saturating_sub(earlier.cache_read),
            turns: self.turns.saturating_sub(earlier.turns),
        }
    }

    /// Total tokens (input + output + cache read).
    pub fn total_tokens(&self) -> u64 {
        self.input + self.output + self.cache_read
    }
}

// ---------------------------------------------------------------------------
// LedgerSnapshot & LedgerDelta
// ---------------------------------------------------------------------------

/// A point-in-time copy of [`TokenLedger`] counters. Cheap to create and compare,
/// used to attribute token usage to specific segments of a run.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LedgerSnapshot {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    /// Number of `record_usage` calls recorded as of this snapshot.
    pub turns: u64,
}

/// The difference between two [`LedgerSnapshot`]s — how many tokens and turns
/// were consumed during a segment of a run (e.g. one sub-agent invocation).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LedgerDelta {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub turns: u64,
}

impl LedgerDelta {
    /// Total tokens in this delta (input + output + cache read).
    pub fn total_tokens(&self) -> u64 {
        self.input + self.output + self.cache_read
    }

    /// Format a compact human-readable token count (e.g. "18.2k" for 18,200).
    pub fn format_tokens(total: u64) -> String {
        if total >= 1_000_000 {
            format!("{:.1}M", total as f64 / 1_000_000.0)
        } else if total >= 1_000 {
            format!("{:.1}k", total as f64 / 1_000.0)
        } else {
            total.to_string()
        }
    }

    /// Format as compact token summary like "18.2k tok".
    pub fn token_summary(&self) -> String {
        format!("{} tok", Self::format_tokens(self.total_tokens()))
    }

    /// Format as compact turn count like "12 turns".
    pub fn turn_summary(&self) -> String {
        format!("{} turns", self.turns)
    }
}

// ---------------------------------------------------------------------------
// RunProfile — per-segment cost accumulator for orchestrated runs
// ---------------------------------------------------------------------------

/// A single timed segment within an orchestrated run: one sub-agent invocation,
/// or the orchestrator's own turns.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSegment {
    /// Human-readable label (e.g. "orchestrator", "recon", "sink-hunter #2").
    pub label: String,
    /// Tokens consumed by this segment.
    pub tokens: LedgerDelta,
    /// Wall-clock time elapsed during this segment.
    pub elapsed: Duration,
    /// Turn count for this segment.
    pub turns: u64,
    /// Number of new findings added during this segment.
    pub findings_delta: usize,
    /// How the segment ended.
    #[serde(default)]
    pub status: StageStatus,
}

/// Accumulates per-segment timing, token, and finding data for an orchestrated run.
/// Empty for flat (non-orchestrated) runs — populated only when the orchestrator is active.
/// Shared across the orchestrator and sub-agents via `Arc<Mutex<RunProfile>>`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunProfile {
    pub segments: Vec<ProfileSegment>,
    /// Cumulative advisory budget warnings generated during the run.
    pub budget_warnings: Vec<String>,
}

impl RunProfile {
    /// Create a new empty profile.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a completed segment (e.g. after a sub-agent finishes).
    pub fn push_segment(&mut self, segment: ProfileSegment) {
        self.segments.push(segment);
    }

    /// Record a budget warning message for the end-of-run summary.
    pub fn push_budget_warning(&mut self, message: String) {
        self.budget_warnings.push(message);
    }

    /// Total tokens across all segments.
    pub fn total_tokens(&self) -> u64 {
        self.segments.iter().map(|s| s.tokens.total_tokens()).sum()
    }

    /// Total turns across all segments.
    pub fn total_turns(&self) -> u64 {
        self.segments.iter().map(|s| s.turns).sum()
    }

    /// Total wall-clock time across all segments.
    pub fn total_elapsed(&self) -> Duration {
        self.segments.iter().fold(Duration::ZERO, |acc, s| acc + s.elapsed)
    }

    /// Total findings across all segments.
    pub fn total_findings(&self) -> usize {
        self.segments.iter().map(|s| s.findings_delta).sum()
    }

    /// Render a compact per-segment table for the end-of-run summary.
    /// Returns an empty string if there are no segments and no budget warnings.
    pub fn render_report(&self) -> String {
        if self.segments.is_empty() && self.budget_warnings.is_empty() {
            return String::new();
        }
        let mut out = String::from("\n─── Run Profile ───\n");
        out.push_str(&format!(
            "{:<20} {:>10} {:>8} {:>8}  {:>9}  {}\n",
            "Role", "Tokens", "Turns", "Findings", "Duration", "Done?"
        ));
        out.push_str(&format!(
            "{:<20} {:>10} {:>8} {:>8}  {:>9}  {}\n",
            "────", "──────", "────", "───────", "─────────", "─────"
        ));
        for seg in &self.segments {
            let dur = format_duration(seg.elapsed);
            let status = if seg.status.is_completed() { "✓" } else { "✗" };
            out.push_str(&format!(
                "{:<20} {:>10} {:>8} {:>8}  {:>9}  {}\n",
                seg.label,
                seg.tokens.token_summary(),
                seg.turns,
                seg.findings_delta,
                dur,
                status,
            ));
        }
        out.push_str(&format!(
            "{:<20} {:>10} {:>8} {:>8}  {:>9}\n",
            "────", "──────", "────", "───────", "─────────"
        ));
        out.push_str(&format!(
            "{:<20} {:>10} {:>8} {:>8}  {:>9}\n",
            "TOTAL",
            LedgerDelta::format_tokens(self.total_tokens()) + " tok",
            self.total_turns(),
            self.total_findings(),
            format_duration(self.total_elapsed()),
        ));
        if !self.budget_warnings.is_empty() {
            out.push_str("\nBudget advisories:\n");
            for w in &self.budget_warnings {
                out.push_str(&format!("  ⚠ {w}\n"));
            }
        }
        out
    }

    /// Render as a JSON value for persistence.
    pub fn to_json(&self) -> serde_json::Value {
        let segments: Vec<serde_json::Value> = self.segments.iter().map(|s| {
            serde_json::json!({
                "label": s.label,
                "tokens": {
                    "input": s.tokens.input,
                    "output": s.tokens.output,
                    "cache_read": s.tokens.cache_read,
                    "total": s.tokens.total_tokens(),
                },
                "turns": s.turns,
                "findings_delta": s.findings_delta,
                "elapsed_secs": s.elapsed.as_secs_f64(),
                "completed": s.status.is_completed(),
            })
        }).collect();
        serde_json::json!({
            "segments": segments,
            "totals": {
                "tokens": self.total_tokens(),
                "turns": self.total_turns(),
                "findings": self.total_findings(),
                "elapsed_secs": self.total_elapsed().as_secs_f64(),
            },
            "budget_warnings": self.budget_warnings,
        })
    }

    /// Persist to `<source_root>/.chen/agent-state/profile.json`.
    pub fn save(&self, source_root: Option<&str>) -> Result<(), String> {
        let base = source_root.ok_or("no source root configured")?;
        let dir = crate::shared::places::agent_state(std::path::Path::new(base));
        std::fs::create_dir_all(&dir).map_err(|e| format!("create agent-state dir: {e}"))?;
        let json = serde_json::to_string_pretty(&self.to_json())
            .map_err(|e| format!("serialize profile: {e}"))?;
        super::seal::write(&dir.join("profile.json"), &json)
            .map_err(|e| format!("write profile: {e}"))?;
        Ok(())
    }
}

/// Format a [`Duration`] as a compact human-readable string (e.g. "1m40s", "45s").
pub fn format_duration(dur: Duration) -> String {
    let total_secs = dur.as_secs();
    let mins = total_secs / 60;
    let secs = total_secs % 60;
    if mins > 0 {
        format!("{}m{}s", mins, secs)
    } else {
        format!("{}s", secs)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// AuditProgress — persisted stage-completion tracking for --resume
// ---------------------------------------------------------------------------

/// Records which audit stages have completed, persisted to
/// `<source_root>/.chen/agent-state/audit-progress.json` so a killed or
/// interrupted run can be resumed from the last successful stage.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuditProgress {
    /// Names of stages that completed normally (end_turn), NOT merely truncated.
    pub completed_stages: Vec<String>,
}

impl AuditProgress {
    /// Create a new empty progress record.
    #[cfg(test)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark a stage as completed and persist immediately.
    pub fn mark_completed(&mut self, stage_name: &str, source_root: Option<&str>) -> Result<(), String> {
        if !self.completed_stages.contains(&stage_name.to_string()) {
            self.completed_stages.push(stage_name.to_string());
        }
        self.save(source_root)
    }

    /// Check whether a stage has already been completed.
    pub fn is_completed(&self, stage_name: &str) -> bool {
        self.completed_stages.iter().any(|s| s == stage_name)
    }

    /// Persist to `<source_root>/.chen/agent-state/audit-progress.json`.
    pub fn save(&self, source_root: Option<&str>) -> Result<(), String> {
        let base = source_root.ok_or("no source root configured")?;
        let dir = crate::shared::places::agent_state(std::path::Path::new(base));
        std::fs::create_dir_all(&dir).map_err(|e| format!("create agent-state dir: {e}"))?;
        let path = dir.join("audit-progress.json");
        let json = serde_json::to_string_pretty(self).map_err(|e| format!("serialize audit progress: {e}"))?;
        super::seal::write(&path, &json).map_err(|e| format!("write audit progress: {e}"))?;
        Ok(())
    }

    /// Load from `<source_root>/.chen/agent-state/audit-progress.json`.
    /// Returns an empty record when the file is missing, unparseable or not written
    /// by chennai.
    pub fn load(source_root: Option<&str>) -> Self {
        match source_root {
            Some(s) => Self::read(&crate::shared::places::agent_state(std::path::Path::new(s)).join("audit-progress.json")),
            None => Self::default(),
        }
    }

    /// The progress in the file at `path`.
    pub(crate) fn read(path: &std::path::Path) -> Self {
        super::seal::read(path).and_then(|c| serde_json::from_str(&c).ok()).unwrap_or_default()
    }
}

/// Parse a [`Severity`] from a case-insensitive string.
pub fn parse_severity(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        "info" => Severity::Info,
        _ => Severity::Medium,
    }
}

/// Parse a [`Confidence`] from a case-insensitive string.
pub fn parse_confidence(s: &str) -> Confidence {
    match s.to_ascii_lowercase().as_str() {
        "confirmed" => Confidence::Confirmed,
        "plausible" => Confidence::Plausible,
        "low" => Confidence::Low,
        _ => Confidence::Low,
    }
}

/// Parse a [`Location`] from an optional JSON sub-object.
pub fn parse_location(val: Option<&serde_json::Value>) -> Result<Location, String> {
    let obj = val.ok_or("missing location")?;
    let file = obj.get("file").and_then(|v| v.as_str()).ok_or("location requires 'file'")?;
    Ok(Location {
        file: file.to_string(),
        line: obj.get("line").and_then(|v| v.as_u64()).filter(|n| *n > 0).map(|v| v as u32),
        tag: obj.get("tag").and_then(|v| v.as_str()).map(String::from),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::proof::FlowStep;
    use crate::agent::process_note::ProcessNote;
    use crate::agent::fingerprint::fingerprint;

    fn fingerprint_of(finding: &Finding) -> String {
        fingerprint(finding, None)
    }

    fn proof(state: ProofState) -> Proof {
        Proof::without_witness(ProofKind::Dataflow, state, "sink.reachableByFlows(source)", "why", None)
    }

    /// A settled finding with its CWE, lines and proof state chosen by the test.
    fn finding(
        severity: Severity,
        confidence: Confidence,
        cwe: &str,
        sink_file: &str,
        sink_line: u32,
        state: ProofState,
    ) -> Finding {
        let mut f = Finding {
            id: String::new(),
            fingerprint: String::new(),
            title: format!("{sink_file}:{sink_line} {}", state.words()),
            severity,
            cwe: Some(cwe.into()),
            confidence,
            asserted: false,
            source: Location { file: "src/input.rs".into(), line: Some(1), tag: Some("cli".into()) },
            sink: Location { file: sink_file.into(), line: Some(sink_line), tag: None },
            other_sources: Vec::new(),
            other_sinks: vec![],
            proof: proof(state),
            sanitizers_checked: vec!["escapeHtml".into()],
            grounded_by: Some("atom_reaches".into()),
            origin: None,
            remediation: Some("Use safe API".into()),
            review: None,
            reproduction: None,
            rating: None,
            group: None,
            scope: Default::default(),
            triage: None,
            code_digest: None,
        };
        f.settle(None);
        f
    }

    fn proven(sink_file: &str, sink_line: u32) -> Finding {
        finding(Severity::High, Confidence::Confirmed, "CWE-22", sink_file, sink_line, ProofState::Proven)
    }

    #[test]
    fn finding_serde_roundtrip() {
        let f = proven("src/exec.rs", 42);
        let json = serde_json::to_value(&f).unwrap();
        let again: Finding = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(&again).unwrap(), json);
    }

    #[test]
    fn confidence_follows_the_proof() {
        use Confidence::{Confirmed, Low, Plausible};
        for (state, claimed, kept, shown) in [
            (ProofState::Proven, Confirmed, Confirmed, true),
            (ProofState::Proven, Low, Low, true),
            (ProofState::Matched, Confirmed, Plausible, true),
            (ProofState::Matched, Plausible, Plausible, true),
            (ProofState::Matched, Low, Low, false),
            (ProofState::Error, Confirmed, Plausible, true),
            (ProofState::NotAssessed, Confirmed, Plausible, true),
            (ProofState::NotAssessed, Low, Low, false),
            (ProofState::Refuted, Confirmed, Low, false),
            (ProofState::Mismatch, Plausible, Low, false),
        ] {
            let f = finding(Severity::High, claimed, "CWE-89", "a.py", 3, state);
            assert_eq!((f.confidence, f.asserted), (kept, shown), "{state:?}");
        }
    }

    #[test]
    fn another_source_of_a_known_finding_is_the_same_finding() {
        let mut set = FindingSet::new();
        let mut known = finding(Severity::High, Confidence::Plausible, "CWE-89", "a.py", 3, ProofState::Proven);
        let mut again = known.clone();
        known.other_sources = vec![Location { line: Some(77), ..known.source.clone() }];
        again.source.line = Some(77);
        again.fingerprint = "another".into();
        set.add(known);
        set.add(again.clone());
        assert_eq!(set.findings.len(), 1);
        again.source.line = Some(78);
        again.fingerprint = "third".into();
        set.add(again);
        assert_eq!(set.findings.len(), 2);
    }

    #[test]
    fn one_line_keeps_one_record_with_the_better_proof() {
        let records = [
            finding(Severity::Critical, Confidence::Confirmed, "CWE-89", "a.py", 3, ProofState::Refuted),
            finding(Severity::Low, Confidence::Confirmed, "CWE-564", "a.py", 3, ProofState::Proven),
            finding(Severity::High, Confidence::Confirmed, "CWE-89", "a.py", 3, ProofState::Error),
        ];
        for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2]] {
            let mut set = FindingSet::new();
            for i in order {
                set.add(records[i].clone());
            }
            assert_eq!(set.findings.len(), 1);
            assert_eq!(set.findings[0].proof.state, ProofState::Proven);
            assert!(set.findings[0].other_sinks.is_empty());
        }
    }

    #[test]
    fn a_match_goes_after_what_an_analyzer_answered_and_before_what_nothing_checked() {
        let kept = |cwe: &str, others: ProofState| {
            let at = |state| finding(Severity::High, Confidence::Plausible, cwe, "a.py", 3, state);
            let mut states = Vec::new();
            for pair in [[ProofState::Matched, others], [others, ProofState::Matched]] {
                let mut set = FindingSet::new();
                pair.into_iter().for_each(|s| {
                    set.add(at(s));
                });
                states.push(set.findings[0].proof.state);
            }
            assert_eq!(states[0], states[1]);
            states[0]
        };
        for stronger in [ProofState::Proven, ProofState::Refuted] {
            assert_eq!(kept("CWE-89", stronger), stronger);
        }
        for weaker in [ProofState::Mismatch, ProofState::NotAssessed, ProofState::Error] {
            assert_eq!(kept("CWE-89", weaker), ProofState::Matched);
        }
        // A data flow cannot show a weak cipher, so finding no path does not speak against the pattern.
        assert_eq!(kept("CWE-327", ProofState::Refuted), ProofState::Matched);
        assert_eq!(kept("CWE-327", ProofState::Proven), ProofState::Proven);
    }

    #[test]
    fn a_guess_of_a_rule_does_not_hide_a_claim_on_the_same_line() {
        let claim = || finding(Severity::Medium, Confidence::Plausible, "CWE-89", "a.py", 3, ProofState::NotAssessed);
        let guess = || finding(Severity::High, Confidence::Low, "CWE-89", "a.py", 3, ProofState::Matched);
        for pair in [[claim(), guess()], [guess(), claim()]] {
            let mut set = FindingSet::new();
            pair.into_iter().for_each(|f| {
                set.add(f);
            });
            assert_eq!(set.findings.len(), 1);
            assert_eq!((set.findings[0].proof.state, set.findings[0].asserted), (ProofState::NotAssessed, true));
        }
    }

    #[test]
    fn a_match_that_was_recorded_as_proven_loads_as_matched_and_keeps_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join(".chen").join("agent-state");
        std::fs::create_dir_all(&state).unwrap();
        let record = |line: u32, confidence: Confidence, analyzer: &str| {
            let mut f = finding(Severity::High, Confidence::Plausible, "CWE-295", "a.py", line, ProofState::Proven);
            f.confidence = confidence;
            f.proof.kind = ProofKind::Evidence;
            // Without code to read, the reference keeps the findings apart.
            f.proof.reference = format!("record {line}");
            f.proof.analyzer =
                Some(crate::agent::proof::Analyzer { name: analyzer.into(), version: None, roots: Vec::new() });
            f.settle(None);
            (serde_json::to_value(&f).unwrap(), f.fingerprint)
        };
        let records = [
            record(3, Confidence::Plausible, "chennai"),
            record(30, Confidence::Low, "chennai"),
            record(60, Confidence::Low, "atom"),
        ];
        let all: Vec<_> = records.iter().map(|r| r.0.clone()).collect();
        let path = state.join("findings.json");
        crate::agent::seal::write_sealed(&path, &serde_json::to_string(&all).unwrap()).unwrap();

        let loaded = FindingSet::load(dir.path().to_str());
        let of = |line| loaded.findings.iter().find(|f| f.sink.line == Some(line)).unwrap();
        assert_eq!((of(3).proof.state, of(3).asserted), (ProofState::Matched, true));
        assert_eq!((of(30).proof.state, of(30).asserted), (ProofState::Matched, false));
        assert_eq!((of(60).proof.state, of(60).asserted), (ProofState::Proven, true));
        for (line, (_, fingerprint)) in [3, 30, 60].into_iter().zip(&records) {
            assert_eq!(&of(line).fingerprint, fingerprint);
            // The state takes no part in the name, so a decision about the finding stays.
            assert_eq!(&fingerprint_of(of(line)), fingerprint);
        }
    }

    #[test]
    fn two_cwes_on_one_line_stay_separate() {
        let mut set = FindingSet::new();
        set.add(finding(Severity::High, Confidence::Confirmed, "CWE-89", "a.py", 3, ProofState::Proven));
        set.add(finding(Severity::High, Confidence::Confirmed, "CWE-78", "a.py", 3, ProofState::Proven));
        assert_eq!(set.findings.len(), 2);
    }

    #[test]
    fn equal_code_on_two_lines_is_one_finding_with_both_sinks() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.py"), "q = input()\nrun(q)\nrun(q)\n").unwrap();
        let at = |line: u32| {
            let mut f = proven("a.py", line);
            f.source = Location { file: "a.py".into(), line: Some(1), tag: None };
            f.settle(dir.path().to_str());
            f
        };
        for order in [[2, 3], [3, 2]] {
            let mut set = FindingSet::new();
            for line in order {
                set.add(at(line));
            }
            assert_eq!(set.findings.len(), 1);
            assert_eq!(set.findings[0].sink.line, Some(2));
            let others: Vec<_> = set.findings[0].other_sinks.iter().map(|l| (l.line, l.state)).collect();
            assert_eq!(others, [(Some(3), ProofState::Proven)]);
        }
    }

    #[test]
    fn a_merged_sink_keeps_the_state_of_its_own_proof() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.py"), "run(q)\nrun(q)\n").unwrap();
        let at = |line: u32, state: ProofState| {
            let mut f = finding(Severity::High, Confidence::Confirmed, "CWE-78", "a.py", line, state);
            f.source = f.sink.clone();
            f.settle(dir.path().to_str());
            f
        };
        let mut set = FindingSet::new();
        set.add(at(1, ProofState::Refuted));
        set.add(at(2, ProofState::Proven));
        assert_eq!(set.findings.len(), 1);
        let f = &set.findings[0];
        assert_eq!((f.sink.line, f.proof.state), (Some(2), ProofState::Proven));
        assert_eq!((f.other_sinks[0].line, f.other_sinks[0].state), (Some(1), ProofState::Refuted));
        assert!(set.render_markdown().contains("`a.py`:1 (refuted"), "{}", set.render_markdown());
    }

    #[test]
    fn evidence_records_about_one_binary_stay_apart() {
        let record = |id: &str| {
            let mut f = proven("bin/app", 1);
            f.source = Location { file: "bin/app".into(), line: None, tag: None };
            f.sink = f.source.clone();
            f.proof = Proof::without_witness(ProofKind::Evidence, ProofState::Proven, id, "found", None);
            f.settle(None);
            f
        };
        let mut set = FindingSet::new();
        set.add(record("nx-missing"));
        set.add(record("pie-missing"));
        set.add(record("nx-missing"));
        assert_eq!(set.findings.len(), 2);
    }

    fn refutation() -> Review {
        Review {
            verdict: Verdict::Refuted,
            ground: Some(crate::agent::record::RefutationGround::DeadCode),
            reason: "nothing calls it".into(),
            citations: vec![],
            check: Some(crate::agent::record::GroundCheck::verified("shown")),
        }
    }

    #[test]
    fn an_unverified_refutation_changes_nothing_but_the_note() {
        use crate::agent::record::GroundCheck;
        let unverified = || Review { check: Some(GroundCheck::unverified("a caller")), ..refutation() };
        let mut found = proven("a.rs", 5);
        let before = (found.asserted, found.confidence.clone(), found.severity.clone());
        found.apply_review(unverified());
        assert_eq!((found.asserted, found.confidence.clone(), found.severity.clone()), before);
        assert!(found.disputed() && !found.refuted());

        // A verified one wins over it, whichever of the two comes first.
        let mut dismissed = proven("a.rs", 5);
        dismissed.apply_review(refutation());
        for (a, b) in [(&found, &dismissed), (&dismissed, &found)] {
            let mut set = FindingSet::new();
            set.add(a.clone());
            set.add(b.clone());
            assert_eq!(set.findings.len(), 1);
            assert!(set.findings[0].refuted() && !set.findings[0].asserted);
        }
    }

    #[test]
    fn a_refuted_finding_is_not_asserted_and_reporting_it_again_changes_nothing() {
        let mut first = proven("a.rs", 5);
        first.apply_review(refutation());
        assert_eq!((first.asserted, first.confidence.clone()), (false, Confidence::Low));

        for order in [true, false] {
            let mut set = FindingSet::new();
            let (a, b) = (first.clone(), proven("a.rs", 5));
            if order {
                set.add(a);
                set.add(b);
            } else {
                set.add(b);
                set.add(a);
            }
            let kept = &set.findings[0];
            assert_eq!(set.findings.len(), 1);
            assert!(kept.refuted() && !kept.asserted, "{kept:?}");
            assert_eq!(kept.confidence, Confidence::Low);
            assert_eq!(set.hidden_summary(), "1 refuted by review");
        }
    }

    #[test]
    fn a_new_place_opens_a_refuted_finding_again() {
        let mut first = proven("a.rs", 5);
        first.apply_review(refutation());
        let mut second = proven("a.rs", 90);
        second.fingerprint = first.fingerprint.clone();
        let mut set = FindingSet::new();
        set.add(first);
        let kept = set.add(second);
        assert_eq!(kept.review.as_ref().map(|r| r.verdict), Some(Verdict::NotAssessed));
        assert!(kept.asserted && !kept.other_sinks.is_empty(), "{kept:?}");
        assert_eq!(kept.confidence, Confidence::Confirmed);
    }

    #[test]
    fn rank_orders_by_severity_then_confidence() {
        let mut set = FindingSet::new();
        set.add(finding(Severity::High, Confidence::Plausible, "CWE-22", "a", 1, ProofState::Proven));
        set.add(finding(Severity::High, Confidence::Confirmed, "CWE-22", "b", 2, ProofState::Proven));
        set.add(finding(Severity::Critical, Confidence::Low, "CWE-22", "c", 3, ProofState::Proven));
        let sinks: Vec<_> = set.findings.iter().map(|f| f.sink.file.as_str()).collect();
        assert_eq!(sinks, ["c", "b", "a"]);
    }

    // -----------------------------------------------------------------------
    // TokenLedger
    // -----------------------------------------------------------------------

    #[test]
    fn ledger_aggregates_multiple_usage_events() {
        let mut ledger = TokenLedger::default();
        ledger.record_usage(100, 50, Some(10));
        ledger.record_usage(200, 100, None);
        assert_eq!(ledger.input, 300);
        assert_eq!(ledger.output, 150);
        assert_eq!(ledger.cache_read, 10);
        assert!(ledger.summary().contains("300"));
        assert!(ledger.summary().contains("150"));
        assert!(ledger.summary().contains("10"));
    }

    #[test]
    fn empty_ledger_summary() {
        let ledger = TokenLedger::default();
        assert_eq!(ledger.summary(), "tokens: 0 in / 0 out / 0 cache");
    }

    // -----------------------------------------------------------------------
    // Parsing helpers
    // -----------------------------------------------------------------------

    #[test]
    fn parse_severity_is_case_insensitive() {
        assert_eq!(parse_severity("CRITICAL"), Severity::Critical);
        assert_eq!(parse_severity("High"), Severity::High);
        assert_eq!(parse_severity("medium"), Severity::Medium);
        assert_eq!(parse_severity("LOW"), Severity::Low);
        assert_eq!(parse_severity("Info"), Severity::Info);
        assert_eq!(parse_severity("unknown"), Severity::Medium);
    }

    #[test]
    fn parse_confidence_is_case_insensitive() {
        assert_eq!(parse_confidence("CONFIRMED"), Confidence::Confirmed);
        assert_eq!(parse_confidence("Plausible"), Confidence::Plausible);
        assert_eq!(parse_confidence("low"), Confidence::Low);
        assert_eq!(parse_confidence("unknown"), Confidence::Low);
    }

    #[test]
    fn markdown_says_the_state_and_shows_the_witness() {
        let mut f = proven("exec.rs", 42);
        let step = |file: &str, line| FlowStep {
            file: file.into(),
            line: Some(line),
            method: "m".into(),
            code: "run(q)".into(),
        };
        f.proof.witness = Some(FlowPath { id: None, steps: vec![step("in.rs", 1), step("exec.rs", 42)] });
        let mut set = FindingSet::new();
        set.add(f);
        let md = set.render_markdown_filtered(false);
        assert!(md.contains("**Severity:** High | **Confidence:** Confirmed"));
        assert!(md.contains("- **Proof:** proven: why"));
        assert!(md.contains("- **Witness:** in.rs:1 `run(q)` -> exec.rs:42 `run(q)` (2 steps)"));
        assert!(md.contains("Use safe API"));
        assert!(!md.contains("hidden"));
    }

    #[test]
    fn markdown_hides_and_counts_what_is_not_asserted() {
        let mut set = FindingSet::new();
        set.add(proven("shown.rs", 1));
        set.add(finding(Severity::High, Confidence::Confirmed, "CWE-22", "refuted.rs", 2, ProofState::Refuted));
        set.add(finding(Severity::High, Confidence::Confirmed, "CWE-22", "other.rs", 3, ProofState::Mismatch));
        set.add(finding(Severity::High, Confidence::Confirmed, "CWE-22", "unchecked.rs", 4, ProofState::Error));

        let md = set.render_markdown_filtered(false);
        assert!(md.contains("shown.rs") && md.contains("unchecked.rs"));
        assert!(md.contains("error (the analyzer failed, nothing is known)"));
        assert!(!md.contains("refuted.rs") && !md.contains("other.rs"));
        assert!(md.contains("2 finding(s) not asserted and hidden (1 refuted, 1 mismatch)"));

        let all = set.render_markdown();
        assert!(all.contains("refuted.rs") && all.contains("(not asserted)"));
        assert!(all.contains("refuted (no path found)"));
        assert_eq!(set.render_json()["total"], 4);
    }

    #[test]
    fn markdown_without_findings() {
        assert!(FindingSet::new().render_markdown().contains("No findings"));
    }

    // -----------------------------------------------------------------------
    // LedgerSnapshot / LedgerDelta
    // -----------------------------------------------------------------------

    #[test]
    fn snapshot_captures_ledger_state() {
        let mut ledger = TokenLedger::default();
        ledger.record_usage(100, 50, Some(10));
        ledger.record_usage(200, 100, None);
        let snap = ledger.snapshot();
        assert_eq!(snap.input, 300);
        assert_eq!(snap.output, 150);
        assert_eq!(snap.cache_read, 10);
        assert_eq!(snap.turns, 2);
    }

    #[test]
    fn delta_since_computes_difference() {
        let mut ledger = TokenLedger::default();
        ledger.record_usage(100, 50, Some(10));
        let before = ledger.snapshot();
        ledger.record_usage(200, 100, Some(20));
        let delta = ledger.delta_since(&before);
        assert_eq!(delta.input, 200);
        assert_eq!(delta.output, 100);
        assert_eq!(delta.cache_read, 20);
        assert_eq!(delta.turns, 1);
    }

    #[test]
    fn delta_since_with_no_activity_is_zero() {
        let ledger = TokenLedger::default();
        let snap = ledger.snapshot();
        let delta = ledger.delta_since(&snap);
        assert_eq!(delta.input, 0);
        assert_eq!(delta.output, 0);
        assert_eq!(delta.cache_read, 0);
        assert_eq!(delta.turns, 0);
    }

    #[test]
    fn delta_saturates_on_underflow() {
        // If a snapshot somehow has higher values than the current ledger, delta saturates at 0.
        let later = LedgerSnapshot { input: 50, output: 30, cache_read: 10, turns: 1 };
        let earlier = LedgerSnapshot { input: 200, output: 100, cache_read: 50, turns: 5 };
        let ledger = TokenLedger { input: later.input, output: later.output, cache_read: later.cache_read, turns: later.turns, per_tool: HashMap::new() };
        let delta = ledger.delta_since(&earlier);
        assert_eq!(delta.input, 0);
        assert_eq!(delta.output, 0);
        assert_eq!(delta.cache_read, 0);
        assert_eq!(delta.turns, 0);
    }

    #[test]
    fn total_tokens_aggregates_all() {
        let delta = LedgerDelta { input: 100, output: 50, cache_read: 25, turns: 3 };
        assert_eq!(delta.total_tokens(), 175);
    }

    // -----------------------------------------------------------------------
    // LedgerDelta formatting
    // -----------------------------------------------------------------------

    #[test]
    fn format_tokens_compact() {
        assert_eq!(LedgerDelta::format_tokens(500), "500");
        assert_eq!(LedgerDelta::format_tokens(1_200), "1.2k");
        assert_eq!(LedgerDelta::format_tokens(18_200), "18.2k");
        assert_eq!(LedgerDelta::format_tokens(1_500_000), "1.5M");
    }

    // -----------------------------------------------------------------------
    // RunProfile
    // -----------------------------------------------------------------------

    #[test]
    fn profile_accumulates_segments() {
        let mut profile = RunProfile::new();
        profile.push_segment(ProfileSegment {
            label: "recon".into(),
            tokens: LedgerDelta { input: 1000, output: 500, cache_read: 200, turns: 3 },
            elapsed: Duration::from_secs(60),
            turns: 3,
            findings_delta: 2,
            status: StageStatus::Completed,
        });
        profile.push_segment(ProfileSegment {
            label: "sink-hunter".into(),
            tokens: LedgerDelta { input: 2000, output: 800, cache_read: 300, turns: 5 },
            elapsed: Duration::from_secs(100),
            turns: 5,
            findings_delta: 4,
            status: StageStatus::Truncated,
        });
        assert_eq!(profile.segments.len(), 2);
        assert_eq!(profile.total_tokens(), 4800);
        assert_eq!(profile.total_turns(), 8);
        assert_eq!(profile.total_findings(), 6);
        assert_eq!(profile.total_elapsed(), Duration::from_secs(160));
    }

    #[test]
    fn profile_empty_has_zero_totals() {
        let profile = RunProfile::new();
        assert_eq!(profile.total_tokens(), 0);
        assert_eq!(profile.total_turns(), 0);
        assert_eq!(profile.total_findings(), 0);
        assert_eq!(profile.total_elapsed(), Duration::ZERO);
    }

    #[test]
    fn profile_render_report_includes_all_segments() {
        let mut profile = RunProfile::new();
        profile.push_segment(ProfileSegment {
            label: "recon".into(),
            tokens: LedgerDelta { input: 1000, output: 500, cache_read: 200, turns: 3 },
            elapsed: Duration::from_secs(100),
            turns: 3,
            findings_delta: 2,
            status: StageStatus::Completed,
        });
        let report = profile.render_report();
        assert!(report.contains("Run Profile"));
        assert!(report.contains("recon"));
        assert!(report.contains("TOTAL"));
        assert!(report.contains("✓"));
    }

    #[test]
    fn profile_budget_warnings_rendered() {
        let mut profile = RunProfile::new();
        profile.push_budget_warning("Turn budget exceeded: 82/80".into());
        let report = profile.render_report();
        assert!(report.contains("Budget advisories"));
        assert!(report.contains("Turn budget exceeded"));
    }

    #[test]
    fn profile_json_roundtrip() {
        let mut profile = RunProfile::new();
        profile.push_segment(ProfileSegment {
            label: "recon".into(),
            tokens: LedgerDelta { input: 1000, output: 500, cache_read: 200, turns: 3 },
            elapsed: Duration::from_secs(60),
            turns: 3,
            findings_delta: 1,
            status: StageStatus::Completed,
        });
        let json = profile.to_json();
        assert_eq!(json["segments"].as_array().unwrap().len(), 1);
        assert_eq!(json["totals"]["tokens"].as_u64().unwrap(), 1700);
        assert_eq!(json["totals"]["turns"].as_u64().unwrap(), 3);

        // Verify serialization/deserialization roundtrip.
        let json_str = serde_json::to_string_pretty(&json).unwrap();
        let deser: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(json, deser);
    }

    #[test]
    fn profile_save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let mut profile = RunProfile::new();
        profile.push_segment(ProfileSegment {
            label: "recon".into(),
            tokens: LedgerDelta { input: 500, output: 200, cache_read: 100, turns: 2 },
            elapsed: Duration::from_secs(30),
            turns: 2,
            findings_delta: 1,
            status: StageStatus::Completed,
        });
        profile.save(Some(dir.path().to_str().unwrap())).unwrap();

        let path = dir.path().join(".chen").join("agent-state").join("profile.json");
        let content = std::fs::read_to_string(path).unwrap();
        let loaded: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(loaded["segments"][0]["label"].as_str().unwrap(), "recon");
        assert_eq!(loaded["totals"]["tokens"].as_u64().unwrap(), 800);
    }

    // -----------------------------------------------------------------------
    // format_duration
    // -----------------------------------------------------------------------

    #[test]
    fn format_duration_compact() {
        assert_eq!(format_duration(Duration::from_secs(0)), "0s");
        assert_eq!(format_duration(Duration::from_secs(5)), "5s");
        assert_eq!(format_duration(Duration::from_secs(90)), "1m30s");
        assert_eq!(format_duration(Duration::from_secs(600)), "10m0s");
    }

    // -----------------------------------------------------------------------
    // TokenLedger turns counter
    // -----------------------------------------------------------------------

    #[test]
    fn ledger_turns_counter_increments_per_record() {
        let mut ledger = TokenLedger::default();
        assert_eq!(ledger.turns, 0);
        ledger.record_usage(100, 50, Some(10));
        assert_eq!(ledger.turns, 1);
        ledger.record_usage(200, 100, None);
        assert_eq!(ledger.turns, 2);
    }

    #[test]
    fn ledger_total_tokens() {
        let mut ledger = TokenLedger::default();
        ledger.record_usage(100, 50, Some(10));
        assert_eq!(ledger.total_tokens(), 160);
    }

    #[test]
    fn findings_survive_a_save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let mut set = FindingSet::new();
        set.add(proven("exec.rs", 42));
        set.add(finding(Severity::Medium, Confidence::Plausible, "CWE-79", "render.rs", 15, ProofState::Mismatch));
        ProcessNote::save_findings(dir.path().to_str(), None, &set).unwrap();

        let loaded = FindingSet::load(dir.path().to_str());
        assert_eq!(loaded.render_json(), set.render_json());
        assert!(loaded.proof_cache.is_empty());
    }

    #[test]
    fn a_1x_verdict_loads_as_not_assessed() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join(".chen").join("agent-state");
        std::fs::create_dir_all(&state).unwrap();
        let old = |title: &str, sink_file: &str, confidence: &str, verified: bool| {
            serde_json::json!({
                "id": "F-0123456789abcdef", "title": title, "severity": "High", "cwe": "CWE-89",
                "confidence": confidence,
                "source": {"file": "a.py", "line": 1, "tag": null},
                "sink": {"file": sink_file, "line": 2, "tag": null},
                "proof": {"expr": "x", "path_count": 1, "verified": verified},
                "reachable": verified, "sanitizers_checked": [], "grounded_by": null,
                "remediation": null,
            })
        };
        let records = serde_json::json!([old("verified", "b.py", "Confirmed", true), old("failed", "c.py", "Low", false)]);
        crate::agent::seal::write(&state.join("findings.json"), &records.to_string()).unwrap();

        let loaded = FindingSet::load(dir.path().to_str());
        let summary: Vec<_> = loaded
            .findings
            .iter()
            .map(|f| (f.title.as_str(), f.proof.state, f.confidence.clone(), f.asserted))
            .collect();
        assert_eq!(
            summary,
            [
                ("verified", ProofState::NotAssessed, Confidence::Plausible, true),
                ("failed", ProofState::NotAssessed, Confidence::Low, false),
            ]
        );
        assert!(loaded.findings.iter().all(|f| f.fingerprint.starts_with("v1:")));
        assert_eq!(loaded.findings[0].proof.reference, "x");
    }

    #[test]
    fn findingset_load_missing_file_returns_empty() {
        let loaded = FindingSet::load(Some("/tmp/nonexistent-load-test"));
        assert!(loaded.findings.is_empty());
    }

    // -----------------------------------------------------------------------
    // AuditProgress
    // -----------------------------------------------------------------------

    #[test]
    fn audit_progress_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let mut progress = AuditProgress::new();
        progress.mark_completed("recon", Some(dir.path().to_str().unwrap())).unwrap();
        progress.mark_completed("sink-hunter", Some(dir.path().to_str().unwrap())).unwrap();

        let loaded = AuditProgress::load(Some(dir.path().to_str().unwrap()));
        assert!(loaded.is_completed("recon"));
        assert!(loaded.is_completed("sink-hunter"));
        assert!(!loaded.is_completed("taint-prover"));
        assert_eq!(loaded.completed_stages.len(), 2);
    }

    #[test]
    fn audit_progress_load_missing_returns_empty() {
        let progress = AuditProgress::load(Some("/tmp/nonexistent-progress-test"));
        assert!(progress.completed_stages.is_empty());
    }

    #[test]
    fn audit_progress_mark_completed_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let mut progress = AuditProgress::new();
        progress.mark_completed("recon", Some(dir.path().to_str().unwrap())).unwrap();
        progress.mark_completed("recon", Some(dir.path().to_str().unwrap())).unwrap();
        let loaded = AuditProgress::load(Some(dir.path().to_str().unwrap()));
        assert_eq!(loaded.completed_stages.len(), 1);
    }
}
