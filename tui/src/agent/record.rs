//! What the stages of an audit record, beside the proof: how a stage ended, what the refuter made
//! of a finding, a reproduction, a rating, and the threat model of the run.
//!
//! These are the shapes of `chennai.audit.v2`. The code that fills them is in the module of each
//! stage, and [`super::report`] renders them.

use super::finding::{Location, Severity};
use serde::{Deserialize, Serialize};

/// How a stage or a sub-agent ended. Only `Completed` counts as assessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    Completed,
    /// Cut off by its turn or token budget, or by the model's output limit.
    Truncated,
    /// The model declined to answer.
    Refused,
    /// The provider or the stage itself failed.
    Failed,
    Cancelled,
    /// Not run, for example because the run ended before it or it was not asked for.
    #[default]
    NotRun,
}

impl StageStatus {
    pub fn is_completed(self) -> bool {
        self == StageStatus::Completed
    }

    pub fn words(self) -> &'static str {
        match self {
            StageStatus::Completed => "completed",
            StageStatus::Truncated => "cut off by a limit",
            StageStatus::Refused => "declined by the model",
            StageStatus::Failed => "failed",
            StageStatus::Cancelled => "cancelled",
            StageStatus::NotRun => "not run",
        }
    }
}

/// The refuter's answer about one finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The refuter looked for a reason against the finding and found none.
    Upheld,
    Refuted,
    /// The refuter did not reach an answer, or gave one without evidence.
    NotAssessed,
}

/// Why a finding does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefutationGround {
    Sanitized,
    Authorized,
    DeadCode,
    TestCode,
    TrustedInput,
    Duplicate,
    OutOfScope,
    /// For a fuzz result: the harness uses the code as the project never does.
    HarnessMisuse,
    /// For a fuzz result: it is what the project says it does.
    Intended,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Review {
    pub verdict: Verdict,
    /// Set when the verdict is `Refuted`.
    pub ground: Option<RefutationGround>,
    pub reason: String,
    /// The code the reason rests on. Chennai checks that each place exists.
    pub citations: Vec<Location>,
    /// Whether code confirmed the ground of a refutation. Absent for other verdicts, and in records of
    /// an earlier chennai, which confirmed nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<GroundCheck>,
}

/// Whether the ground of a refutation was confirmed. Only `Verified` dismisses a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    Verified,
    Unverified,
}

/// What code found out about the ground of a refutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundCheck {
    pub state: CheckState,
    /// What confirms the ground, or what speaks against it or could not be checked.
    pub reason: String,
}

impl GroundCheck {
    pub fn verified(reason: impl Into<String>) -> Self {
        GroundCheck { state: CheckState::Verified, reason: reason.into() }
    }

    pub fn unverified(reason: impl Into<String>) -> Self {
        GroundCheck { state: CheckState::Unverified, reason: reason.into() }
    }
}

impl Review {
    /// Whether this is a refutation that code confirmed.
    pub fn dismisses(&self) -> bool {
        self.verdict == Verdict::Refuted && self.check.as_ref().is_some_and(|c| c.state == CheckState::Verified)
    }

    /// Whether a rule of the threat model dismissed the finding. Nothing else verifies these grounds.
    pub fn is_of_a_rule(&self) -> bool {
        self.dismisses() && matches!(self.ground, Some(RefutationGround::OutOfScope | RefutationGround::TrustedInput))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReproductionState {
    Reproduced,
    NotReproduced,
    /// The sandbox or the test itself failed, which says nothing about the finding.
    Error,
    NotAttempted,
}

/// How a reproduction was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReproductionMethod {
    /// A test printed the marker, and did not with the sink's file emptied.
    Marker,
    /// An input got through a check that stops the plain attack.
    Bypass,
    /// A caller got what the access check is there to keep from them.
    Access,
    /// An input made the program fail in new processes, as a fuzz run tries it.
    Input,
}

impl ReproductionMethod {
    pub fn words(self) -> &'static str {
        match self {
            ReproductionMethod::Marker => "a marker test",
            ReproductionMethod::Bypass => "a bypass of a check",
            ReproductionMethod::Access => "an access proof",
            ReproductionMethod::Input => "an input that makes the program fail",
        }
    }
}

/// What one run of a reproduction was expected to print, and what it did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofRun {
    pub case: String,
    pub expected_marker: bool,
    pub printed_marker: bool,
    /// `None` when the run did not end by itself.
    pub exit: Option<i32>,
}

impl ProofRun {
    pub fn words(&self) -> String {
        let marker = |printed: bool| if printed { "the marker" } else { "no marker" };
        let exit = self.exit.map_or_else(|| "no exit code".to_string(), |code| format!("exit {code}"));
        format!(
            "{}: expected {}, printed {}, {exit}",
            self.case,
            marker(self.expected_marker),
            marker(self.printed_marker)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reproduction {
    pub state: ReproductionState,
    pub reason: String,
    /// Absent when nothing ran, and in reports of an earlier chennai.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<ReproductionMethod>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runs: Vec<ProofRun>,
    /// The container image and the command that ran in it.
    pub image: Option<String>,
    pub command: Option<String>,
    /// The test's files, relative to the reports directory.
    pub files: Vec<String>,
    /// The end of the output, shortened and with secrets removed.
    pub output: Option<String>,
}

/// The severity of a finding under the project's rubric. `Finding::severity` holds the result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rating {
    pub severity: Severity,
    /// The severity without a threat model.
    pub baseline: Severity,
    pub reasons: Vec<String>,
}

/// Findings with one root cause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    /// `G-` and the start of a hash of the members' fingerprints.
    pub id: String,
    pub cause: String,
    /// Finding ids, the most severe first.
    pub findings: Vec<String>,
}

/// The threat model a run was judged against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatModelInfo {
    /// Relative to the source root.
    pub path: String,
    pub sha256: String,
    /// Parts of the file that chennai did not apply, and why.
    pub warnings: Vec<String>,
}

/// Whose problem a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    #[default]
    Project,
    /// The audit was about a change, and the finding does not touch it.
    OutsideChange,
    /// It starts and ends in code of a dependency that is stored in the project.
    Dependency,
}

/// The change an audit was limited to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeInfo {
    /// The revision as the user gave it.
    pub since: String,
    /// The commit the change starts from.
    pub base: String,
    /// Relative to the source root.
    pub files: Vec<String>,
}

/// A path to a sink on which a check or a change by the project's own code stands. A rule cannot
/// tell whether it is enough, so the path is kept for someone who can read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckedPath {
    /// The sink.
    pub file: String,
    pub line: Option<u32>,
    /// The check or change, in the words of the rules or as its code.
    pub check: String,
    pub check_file: Option<String>,
    pub check_line: Option<u32>,
    pub rule: String,
    pub cwe: String,
    /// Whether a finding was reported for the path. Otherwise the rules left it out.
    pub reported: bool,
}

/// What a run records beside its findings.
#[derive(Debug, Clone, Default)]
pub struct RunRecord {
    pub threat_model: Option<ThreatModelInfo>,
    pub groups: Vec<Group>,
    /// Set when only a change is audited.
    pub change: Option<std::sync::Arc<super::change::Change>>,
    /// What the user asked an audit to look at, instead of the whole project.
    pub objective: Option<String>,
    /// The fingerprints of findings with a path through that change, which may not be the path that
    /// the finding shows.
    pub changed_paths: std::collections::BTreeSet<String>,
    /// What BOM tools recorded, once it was read.
    pub evidence: Option<std::sync::Arc<crate::evidence::Evidence>>,
    /// What the rules of the scan did not report and could not look at, in sentences.
    pub scan_notes: Vec<String>,
    /// The roles that the project keeps from the orchestrator, in a sentence.
    pub roles_left_out: Option<String>,
    /// The files that an analyzer read only in part.
    pub read_in_part: std::collections::BTreeSet<String>,
    /// The paths of the rules that have a check or a change by the project's own code.
    pub checked_paths: Vec<CheckedPath>,
    /// The analyzers of the parts of the project that a scan has looked at, with their language.
    pub scanned: Vec<(super::proof::Analyzer, Option<String>)>,
    /// Findings that were known before, from a file that the user named.
    pub baseline: Option<std::sync::Arc<super::triage::Decisions>>,
    /// Where the run keeps its state.
    pub state: super::state::RunState,
}
