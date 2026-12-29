//! What a run assessed, and what it did not.
//!
//! A report is only as good as this section: an empty list of findings from a run whose stages
//! failed, or that had no analyzer, says nothing about the code. [`Coverage::complete`] is what
//! `chennai diff` relies on before it calls a finding no longer reported.

use super::finding::Finding;
use super::proof::{Analyzer, ProofState};
use super::record::{ReproductionState, StageStatus, ThreatModelInfo, Verdict};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Coverage {
    /// Every stage of the run completed, an analyzer was loaded, none of its checks failed and the
    /// project left out no role.
    pub complete: bool,
    pub languages: Vec<String>,
    pub analyzers: Vec<Analyzer>,
    /// Where the analyzers started, such as routes or source tags, as far as they list them.
    pub entry_points: Vec<String>,
    pub stages: Vec<CoveredStage>,
    /// What the run did not look at or could not decide, in sentences.
    pub not_assessed: Vec<String>,
    /// The files that the analyzer read only in part, for example because of a syntax error. A
    /// finding with a place in one of them that a later run lacks is not seen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_in_part: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoveredStage {
    pub name: String,
    pub status: StageStatus,
}

/// What coverage is derived from.
pub struct Run<'a> {
    /// The stages the run was to have. One without an entry in `stages` did not run.
    pub pipeline: &'a [String],
    pub stages: Vec<CoveredStage>,
    /// The stages of the default pipeline, for an audit.
    pub default_stages: &'a [&'a str],
    pub analyzers: &'a [Analyzer],
    pub languages: Vec<String>,
    pub findings: &'a [Finding],
    pub threat_model: Option<&'a ThreatModelInfo>,
    /// The roles that the project keeps from the orchestrator, in a sentence.
    pub roles_left_out: Option<&'a str>,
}

pub fn assess(run: Run<'_>) -> Coverage {
    let mut stages = run.stages;
    for planned in run.pipeline {
        if !stages.iter().any(|s| &s.name == planned) {
            stages.push(CoveredStage { name: planned.clone(), status: StageStatus::NotRun });
        }
    }

    let mut not_assessed = Vec::new();
    for stage in stages.iter().filter(|s| !s.status.is_completed()) {
        if stage.name == "scan" && stage.status == StageStatus::Truncated {
            not_assessed.push("The scan did not cover all of the code, for the reasons in this list.".into());
            continue;
        }
        not_assessed.push(format!(
            "The stage \"{}\" did not complete ({}), so what it was to look at is not assessed.",
            stage.name,
            stage.status.words()
        ));
    }
    if stages.is_empty() {
        not_assessed.push("No stage of the run is recorded.".to_string());
    }
    for name in run.default_stages {
        if !stages.iter().any(|s| s.name == *name) {
            not_assessed.push(format!("The pipeline did not include the stage \"{name}\"."));
        }
    }
    if run.analyzers.is_empty() {
        not_assessed.push(
            "No analyzer was loaded, so no claim could be checked against the code.".to_string(),
        );
    }

    let count = |test: &dyn Fn(&Finding) -> bool| run.findings.iter().filter(|f| test(f)).count();
    let failed = count(&|f| f.proof.state == ProofState::Error);
    let unchecked = count(&|f| f.proof.state == ProofState::NotAssessed);
    let unanswered = count(&|f| {
        f.review.as_ref().is_some_and(|r| r.verdict == Verdict::NotAssessed)
    });
    let disputed = count(&Finding::disputed);
    let unreviewed = count(&|f| f.asserted && f.review.is_none());
    let unreproduced = count(&|f| {
        f.asserted
            && !f.reproduction.as_ref().is_some_and(|r| {
                matches!(
                    r.state,
                    ReproductionState::Reproduced | ReproductionState::NotReproduced
                )
            })
    });
    for (n, text) in [
        (failed, "claim(s) could not be checked because the analyzer failed."),
        (unchecked, "claim(s) were not checked by an analyzer."),
        (unanswered, "review(s) did not reach an answer."),
        (disputed, "refutation(s) could not be verified, so their findings stay."),
        (unreviewed, "asserted finding(s) were not reviewed by a refuter."),
        (unreproduced, "asserted finding(s) were not tested by running a reproducer."),
    ] {
        if n > 0 {
            not_assessed.push(format!("{n} {text}"));
        }
    }
    for warning in run.threat_model.iter().flat_map(|t| &t.warnings) {
        not_assessed.push(format!("Part of the threat model was not applied: {warning}"));
    }

    not_assessed.extend(run.roles_left_out.map(String::from));

    let mut entry_points: Vec<String> =
        run.analyzers.iter().flat_map(|a| a.roots.iter().cloned()).collect();
    entry_points.sort();
    entry_points.dedup();

    Coverage {
        complete: !stages.is_empty()
            && stages.iter().all(|s| s.status.is_completed())
            && !run.analyzers.is_empty()
            && failed == 0
            && run.roles_left_out.is_none(),
        languages: run.languages,
        analyzers: run.analyzers.to_vec(),
        entry_points,
        stages,
        not_assessed,
        read_in_part: Vec::new(),
    }
}

/// The language a backend analyzes.
pub fn backend_language(backend: &str) -> Option<&'static str> {
    match backend {
        "rusi" => Some("rust"),
        "golem" => Some("go"),
        "kosi" => Some("kotlin"),
        "dosai" => Some("dotnet"),
        "blint" => Some("binary"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stage(name: &str, status: StageStatus) -> CoveredStage {
        CoveredStage { name: name.into(), status }
    }

    fn run<'a>(
        pipeline: &'a [String],
        stages: Vec<CoveredStage>,
        analyzers: &'a [Analyzer],
    ) -> Coverage {
        assess(Run {
            pipeline,
            stages,
            default_stages: &[],
            analyzers,
            languages: vec![],
            findings: &[],
            threat_model: None,
            roles_left_out: None,
        })
    }

    #[test]
    fn a_run_without_some_roles_is_not_complete() {
        let atom = [Analyzer { name: "atom".into(), version: None, roots: vec![] }];
        let assessed = |roles_left_out| {
            assess(Run {
                pipeline: &[],
                stages: vec![stage("orchestrator", StageStatus::Completed)],
                default_stages: &[],
                analyzers: &atom,
                languages: vec![],
                findings: &[],
                threat_model: None,
                roles_left_out,
            })
        };
        assert!(assessed(None).complete);
        let short = assessed(Some("crypto was left out."));
        assert!(!short.complete);
        assert_eq!(short.not_assessed, ["crypto was left out."]);
    }

    #[test]
    fn only_a_run_that_did_everything_is_complete() {
        let atom = [Analyzer { name: "atom".into(), version: None, roots: vec!["b".into()] }];
        let pipeline = ["recon".to_string(), "reporter".to_string()];
        let done = stage("recon", StageStatus::Completed);
        let reporter = stage("reporter", StageStatus::Completed);

        assert!(run(&pipeline, vec![done.clone(), reporter.clone()], &atom).complete);
        assert!(!run(&pipeline, vec![done.clone(), reporter.clone()], &[]).complete);
        for status in [StageStatus::Refused, StageStatus::Failed, StageStatus::Truncated] {
            let c = run(&pipeline, vec![done.clone(), stage("reporter", status)], &atom);
            assert!(!c.complete);
            assert!(c.not_assessed[0].contains("\"reporter\" did not complete"), "{c:?}");
        }
        let cut = run(&pipeline, vec![done], &atom);
        assert!(!cut.complete);
        assert_eq!(cut.stages[1], stage("reporter", StageStatus::NotRun));
        assert!(!run(&[], vec![], &atom).complete);
    }
}
