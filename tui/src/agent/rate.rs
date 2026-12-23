//! Severity under the project's rubric, applied by code.
//!
//! The baseline is the severity the finding was reported with. `severity.cwe` of the threat model
//! replaces it for a CWE family, and `severity.entry_points` then caps it by how the finding is
//! reached. Every step is a reason of the rating.

use super::cwe::cwe_family;
use super::finding::{Finding, FindingSet};
use super::record::{Rating, ReproductionState};
use super::threat_model::ThreatModel;

/// Rate every finding and set its severity to the result. Rating again starts from the same
/// baseline.
pub fn rate(findings: &mut FindingSet, model: Option<&ThreatModel>) {
    for finding in &mut findings.findings {
        let rating = rating(finding, model);
        finding.severity = rating.severity.clone();
        finding.rating = Some(rating);
    }
    findings.rank();
}

fn rating(finding: &Finding, model: Option<&ThreatModel>) -> Rating {
    let baseline = finding
        .rating
        .as_ref()
        .map_or_else(|| finding.severity.clone(), |r| r.baseline.clone());
    let mut severity = baseline.clone();
    let mut reasons = vec![format!("reported as {baseline:?}")];
    let family = finding.cwe.as_deref().map(cwe_family);

    match model {
        None => reasons.push("the project has no threat model, so no rubric was applied".into()),
        Some(model) => {
            if let Some(family) = &family
                && let Some(rule) = model.family_severity(family)
            {
                severity = rule.clone();
                reasons.push(format!("the threat model rates {family} as {rule:?}"));
            }
            // `Severity` orders the most severe first.
            if let Some((entry, ceiling)) = model.entry_severity(finding)
                && severity < *ceiling
            {
                severity = ceiling.clone();
                reasons.push(format!("the threat model caps the entry point `{entry}` at {ceiling:?}"));
            }
            if let Some(minimum) = &model.minimum_severity
                && severity > *minimum
            {
                reasons.push(format!("below the threat model's minimum severity of {minimum:?}"));
            }
        }
    }

    if family.as_deref() == Some("race-condition") {
        let reproduced = finding
            .reproduction
            .as_ref()
            .is_some_and(|r| r.state == ReproductionState::Reproduced);
        reasons.push(if reproduced {
            "reliable triggering was not shown: the race was triggered in one sandbox run, and how \
             often it succeeds was not measured"
                .into()
        } else {
            "reliable triggering was not shown: nothing triggered the race".into()
        });
    }
    Rating { severity, baseline, reasons }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::finding::Severity;
    use crate::agent::proof::ProofState;
    use crate::agent::review::tests::{ctx, finding_at, project, Reply};
    use crate::agent::threat_model::tests::model;

    #[test]
    fn one_finding_is_rated_differently_under_two_threat_models() {
        let dir = project();
        let (ctx, _) = ctx(Some(dir.path()), Box::new(|_| Reply::Say("")));
        finding_at(&ctx, "src/live.py", (2, 3), "CWE-78", ProofState::Proven, "cli-source");
        let mut findings = ctx.findings.lock().unwrap();

        let server = model("---\nseverity:\n  cwe:\n    command-injection: Critical\n---\n");
        rate(&mut findings, Some(&server));
        let rating = findings.findings[0].rating.clone().unwrap();
        assert_eq!((rating.severity.clone(), rating.baseline.clone()), (Severity::Critical, Severity::High));
        assert_eq!(findings.findings[0].severity, Severity::Critical);

        let tool = model(
            "---\nseverity:\n  cwe:\n    CWE-78: Critical\n  entry_points:\n    cli-source: Low\n\
             minimum_severity: Medium\n---\n",
        );
        rate(&mut findings, Some(&tool));
        let rating = findings.findings[0].rating.clone().unwrap();
        assert_eq!((rating.severity.clone(), rating.baseline), (Severity::Low, Severity::High));
        let reasons = rating.reasons.join("; ");
        assert!(reasons.contains("caps the entry point `cli-source`"), "{reasons}");
        assert!(reasons.contains("below the threat model's minimum"), "{reasons}");
        assert_eq!(findings.findings.len(), 1, "a minimum severity removes nothing");

        rate(&mut findings, None);
        assert_eq!(findings.findings[0].severity, Severity::High);
    }

    #[test]
    fn a_race_says_that_reliable_triggering_was_not_shown() {
        let dir = project();
        let (ctx, _) = ctx(Some(dir.path()), Box::new(|_| Reply::Say("")));
        finding_at(&ctx, "src/live.py", (2, 3), "CWE-367", ProofState::Proven, "cli-source");
        let mut findings = ctx.findings.lock().unwrap();
        rate(&mut findings, None);
        let reasons = findings.findings[0].rating.clone().unwrap().reasons.join("; ");
        assert!(reasons.contains("reliable triggering was not shown"), "{reasons}");
    }
}
