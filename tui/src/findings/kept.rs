//! The findings of audits and agents, which stay after the session that made them.
//!
//! Every run adds what it reported to the sealed `.chen/agent-state/findings.json`. A list of the
//! rules' findings takes from there what was reviewed about them, and adds what the rules do not
//! find, as long as the code of its path is the code that was looked at.

use crate::agent::finding::{Finding, FindingSet};
use crate::agent::triage::{self, Decisions};
use crate::scan::source::Sources;
use std::path::Path;

/// How [`Finding::grounded_by`] of a finding begins that the rules do not have.
const FROM_AUDIT: &str = "audit";

/// Whether an audit or an agent found this and the rules did not.
pub fn found_by_audit(finding: &Finding) -> bool {
    finding.grounded_by.as_deref().is_some_and(|by| by.starts_with(FROM_AUDIT))
}

pub(crate) fn mark_as_from_audit(finding: &mut Finding) {
    if !found_by_audit(finding) {
        let by = finding.grounded_by.take().map(|by| format!(", {by}")).unwrap_or_default();
        finding.grounded_by = Some(format!("{FROM_AUDIT}{by}"));
    }
}

/// The digest of the code on the path of `finding`, when its place can be read.
pub(crate) fn digest_of(finding: &Finding, sources: &mut Sources) -> Option<String> {
    let line = finding.sink.line?;
    let read = !sources.exact_statement(&finding.sink.file, line).trim().is_empty();
    read.then(|| triage::code_digest(finding, sources))
}

/// Whether a finding of an earlier run still counts: the code on its path is the code that the run
/// looked at.
pub(crate) fn still_counts(finding: &Finding, sources: &mut Sources) -> bool {
    finding.code_digest.is_some() && finding.code_digest == digest_of(finding, sources)
}

/// Add what the runs of the project at `root` reported to `findings`, which the rules made.
/// `out_of_scope` are those of the rules that are not listed, which no run brings back.
pub(crate) fn add_of_runs(
    root: &Path,
    findings: &mut Vec<Finding>,
    out_of_scope: &[Finding],
    left_out: &mut Vec<String>,
) {
    let records = crate::agent::state::all_findings(root);
    if records.is_empty() {
        return;
    }
    let mut sources = Sources::new(root.to_str());
    let mut changed = 0;
    let mut own = FindingSet::default();
    for record in records {
        let Ok(mut kept) = serde_json::from_value::<Finding>(record) else { continue };
        let same = |f: &Finding| f.fingerprint == kept.fingerprint || f.is_same(&kept);
        if out_of_scope.iter().any(same) {
            continue;
        }
        let rules = findings.iter_mut().find(|f| same(f));
        // What was reviewed or reproduced is about the code, so it ends with it.
        if rules.is_none() && kept.refuted() {
            continue;
        }
        if !still_counts(&kept, &mut sources) {
            changed += usize::from(rules.is_none());
            continue;
        }
        match rules {
            Some(rules) => {
                rules.review = rules.review.take().or(kept.review);
                rules.reproduction = rules.reproduction.take().or(kept.reproduction);
            }
            None => {
                mark_as_from_audit(&mut kept);
                own.findings.push(kept);
            }
        }
    }
    // Decisions count for them as for the findings of the rules.
    if let Ok(decisions) = Decisions::load(root) {
        triage::apply(&mut own, &[&decisions], root.to_str());
    }
    findings.extend(own.findings);
    if changed > 0 {
        left_out.push(format!(
            "{changed} finding(s) of earlier audits are not shown, because their code has changed since or cannot be read. Run an audit again."
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::process_note::ProcessNote;
    use crate::findings::tests::finding;
    use crate::agent::finding::Severity;

    #[test]
    fn findings_of_runs_stay_while_their_code_does() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("a.go"), "one()\ntwo()\nthree()\n").unwrap();
        let at = |line: u32, code: &str| finding("Input", ("a.go", line), Severity::High, &[("a.go", line, code)]);
        let set = FindingSet { findings: vec![at(1, "one()"), at(2, "two()")], ..Default::default() };
        ProcessNote::save_findings(root.to_str(), &set).unwrap();

        // The rules have the first, so only the second is added.
        let mut shown = vec![at(1, "one()")];
        let mut left_out = Vec::new();
        add_of_runs(root, &mut shown, &[], &mut left_out);
        assert_eq!(shown.iter().map(found_by_audit).collect::<Vec<_>>(), [false, true]);
        assert_eq!(left_out, Vec::<String>::new());

        std::fs::write(root.join("a.go"), "one()\nchanged()\nthree()\n").unwrap();
        let mut shown = vec![at(1, "one()")];
        add_of_runs(root, &mut shown, &[], &mut left_out);
        assert_eq!(shown.len(), 1);
        assert!(left_out[0].starts_with("1 finding(s) of earlier audits"), "{left_out:?}");
    }

    #[test]
    fn what_a_workflow_found_counts_again_only_while_its_code_does() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.go"), "one()\n").unwrap();
        let mut app = crate::app::App::new(None, "x".into(), crate::model::Summary::default(), None);
        app.findings.set_root(dir.path().to_path_buf());
        app.merge_findings(vec![finding("Input", ("a.go", 1), Severity::High, &[("a.go", 1, "one()")])]);
        assert_eq!(app.found_earlier().len(), 1);
        std::fs::write(dir.path().join("a.go"), "repaired()\n").unwrap();
        assert_eq!(app.found_earlier().len(), 0);
    }
}
