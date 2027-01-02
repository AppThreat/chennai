//! The findings of audits and agents, which stay after the session that made them.
//!
//! Every run adds what it reported to the sealed `.chen/agent-state/findings.json`. A list of the
//! rules' findings takes from there what was reviewed about them, and adds what agents found, as
//! long as what a finding is about is what was looked at.

use crate::agent::finding::{Finding, FindingSet, Origin};
use crate::agent::shell::confine_path;
use crate::agent::triage::{self, Decisions};
use crate::evidence::{self, Evidence, Kind};
use crate::scan::source::Sources;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

/// The most of a file without lines, such as a binary, that is read to tell whether it changed.
const MAX_FILE: u64 = 2 * 1024 * 1024 * 1024;

/// Whether an audit or an agent found this and the rules did not.
pub fn found_by_audit(finding: &Finding) -> bool {
    finding.origin == Some(Origin::Agent)
}

/// Who found it, where that was not the rules.
pub fn found_by(finding: &Finding) -> Option<&'static str> {
    match finding.origin {
        Some(Origin::Agent) => Some("audit"),
        Some(Origin::Fuzz) => Some("fuzz"),
        _ => None,
    }
}

/// The same as words for a line about the finding.
pub fn found_by_words(finding: &Finding) -> Option<&'static str> {
    match found_by(finding)? {
        "fuzz" => Some("found by fuzzing"),
        _ => Some("found by an audit"),
    }
}

/// What a finding is about, as it is now.
pub(crate) struct Looked<'a> {
    pub(crate) sources: Sources<'a>,
    reports: Option<&'a Path>,
    /// Read when the first finding without a line asks for it.
    evidence: Option<Evidence>,
}

impl<'a> Looked<'a> {
    /// `reports` has the BOMs and reports that records of a finding without a line are from.
    pub(crate) fn new(root: Option<&'a str>, reports: Option<&'a Path>) -> Self {
        Looked { sources: Sources::new(root), reports, evidence: None }
    }

    /// The digest of what a finding without a line is about. A package has to be in the BOMs as
    /// the record names it, and everything else that is in a file has to be the same file.
    fn without_line(&mut self, finding: &Finding) -> Option<String> {
        let root = self.sources.root().map(Path::new);
        let id = Some(finding.proof.reference.as_str()).filter(|id| id.starts_with(evidence::ID_PREFIX));
        if let Some(id) = id {
            let evidence = self.evidence.get_or_insert_with(|| Evidence::load(root, self.reports, &[]));
            if let Some(record) = evidence.find(id)
                && record.kind == Kind::Package
            {
                return evidence.still_has_package(record).then(|| format!("record:{id}"));
            }
        }
        let file = root.and_then(|root| confine_path(root, &finding.sink.file).ok()).filter(|f| f.is_file());
        if let Some(file) = file {
            return digest_of_file(&file);
        }
        // What is not in the project, such as a part of a host, is only known by its record.
        let record = self.evidence.as_ref()?.find(id?)?;
        record.places.is_empty().then(|| format!("record:{}", record.id))
    }
}

fn digest_of_file(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    if file.metadata().ok()?.len() > MAX_FILE {
        return None;
    }
    let mut digest = Sha256::new();
    let mut part = vec![0; 1 << 16];
    loop {
        match file.read(&mut part).ok()? {
            0 => break,
            n => digest.update(&part[..n]),
        }
    }
    Some(format!("file:{}", digest.finalize().iter().take(16).map(|b| format!("{b:02x}")).collect::<String>()))
}

/// The digest of what `finding` is about: the code on its path, and where it has no line, its file
/// or its record. `None` when that cannot be read or is gone.
pub(crate) fn digest_of(finding: &Finding, looked: &mut Looked) -> Option<String> {
    let Some(line) = finding.sink.line else { return looked.without_line(finding) };
    let read = !looked.sources.exact_statement(&finding.sink.file, line).trim().is_empty();
    read.then(|| triage::code_digest(finding, &mut looked.sources))
}

/// Whether a finding of an earlier run still counts: what it is about is what the run looked at.
pub(crate) fn still_counts(finding: &Finding, looked: &mut Looked) -> bool {
    finding.code_digest.is_some() && finding.code_digest == digest_of(finding, looked)
}

/// Whether nothing says what a finding without a line was about, as in a record from before that
/// was kept. Its identity is then all that says it is the one that the rules have.
fn known_by_identity_only(finding: &Finding) -> bool {
    let digest = finding.code_digest.as_deref().unwrap_or_default();
    finding.sink.line.is_none() && !digest.starts_with("file:") && !digest.starts_with("record:")
}

/// The finding as it is recorded, with the digest that says later whether it still counts.
pub(crate) fn as_recorded(finding: &Finding, looked: &mut Looked) -> Finding {
    let mut recorded = finding.clone();
    if recorded.code_digest.is_none() || recorded.sink.line.is_none() {
        recorded.code_digest = digest_of(finding, looked);
    }
    recorded
}

/// What fuzz runs of the project confirmed and its code still is, for a report of the rules.
pub(crate) fn of_fuzz_runs(root: &Path, reports: Option<&Path>, left_out: &mut Vec<String>) -> Vec<Finding> {
    let mut looked = Looked::new(root.to_str(), reports);
    let mut changed = 0;
    let mut out = Vec::new();
    for mut record in crate::agent::state::all_findings(root) {
        crate::agent::finding::regrade_record(&mut record);
        let Ok(kept) = serde_json::from_value::<Finding>(record) else { continue };
        if kept.origin != Some(Origin::Fuzz) {
            continue;
        }
        if still_counts(&kept, &mut looked) {
            out.push(kept);
        } else {
            changed += 1;
        }
    }
    note_of_fuzz_runs(root, changed, left_out);
    out
}

fn note_of_fuzz_runs(root: &Path, changed: usize, left_out: &mut Vec<String>) {
    let mut notes = crate::fuzz::finding::coverage(root);
    if changed > 0 {
        notes.push(format!("{changed} finding(s) of fuzz runs are not shown, because their code has changed since. Run `chennai fuzz run` again."));
    }
    notes.retain(|n| !left_out.contains(n));
    left_out.extend(notes);
}

/// Add what the runs of the project at `root` reported to `findings`, which the rules made.
/// `out_of_scope` are those of the rules that are not listed, which no run brings back.
pub(crate) fn add_of_runs(
    root: &Path,
    reports: Option<&Path>,
    findings: &mut Vec<Finding>,
    out_of_scope: &[Finding],
    left_out: &mut Vec<String>,
) {
    let records = crate::agent::state::all_findings(root);
    if records.is_empty() {
        return note_of_fuzz_runs(root, 0, left_out);
    }
    let mut fuzzed = 0;
    let mut looked = Looked::new(root.to_str(), reports);
    let mut changed = 0;
    let mut own = FindingSet::default();
    for mut record in records {
        crate::agent::finding::regrade_record(&mut record);
        let Ok(mut kept) = serde_json::from_value::<Finding>(record) else { continue };
        let same = |f: &Finding| f.fingerprint == kept.fingerprint || f.is_same(&kept);
        if out_of_scope.iter().any(same) {
            continue;
        }
        let rules = findings.iter_mut().find(|f| same(f));
        // A finding of the rules that they no longer have was repaired, or its rule changed. What
        // was reviewed or reproduced is about the code, so it ends with it.
        if rules.is_none() && (kept.origin() == Origin::Rules || kept.refuted()) {
            continue;
        }
        let as_listed = rules.is_some() && known_by_identity_only(&kept);
        if !as_listed && !still_counts(&kept, &mut looked) {
            match kept.origin {
                Some(Origin::Fuzz) => fuzzed += usize::from(rules.is_none()),
                _ => changed += usize::from(rules.is_none()),
            }
            continue;
        }
        match rules {
            Some(rules) => {
                rules.review = rules.review.take().or(kept.review);
                rules.reproduction = rules.reproduction.take().or(kept.reproduction);
            }
            None => {
                kept.origin = Some(if kept.origin == Some(Origin::Fuzz) { Origin::Fuzz } else { Origin::Agent });
                own.findings.push(kept);
            }
        }
    }
    // Decisions count for them as for the findings of the rules.
    if let Ok(decisions) = Decisions::load(root) {
        triage::apply(&mut own, &[&decisions], root.to_str());
    }
    findings.extend(own.findings);
    note_of_fuzz_runs(root, fuzzed, left_out);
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
    use crate::agent::finding::Severity;
    use crate::agent::record::{Review, Verdict};
    use crate::agent::fingerprint::fingerprint;
    use crate::findings::tests::finding;

    #[test]
    fn findings_of_runs_stay_while_their_code_does() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("a.go"), "one()\ntwo()\nthree()\n").unwrap();
        let at = |line: u32, code: &str| finding("Input", ("a.go", line), Severity::High, &[("a.go", line, code)]);
        let set = FindingSet { findings: vec![at(1, "one()"), at(2, "two()")], ..Default::default() };
        ProcessNote::save_findings(root.to_str(), None, &set).unwrap();

        // The rules have the first, so only the second is added.
        let mut shown = vec![at(1, "one()")];
        let mut left_out = Vec::new();
        add_of_runs(root, None, &mut shown, &[], &mut left_out);
        assert_eq!(shown.iter().map(found_by_audit).collect::<Vec<_>>(), [false, true]);
        assert_eq!(left_out, Vec::<String>::new());

        std::fs::write(root.join("a.go"), "one()\nchanged()\nthree()\n").unwrap();
        let mut shown = vec![at(1, "one()")];
        add_of_runs(root, None, &mut shown, &[], &mut left_out);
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

    /// A finding of an agent that has no line: in `file`, shown by the record `reference`.
    fn without_line(file: &str, reference: &str) -> Finding {
        let mut finding = finding(file, (file, 1), Severity::High, &[]);
        (finding.sink.line, finding.source.line) = (None, None);
        finding.proof.reference = reference.into();
        finding.fingerprint = fingerprint(&finding, None);
        finding.origin = Some(Origin::Agent);
        finding
    }

    #[test]
    fn a_finding_without_a_line_stays_while_its_file_or_package_does() {
        let dir = tempfile::tempdir().unwrap();
        let (root, reports) = (dir.path(), dir.path().join("reports"));
        std::fs::create_dir(&reports).unwrap();
        std::fs::write(root.join("app.bin"), [0u8, 159, 1]).unwrap();
        std::fs::write(root.join("package.json"), "{}").unwrap();
        // The advisory stays as dep-scan wrote it, while the SBOM follows the project.
        let bom = |version: &str| {
            let at = format!("pkg:npm/left@{version}");
            serde_json::json!({"bomFormat": "CycloneDX",
                "components": [{"type": "library", "bom-ref": at, "name": "left", "version": version}],
                "vulnerabilities": [{"id": "CVE-1", "affects": [{"ref": "pkg:npm/left@1"}]}]})
            .to_string()
        };
        std::fs::write(reports.join("bom.json"), bom("1")).unwrap();
        let evidence = Evidence::load(Some(root), Some(&reports), &[]);
        let id = evidence.records.iter().find(|r| r.kind == Kind::Package).unwrap().id.clone();
        let set = FindingSet {
            findings: vec![without_line("app.bin", ""), without_line("package.json", &id)],
            ..Default::default()
        };
        ProcessNote::save_findings(root.to_str(), Some(&reports), &set).unwrap();
        let listed = || {
            let mut shown = Vec::new();
            add_of_runs(root, Some(&reports), &mut shown, &[], &mut Vec::new());
            let mut files: Vec<String> = shown.into_iter().map(|f| f.sink.file).collect();
            files.sort();
            files
        };
        assert_eq!(listed(), ["app.bin", "package.json"]);
        std::fs::write(root.join("package.json"), "{ }").unwrap();
        assert_eq!(listed(), ["app.bin", "package.json"]);
        std::fs::write(reports.join("bom.json"), bom("2")).unwrap();
        assert_eq!(listed(), ["app.bin"]);
        std::fs::write(root.join("app.bin"), [0u8, 159, 2]).unwrap();
        assert_eq!(listed(), Vec::<String>::new());
    }

    #[test]
    fn a_review_of_a_finding_without_a_line_goes_to_the_one_of_the_rules() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("app.bin"), "one").unwrap();
        let mut rules = without_line("app.bin", "");
        rules.origin = None;
        rules.grounded_by = Some("the rule x of blint".into());
        let mut reviewed = rules.clone();
        reviewed.apply_review(Review {
            verdict: Verdict::Refuted,
            ground: None,
            reason: "not reachable".into(),
            citations: Vec::new(),
            check: Some(crate::agent::record::GroundCheck::verified("shown")),
        });
        let carried = || {
            let mut shown = vec![rules.clone()];
            add_of_runs(root, None, &mut shown, &[], &mut Vec::new());
            shown[0].refuted()
        };
        let set = FindingSet { findings: vec![reviewed.clone()], ..Default::default() };
        ProcessNote::save_findings(root.to_str(), None, &set).unwrap();
        assert!(carried());
        std::fs::write(root.join("app.bin"), "two").unwrap();
        assert!(!carried(), "the review was of another file");

        // A record from before has the digest of the decisions, and its identity is what says it.
        reviewed.code_digest = Some("0123".into());
        crate::agent::state::merge_findings(root, &[serde_json::to_value(&reviewed).unwrap()]).unwrap();
        assert!(carried());
    }

    #[test]
    fn what_the_rules_no_longer_report_does_not_come_back_as_found_by_an_audit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("a.go"), "one()\ntwo()\n").unwrap();
        let at = |line: u32, code: &str| finding("Input", ("a.go", line), Severity::High, &[("a.go", line, code)]);
        let mut rules = at(1, "one()");
        rules.grounded_by = Some("the rule x of chennai scan".into());
        // As the list of an earlier version recorded it, when it took it for an agent's.
        let mut marked = at(2, "two()");
        marked.grounded_by = Some("audit, the rule y of chennai scan".into());
        let set = FindingSet { findings: vec![rules.clone(), marked], ..Default::default() };
        ProcessNote::save_findings(root.to_str(), None, &set).unwrap();
        let (mut shown, mut left_out) = (Vec::new(), Vec::new());
        add_of_runs(root, None, &mut shown, &[], &mut left_out);
        assert!(shown.is_empty() && left_out.is_empty(), "{shown:?} {left_out:?}");

        // What a run of the rules gave a session before its own list had it is theirs too.
        let mut app = crate::app::App::new(None, "x".into(), crate::model::Summary::default(), None);
        app.findings.set_root(root.to_path_buf());
        app.merge_findings(vec![rules]);
        assert!(!app.found_earlier().iter().any(found_by_audit));
    }
}
