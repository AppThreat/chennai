//! Findings counted by file, folder, severity and kind, for an interface that shows where they
//! are. Those that a decision sets aside are not counted.

use super::{set_aside, plain_title};
use crate::agent::finding::{Finding, Severity};
use std::collections::BTreeMap;
use std::path::Path;

/// The severities from the worst, in the order that [`severities`] counts them.
pub const SEVERITIES: [Severity; 5] =
    [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info];

/// How many findings there are at a place, and the worst severity among them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tally {
    pub count: usize,
    pub worst: Severity,
}

/// One kind of weakness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kind {
    pub cwe: Option<String>,
    pub title: String,
    pub tally: Tally,
}

/// The place of a finding as the tree of the project names it: relative to `root`, with `/`.
pub fn relative(root: Option<&Path>, file: &str) -> String {
    let file = match root {
        Some(root) => Path::new(file).strip_prefix(root).map_or_else(|_| file.to_string(), |p| p.to_string_lossy().into_owned()),
        None => file.to_string(),
    };
    let mut file = file.replace('\\', "/");
    while let Some(rest) = file.strip_prefix("./") {
        file = rest.to_string();
    }
    file
}

fn add<K: Ord>(map: &mut BTreeMap<K, Tally>, key: K, severity: &Severity) {
    let tally = map.entry(key).or_insert_with(|| Tally { count: 0, worst: severity.clone() });
    tally.count += 1;
    // A severity that comes first is worse.
    if *severity < tally.worst {
        tally.worst = severity.clone();
    }
}

fn open(findings: &[Finding]) -> impl Iterator<Item = &Finding> {
    findings.iter().filter(|f| !set_aside(f))
}

/// What is at each file of a dangerous call.
pub fn by_file(findings: &[Finding], root: Option<&Path>) -> BTreeMap<String, Tally> {
    let mut out = BTreeMap::new();
    for finding in open(findings).filter(|f| !f.sink.file.is_empty()) {
        add(&mut out, relative(root, &finding.sink.file), &finding.severity);
    }
    out
}

/// [`by_file`] with the folders above each file, which hold what is below them.
pub fn by_path(findings: &[Finding], root: Option<&Path>) -> BTreeMap<String, Tally> {
    let mut out = BTreeMap::new();
    for finding in open(findings).filter(|f| !f.sink.file.is_empty()) {
        let file = relative(root, &finding.sink.file);
        for (at, _) in file.match_indices('/').filter(|(at, _)| *at > 0) {
            add(&mut out, file[..at].to_string(), &finding.severity);
        }
        add(&mut out, file, &finding.severity);
    }
    out
}

/// The files with findings, those with the most first, and among equals the worst.
pub fn busiest(findings: &[Finding], root: Option<&Path>) -> Vec<(String, Tally)> {
    let mut out: Vec<_> = by_file(findings, root).into_iter().collect();
    out.sort_by(|a, b| (b.1.count, &a.1.worst, &a.0).cmp(&(a.1.count, &b.1.worst, &b.0)));
    out
}

/// The kinds of weakness, the worst first, and among equals the most frequent.
pub fn kinds(findings: &[Finding]) -> Vec<Kind> {
    let mut map = BTreeMap::new();
    for finding in open(findings) {
        add(&mut map, (finding.cwe.clone(), plain_title(&finding.title)), &finding.severity);
    }
    let mut out: Vec<Kind> = map.into_iter().map(|((cwe, title), tally)| Kind { cwe, title, tally }).collect();
    out.sort_by(|a, b| (&a.tally.worst, b.tally.count, &a.title).cmp(&(&b.tally.worst, a.tally.count, &b.title)));
    out
}

/// How many findings have each of [`SEVERITIES`].
pub fn severities(findings: &[Finding]) -> [usize; 5] {
    let mut counts = [0; 5];
    for finding in open(findings) {
        if let Some(at) = SEVERITIES.iter().position(|s| *s == finding.severity) {
            counts[at] += 1;
        }
    }
    counts
}

/// The findings whose dangerous call is in `file`, by line, the worst first on a line.
pub fn in_file<'a>(findings: &'a [Finding], root: Option<&Path>, file: &str) -> Vec<&'a Finding> {
    let mut out: Vec<&Finding> = open(findings).filter(|f| relative(root, &f.sink.file) == file).collect();
    out.sort_by(|a, b| (a.sink.line, &a.severity).cmp(&(b.sink.line, &b.severity)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::finding::{Confidence, Location};
    use crate::agent::proof::{Proof, ProofKind, ProofState};
    use crate::agent::triage::{Triage, TriageState};

    fn finding(file: &str, line: u32, severity: Severity, cwe: &str) -> Finding {
        let at = Location { file: file.into(), line: Some(line), tag: None };
        Finding {
            id: format!("F-{line}"),
            fingerprint: String::new(),
            title: format!("Weakness {cwe}"),
            severity,
            cwe: Some(cwe.into()),
            confidence: Confidence::Confirmed,
            asserted: true,
            source: at.clone(),
            sink: at,
            other_sources: Vec::new(),
            other_sinks: Vec::new(),
            proof: Proof::without_witness(ProofKind::Dataflow, ProofState::Proven, "", "", None),
            sanitizers_checked: Vec::new(),
            grounded_by: None,
            origin: None,
            remediation: None,
            review: None,
            reproduction: None,
            rating: None,
            group: None,
            scope: Default::default(),
            code_digest: None,
            triage: None,
        }
    }

    fn some() -> Vec<Finding> {
        let mut dismissed = finding("src/a/x.go", 9, Severity::Critical, "CWE-1");
        dismissed.triage = Some(Triage { state: TriageState::Dismissed, reason: None, until: None });
        vec![
            finding("src/a/x.go", 7, Severity::Low, "CWE-2"),
            finding("./src/a/x.go", 3, Severity::High, "CWE-3"),
            finding("src/b.go", 1, Severity::Medium, "CWE-2"),
            dismissed,
        ]
    }

    #[test]
    fn a_folder_has_the_findings_below_it_and_their_worst_severity() {
        let paths = by_path(&some(), None);
        assert_eq!(paths["src"], Tally { count: 3, worst: Severity::High });
        assert_eq!(paths["src/a"], Tally { count: 2, worst: Severity::High });
        assert_eq!(paths["src/b.go"], Tally { count: 1, worst: Severity::Medium });
        assert_eq!(paths.len(), 4);
    }

    #[test]
    fn what_is_set_aside_is_not_counted_and_the_busiest_file_comes_first() {
        let findings = some();
        assert_eq!(severities(&findings), [0, 1, 1, 1, 0]);
        let files: Vec<_> = busiest(&findings, None).into_iter().map(|(f, t)| (f, t.count)).collect();
        assert_eq!(files, [("src/a/x.go".to_string(), 2), ("src/b.go".to_string(), 1)]);
        let lines: Vec<_> = in_file(&findings, None, "src/a/x.go").iter().map(|f| f.sink.line).collect();
        assert_eq!(lines, [Some(3), Some(7)]);
    }

    #[test]
    fn kinds_go_from_the_worst() {
        let kinds = kinds(&some());
        let words: Vec<_> = kinds.iter().map(|k| (k.cwe.clone().unwrap(), k.tally.count)).collect();
        assert_eq!(words, [("CWE-3".to_string(), 1), ("CWE-2".to_string(), 2)]);
    }

    #[test]
    fn a_path_below_the_root_is_named_from_the_root() {
        assert_eq!(relative(Some(Path::new("/p")), "/p/src/x.go"), "src/x.go");
        assert_eq!(relative(Some(Path::new("/p")), "src\\x.go"), "src/x.go");
    }
}
