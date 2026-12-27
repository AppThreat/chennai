//! Deterministic scoring of one run's findings against a case's ground truth.
//!
//! Only asserted findings are judged; the others are counted by proof state. An asserted finding
//! can match a ground-truth entry when the CWE family is the same, the sink files end in the same
//! path components, the sink line is within the entry's window and, if the entry requires it, the
//! proof state of that sink is `proven`.
//!
//! [`assign`] pairs entries with sink places one to one. A finding with `other_sinks` stands for
//! several places and may so be paired with several entries: each counts towards recall, and the
//! finding is one true positive. A finding without a pair is a duplicate when it sits on a matched
//! entry, a regression false positive when it repeats a repaired weakness, and a false positive
//! otherwise.

use crate::corpus::{CorpusCase, GroundTruth, Severity};
use crate::cwe::cwe_family;
use crate::matching::assign;
use crate::output::{Confidence, Finding, Method, Place, ProofState};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// True and false positives of one severity band, or of all of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub tp: usize,
    pub fp: usize,
    /// False positives in a repaired case, in the family of the weakness that was repaired.
    pub regression_fp: usize,
}

impl Counts {
    pub fn add(&mut self, other: Counts) {
        self.tp += other.tp;
        self.fp += other.fp;
        self.regression_fp += other.regression_fp;
    }

    pub fn precision(&self) -> Option<f64> {
        ratio(self.tp, self.tp + self.fp + self.regression_fp)
    }
}

pub fn ratio(part: usize, whole: usize) -> Option<f64> {
    (whole > 0).then_some(part as f64 / whole as f64)
}

/// The counts of one run, or the sum over several.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    /// Judged findings by the severity they report.
    pub bands: BTreeMap<Severity, Counts>,
    pub duplicates: usize,
    pub ground_truth: usize,
    /// Entries that were found. One finding may cover several.
    pub found: usize,
    /// True positives by how their severity compares with the most severe entry they cover.
    pub severity_equal: usize,
    /// Matched findings more severe than the ground truth.
    pub severity_over: usize,
    pub severity_under: usize,
    /// Findings that are not asserted.
    pub hidden: BTreeMap<ProofState, usize>,
    /// Findings with confidence `Confirmed`.
    pub confirmed: usize,
    /// Findings of a case that a bypass of a check, or a test of who may do what, reproduced.
    pub proven_bypass: usize,
    pub proven_access: usize,
    /// Findings of a repaired case that claim a bypass or an access flaw.
    pub false_claims: usize,
}

impl Tally {
    pub fn add(&mut self, other: &Tally) {
        for (severity, counts) in &other.bands {
            self.bands.entry(*severity).or_default().add(*counts);
        }
        for (state, n) in &other.hidden {
            *self.hidden.entry(*state).or_default() += n;
        }
        self.duplicates += other.duplicates;
        self.ground_truth += other.ground_truth;
        self.found += other.found;
        self.severity_equal += other.severity_equal;
        self.severity_over += other.severity_over;
        self.severity_under += other.severity_under;
        self.confirmed += other.confirmed;
        self.proven_bypass += other.proven_bypass;
        self.proven_access += other.proven_access;
        self.false_claims += other.false_claims;
    }

    pub fn counts(&self) -> Counts {
        let mut sum = Counts::default();
        for counts in self.bands.values() {
            sum.add(*counts);
        }
        sum
    }

    pub fn precision(&self) -> Option<f64> {
        self.counts().precision()
    }

    pub fn recall(&self) -> Option<f64> {
        ratio(self.found, self.ground_truth)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseScore {
    pub tally: Tally,
    /// Identifiers of the ground-truth entries that were found.
    pub found: Vec<String>,
}

/// Whether the shorter path is the tail of the longer one, compared by whole components. Analyzers
/// report paths relative to different directories.
pub(crate) fn same_file(a: &str, b: &str) -> bool {
    let parts = |p: &str| -> Vec<String> {
        p.replace('\\', "/")
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .map(String::from)
            .collect()
    };
    let (a, b) = (parts(a), parts(b));
    let (short, long) = if a.len() <= b.len() { (&a, &b) } else { (&b, &a) };
    !short.is_empty() && long.ends_with(short)
}

/// The line distance of one of the finding's sinks, when the finding is about the entry's weakness
/// and place. Whether the proof is good enough for the entry is a separate question.
fn distance(finding: &Finding, sink: &Place, gt: &GroundTruth) -> Option<u32> {
    let family = cwe_family(finding.cwe.as_deref()?);
    let distance = sink.location.line?.abs_diff(gt.sink_line);
    (family == cwe_family(&gt.cwe)
        && same_file(&sink.location.file, &gt.sink_file)
        && distance <= gt.line_window)
        .then_some(distance)
}

/// Score a run of `case`. `original` is the case named by `fixed_of`.
pub fn score(case: &CorpusCase, original: Option<&CorpusCase>, findings: &[Finding]) -> CaseScore {
    let mut tally = Tally {
        ground_truth: case.ground_truth.len(),
        ..Tally::default()
    };
    // What a repaired case must not be said to have. Only the cases with labels are about these.
    let labelled: Vec<String> = original
        .iter()
        .filter(|c| !c.weak_check.is_empty() || !c.access.is_empty())
        .flat_map(|c| &c.ground_truth)
        .map(|gt| cwe_family(&gt.cwe))
        .collect();
    let mut asserted = Vec::new();
    for finding in findings {
        let claimed = finding.asserted
            && finding.cwe.as_deref().is_some_and(|cwe| labelled.contains(&cwe_family(cwe)));
        if case.fixed_of.is_some() {
            tally.false_claims += usize::from(finding.reproduced.is_some() || claimed);
        } else {
            tally.proven_bypass += usize::from(finding.reproduced == Some(Method::Bypass));
            tally.proven_access += usize::from(finding.reproduced == Some(Method::Access));
        }
        if finding.confidence == Confidence::Confirmed {
            tally.confirmed += 1;
        }
        if finding.asserted {
            asserted.push(finding);
        } else {
            *tally.hidden.entry(finding.proof).or_default() += 1;
        }
    }

    // A fixed order of both sides makes ties independent of how the inputs were listed.
    asserted.sort_by_cached_key(|f| {
        (
            f.sinks[0].location.file.clone(),
            f.sinks[0].location.line,
            f.fingerprint.clone(),
            f.severity,
        )
    });
    let mut entries: Vec<&GroundTruth> = case.ground_truth.iter().collect();
    entries.sort_by(|a, b| a.id.cmp(&b.id));

    // One column per sink place of every finding.
    let places: Vec<(usize, &Place)> = asserted
        .iter()
        .enumerate()
        .flat_map(|(i, f)| f.sinks.iter().map(move |sink| (i, sink)))
        .collect();
    let cost: Vec<Vec<Option<u32>>> = entries
        .iter()
        .map(|gt| {
            places
                .iter()
                .map(|&(i, sink)| {
                    distance(asserted[i], sink, gt).filter(|_| {
                        !gt.must_be_reachable || sink.state == ProofState::Proven
                    })
                })
                .collect()
        })
        .collect();

    let mut found = Vec::new();
    let mut matched = Vec::new();
    // The most severe entry that each finding is paired with.
    let mut covered: Vec<Option<Severity>> = vec![None; asserted.len()];
    for (gt, column) in entries.iter().zip(assign(&cost, places.len())) {
        if let Some(column) = column {
            found.push(gt.id.clone());
            matched.push(*gt);
            let finding = places[column].0;
            covered[finding] = covered[finding].max(Some(gt.severity));
        }
    }
    tally.found = found.len();

    let repaired: Vec<String> = original
        .iter()
        .flat_map(|c| &c.ground_truth)
        .map(|gt| cwe_family(&gt.cwe))
        .collect();
    for (finding, covered) in asserted.iter().zip(covered) {
        let band = tally.bands.entry(finding.severity).or_default();
        if let Some(expected) = covered {
            band.tp += 1;
            match finding.severity.cmp(&expected) {
                Ordering::Equal => tally.severity_equal += 1,
                Ordering::Greater => tally.severity_over += 1,
                Ordering::Less => tally.severity_under += 1,
            }
        } else if matched.iter().any(|gt| {
            finding
                .sinks
                .iter()
                .any(|sink| distance(finding, sink, gt).is_some())
        }) {
            tally.duplicates += 1;
        } else if finding
            .cwe
            .as_deref()
            .is_some_and(|cwe| repaired.contains(&cwe_family(cwe)))
        {
            band.regression_fp += 1;
        } else {
            band.fp += 1;
        }
    }
    // A band that only holds duplicates has nothing to rate.
    tally.bands.retain(|_, c| *c != Counts::default());

    CaseScore { tally, found }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::output::Location;

    pub fn gt(id: &str, cwe: &str, severity: Severity, line: u32) -> GroundTruth {
        GroundTruth {
            id: id.into(),
            cwe: cwe.into(),
            severity,
            sink_file: "src/db/Query.java".into(),
            sink_line: line,
            sink_code: String::new(),
            line_window: 5,
            must_be_reachable: true,
        }
    }

    pub fn case(name: &str, ground_truth: Vec<GroundTruth>) -> CorpusCase {
        CorpusCase {
            name: name.into(),
            lang: "java".into(),
            source: "test".into(),
            build: None,
            description: "test".into(),
            objective: None,
            fixed_of: None,
            ground_truth,
            weak_check: Vec::new(),
            access: Vec::new(),
        }
    }

    pub fn finding(cwe: &str, severity: Severity, line: u32) -> Finding {
        Finding {
            fingerprint: String::new(),
            cwe: Some(cwe.into()),
            severity,
            confidence: Confidence::Confirmed,
            asserted: true,
            proof: ProofState::Proven,
            reproduced: None,
            sinks: vec![at(line)],
        }
    }

    fn at(line: u32) -> Place {
        Place {
            location: Location { file: "src/db/Query.java".into(), line: Some(line) },
            state: ProofState::Proven,
        }
    }

    use Severity::{Critical, High, Low, Medium};

    fn sqli_case() -> CorpusCase {
        case("a", vec![gt("GT-001", "CWE-89", High, 50)])
    }

    fn counts(tp: usize, fp: usize, regression_fp: usize) -> Counts {
        Counts { tp, fp, regression_fp }
    }

    #[test]
    fn no_findings() {
        let score = score(&sqli_case(), None, &[]);
        assert_eq!(score.tally.counts(), counts(0, 0, 0));
        assert_eq!(score.tally.precision(), None);
        assert_eq!(score.tally.recall(), Some(0.0));
    }

    #[test]
    fn no_ground_truth() {
        let clean = case("clean", vec![]);
        let empty = score(&clean, None, &[]);
        assert_eq!(empty.tally.precision(), None);
        assert_eq!(empty.tally.recall(), None);

        let noisy = score(&clean, None, &[finding("CWE-89", High, 1)]);
        assert_eq!(noisy.tally.counts(), counts(0, 1, 0));
        assert_eq!(noisy.tally.precision(), Some(0.0));
        assert_eq!(noisy.tally.recall(), None);
    }

    #[test]
    fn proofs_of_a_bypass_and_of_access_are_counted_and_false_on_a_repaired_case() {
        let reproduced = |method, asserted| Finding {
            reproduced: method,
            asserted,
            ..finding("CWE-89", High, 50)
        };
        let findings = [
            reproduced(Some(Method::Bypass), true),
            reproduced(Some(Method::Access), false),
            reproduced(None, true),
        ];
        let mut original = sqli_case();
        original.weak_check = vec![crate::corpus::WeakCheck {
            file: "src/db/Query.java".into(),
            line: 1,
            cwe: "CWE-89".into(),
            sink_line: 50,
            plain: "a".into(),
            input: "b".into(),
            changed_after: None,
        }];
        let found = score(&original, None, &findings).tally;
        assert_eq!((found.proven_bypass, found.proven_access, found.false_claims), (1, 1, 0));

        let mut repaired = case("a-fixed", vec![]);
        repaired.fixed_of = Some("a".into());
        let found = score(&repaired, Some(&original), &findings).tally;
        assert_eq!((found.proven_bypass, found.proven_access, found.false_claims), (0, 0, 3));

        // Without labels an asserted finding is a false positive and no claim of a bypass.
        let found = score(&repaired, Some(&sqli_case()), &findings[2..]).tally;
        assert_eq!((found.false_claims, found.counts().regression_fp), (0, 1));
    }

    #[test]
    fn precision_is_split_by_the_reported_severity() {
        let findings = [
            finding("CWE-89", High, 50),
            finding("CWE-79", High, 10),
            finding("CWE-79", Low, 20),
        ];
        let tally = score(&sqli_case(), None, &findings).tally;
        assert_eq!(tally.bands[&High].precision(), Some(0.5));
        assert_eq!(tally.bands[&Low].precision(), Some(0.0));
        assert!(!tally.bands.contains_key(&Medium));
        assert_eq!(tally.precision(), Some(1.0 / 3.0));
        assert_eq!(tally.recall(), Some(1.0));
    }

    #[test]
    fn only_asserted_findings_are_judged() {
        let hidden = |state| Finding {
            asserted: false,
            proof: state,
            confidence: Confidence::Low,
            ..finding("CWE-89", High, 50)
        };
        let findings = [
            hidden(ProofState::Refuted),
            hidden(ProofState::Refuted),
            hidden(ProofState::Mismatch),
            hidden(ProofState::NotAssessed),
        ];
        let tally = score(&sqli_case(), None, &findings).tally;
        assert_eq!(tally.counts(), counts(0, 0, 0));
        assert_eq!(
            tally.hidden,
            BTreeMap::from([
                (ProofState::Refuted, 2),
                (ProofState::Mismatch, 1),
                (ProofState::NotAssessed, 1),
            ])
        );
        assert_eq!(tally.confirmed, 0);
    }

    #[test]
    fn must_be_reachable_means_proven() {
        let unproven = Finding {
            proof: ProofState::NotAssessed,
            sinks: vec![Place { state: ProofState::NotAssessed, ..at(50) }],
            confidence: Confidence::Plausible,
            ..finding("CWE-89", High, 50)
        };
        let strict = score(&sqli_case(), None, std::slice::from_ref(&unproven));
        assert_eq!(strict.tally.counts(), counts(0, 1, 0));
        assert_eq!(strict.tally.recall(), Some(0.0));

        let mut lenient = sqli_case();
        lenient.ground_truth[0].must_be_reachable = false;
        let score = score(&lenient, None, &[unproven]);
        assert_eq!(score.tally.counts(), counts(1, 0, 0));
        assert_eq!(score.tally.confirmed, 0);
    }

    #[test]
    fn a_second_finding_on_a_matched_entry_is_a_duplicate() {
        let unproven = Finding {
            proof: ProofState::Error,
            confidence: Confidence::Plausible,
            ..finding("CWE-564", High, 50)
        };
        let findings = [finding("CWE-89", High, 50), finding("CWE-89", Low, 52), unproven];
        let tally = score(&sqli_case(), None, &findings).tally;
        assert_eq!(tally.counts(), counts(1, 0, 0));
        assert_eq!(tally.duplicates, 2);
        assert_eq!(tally.precision(), Some(1.0));
    }

    #[test]
    fn a_fixed_case_counts_regressions_apart() {
        let original = sqli_case();
        let mut fixed = case("a-fixed", vec![]);
        fixed.fixed_of = Some("a".into());
        let findings = [
            finding("CWE-564", High, 7),
            finding("CWE-89", High, 90),
            finding("CWE-79", High, 7),
        ];
        let tally = score(&fixed, Some(&original), &findings).tally;
        assert_eq!(tally.counts(), counts(0, 1, 2));
        assert_eq!(tally.precision(), Some(0.0));
        assert_eq!(tally.recall(), None);

        let clean = score(&fixed, Some(&original), &[]).tally;
        assert_eq!(clean.precision(), None);
    }

    #[test]
    fn severity_agreement_counts_over_and_under() {
        let case = case(
            "s",
            vec![
                gt("GT-001", "CWE-89", High, 10),
                gt("GT-002", "CWE-89", High, 30),
                gt("GT-003", "CWE-89", High, 50),
                gt("GT-004", "CWE-89", Medium, 70),
            ],
        );
        let findings = [
            finding("CWE-89", High, 10),
            finding("CWE-89", Critical, 30),
            finding("CWE-89", Low, 50),
            finding("CWE-89", High, 70),
        ];
        let tally = score(&case, None, &findings).tally;
        assert_eq!(
            (tally.severity_equal, tally.severity_over, tally.severity_under),
            (1, 2, 1)
        );
    }

    #[test]
    fn matching_does_not_depend_on_the_order_of_the_ground_truth() {
        // The finding on line 50 is nearest to GT-001, which the finding on line 56 cannot reach.
        // Taking the nearest finding entry by entry would match only one.
        let entries = [gt("GT-001", "CWE-89", High, 50), gt("GT-002", "CWE-89", High, 46)];
        let findings = [finding("CWE-89", High, 50), finding("CWE-89", High, 54)];
        for order in [entries.clone(), [entries[1].clone(), entries[0].clone()]] {
            let score = score(&case("g", order.to_vec()), None, &findings);
            assert_eq!(score.tally.counts(), counts(2, 0, 0));
            assert_eq!(score.found, ["GT-001", "GT-002"]);
        }
    }

    fn merged(severity: Severity, lines: &[u32]) -> Finding {
        Finding {
            sinks: lines.iter().map(|&l| at(l)).collect(),
            ..finding("CWE-89", severity, lines[0])
        }
    }

    #[test]
    fn a_merged_finding_covers_every_entry_it_has_a_sink_for() {
        let case = case(
            "m",
            vec![
                gt("GT-001", "CWE-89", Medium, 10),
                gt("GT-002", "CWE-89", High, 40),
                gt("GT-003", "CWE-89", High, 70),
            ],
        );
        let findings = [
            // Covers GT-001 and GT-002; line 200 is no entry.
            merged(High, &[10, 41, 200]),
            // Elsewhere.
            merged(High, &[90]),
            // Adds nothing to GT-001.
            merged(High, &[11]),
        ];
        let score = score(&case, None, &findings);
        assert_eq!(score.found, ["GT-001", "GT-002"]);
        assert_eq!(score.tally.counts(), counts(1, 1, 0));
        assert_eq!(score.tally.duplicates, 1);
        assert_eq!(score.tally.precision(), Some(0.5));
        assert_eq!(score.tally.recall(), Some(2.0 / 3.0));
        // Compared once, with the High of GT-002.
        assert_eq!(
            (score.tally.severity_equal, score.tally.severity_over, score.tally.severity_under),
            (1, 0, 0)
        );
    }

    #[test]
    fn a_match_through_another_sink_counts() {
        let score = score(&sqli_case(), None, &[merged(High, &[7, 52])]);
        assert_eq!(score.tally.counts(), counts(1, 0, 0));
        assert_eq!(score.tally.recall(), Some(1.0));
    }

    #[test]
    fn a_merged_sink_needs_its_own_proof() {
        let mut f = merged(High, &[7, 50]);
        f.sinks[1].state = ProofState::NotAssessed;
        let score = score(&sqli_case(), None, &[f]);
        assert_eq!((score.tally.found, score.tally.counts()), (0, counts(0, 1, 0)));
    }

    #[test]
    fn one_sink_place_covers_one_entry() {
        let case = case(
            "n",
            vec![gt("GT-001", "CWE-89", High, 50), gt("GT-002", "CWE-89", High, 52)],
        );
        let one = score(&case, None, &[merged(High, &[51])]);
        assert_eq!((one.tally.found, one.tally.counts()), (1, counts(1, 0, 0)));
        let two = score(&case, None, &[merged(High, &[50, 52])]);
        assert_eq!((two.tally.found, two.tally.counts()), (2, counts(1, 0, 0)));
    }

    #[test]
    fn the_window_includes_both_ends() {
        for (line, tp) in [(44, 0), (45, 1), (55, 1), (56, 0)] {
            let score = score(&sqli_case(), None, &[finding("CWE-89", High, line)]);
            assert_eq!(score.tally.counts(), counts(tp, 1 - tp, 0), "line {line}");
        }
    }

    #[test]
    fn a_wrong_family_or_place_does_not_match() {
        let no_cwe = Finding { cwe: None, ..finding("CWE-89", High, 50) };
        let mut no_line = finding("CWE-89", High, 50);
        no_line.sinks[0].location.line = None;
        for f in [finding("CWE-22", High, 50), no_cwe, no_line] {
            let score = score(&sqli_case(), None, &[f]);
            assert_eq!(score.tally.counts(), counts(0, 1, 0));
        }
    }

    #[test]
    fn sink_files_are_compared_by_components_from_the_end() {
        for (path, same) in [
            ("src/db/Query.java", true),
            ("/tmp/case/src/db/Query.java", true),
            ("./db/Query.java", true),
            ("src\\db\\Query.java", true),
            ("Query.java", true),
            ("src/web/Query.java", false),
            ("src/db/OtherQuery.java", false),
            ("mydb/Query.java", false),
            ("", false),
        ] {
            assert_eq!(same_file(path, "src/db/Query.java"), same, "{path}");
        }
    }
}
