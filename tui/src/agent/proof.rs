//! What a finding's proof shows, and the check that ties a proof to the claim it is made for.
//!
//! Every analyzer answers with [`FlowPath`]s in the same shape. [`bind`] then decides whether one
//! of them starts at the claimed source and ends at the claimed sink. An analyzer that returns
//! some path has not proven a claim about another one.

use super::cwe::cwe_family;
use super::finding::Location;
use serde::{Deserialize, Serialize};

/// How far a reported line may be from the line of a path's end, in either direction. Statements
/// that span lines are reported at their first line by some analyzers and at the argument by others.
pub const LINE_WINDOW: u32 = 2;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ProofState {
    /// The analyzer reproduced the claim: a path from the claimed source to the claimed sink, or,
    /// for [`ProofKind::Evidence`], the record the claim names.
    Proven,
    /// A rule of chennai fits the code at the claimed place by a pattern on its text, or by a name such
    /// as `password`. It does not show that a value arrives, or that the name says the truth.
    Matched,
    /// The analyzer ran to completion and found nothing. This says what the analyzer found, not
    /// that the code is safe.
    Refuted,
    /// The analyzer returned paths, and none of them is the claimed one.
    Mismatch,
    /// The analyzer failed. Nothing is known, and the same proof may succeed when run again.
    Error,
    /// No analyzer checked the claim, or it could not look at everything.
    NotAssessed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProofKind {
    /// A data-flow path from a source to a sink.
    Dataflow,
    /// A record in an analyzer's report, such as a missing hardening flag of a binary.
    Evidence,
    /// A run of the code that failed, each time it was repeated.
    Execution,
}

impl ProofState {
    /// The state as reports say it. Only `Refuted` says that no path was found.
    pub fn words(self) -> &'static str {
        match self {
            ProofState::Proven => "proven",
            ProofState::Matched => "matched (a rule fits the code here, by a pattern or a name, which proves nothing)",
            ProofState::Refuted => "refuted (no path found)",
            ProofState::Mismatch => "mismatch (what was found does not match the claim)",
            ProofState::Error => "error (the analyzer failed, nothing is known)",
            ProofState::NotAssessed => "not assessed (the claim was not checked)",
        }
    }
}

/// The analyzer behind a proof.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Analyzer {
    /// `atom`, `rusi`, `golem`, `kosi`, `dosai` or `blint`.
    pub name: String,
    /// The version the analyzer reports for itself.
    pub version: Option<String>,
    /// Where the analysis started: source tags, entry points or packages.
    #[serde(default)]
    pub roots: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowStep {
    pub file: String,
    /// `None` when the analyzer has no position, which some report as line 0.
    pub line: Option<u32>,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub code: String,
}

/// A path from source to sink, in that order.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowPath {
    /// The analyzer's own identifier, when it has one.
    pub id: Option<String>,
    pub steps: Vec<FlowStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Proof {
    pub kind: ProofKind,
    pub state: ProofState,
    /// What was run or looked up: a chen expression, a slice id or an evidence id.
    pub reference: String,
    /// One sentence on why the proof has this state.
    pub reason: String,
    /// The number of paths or records the analyzer returned.
    pub path_count: usize,
    /// The path that connects the claimed places. Set for a proven data flow, and for one that
    /// does not show the claimed kind of weakness.
    pub witness: Option<FlowPath>,
    pub analyzer: Option<Analyzer>,
}

impl Proof {
    /// A proof without a witness.
    pub fn without_witness(
        kind: ProofKind,
        state: ProofState,
        reference: &str,
        reason: impl Into<String>,
        analyzer: Option<Analyzer>,
    ) -> Self {
        Proof {
            kind,
            state,
            reference: reference.to_string(),
            reason: reason.into(),
            path_count: 0,
            witness: None,
            analyzer,
        }
    }
}

/// The part of a finding that a proof has to reproduce.
#[derive(Debug, Clone, Copy)]
pub struct Claim<'a> {
    pub source: &'a Location,
    pub sink: &'a Location,
}

/// Whether a data flow from source to sink can show a weakness with this CWE. It shows that input
/// arrives somewhere. It does not show that a check is missing, that an algorithm is weak or that
/// a call can fail.
pub fn shown_by_data_flow(cwe: &str) -> bool {
    match cwe_family(cwe).as_str() {
        "command-injection" | "sql-injection" | "xss" | "code-injection" | "crlf-injection"
        | "ldap-injection" | "xxe" | "path-traversal" | "deserialization" | "ssrf"
        | "open-redirect" | "info-leak" | "resource-exhaustion" | "memory-bounds"
        | "integer-overflow" => true,
        // Improper input validation and injection in general, then XML, file inclusion, format
        // strings, uploads, reflection, XPath, mass assignment and prototype pollution, and the
        // address of a WebView and the target of an intent in Android.
        other => matches!(
            other,
            "CWE-926" | "CWE-939" | "CWE-20" | "CWE-74" | "CWE-91" | "CWE-98" | "CWE-99" | "CWE-134" | "CWE-434"
                | "CWE-470" | "CWE-643" | "CWE-915" | "CWE-1321"
        ),
    }
}

impl Proof {
    /// Take back what a data flow says for or against a weakness that no flow can show.
    pub fn limit_to(mut self, cwe: Option<&str>) -> Self {
        if let Some(cwe) = cwe
            && self.kind == ProofKind::Dataflow
            && !shown_by_data_flow(cwe)
        {
            let family = cwe_family(cwe);
            self.reason = match self.state {
                ProofState::Proven => format!("a path connects the claimed places, but a data flow does not show {family}"),
                // A check that is missing is on no path, so this refutes nothing.
                ProofState::Refuted | ProofState::Mismatch => {
                    format!("the claimed path was not found, which says nothing here because a data flow does not show {family}")
                }
                _ => return self,
            };
            self.state = ProofState::NotAssessed;
        }
        self
    }
}

/// Check `paths` against `claim`. `complete` is false when the analyzer had more paths than it
/// returned, in which case the absence of a match shows nothing.
pub fn bind(
    claim: Claim<'_>,
    paths: &[FlowPath],
    complete: bool,
    reference: &str,
    analyzer: Option<Analyzer>,
) -> Proof {
    let mut proof =
        Proof::without_witness(ProofKind::Dataflow, ProofState::NotAssessed, reference, "", analyzer);
    proof.path_count = paths.len();

    let matching: Vec<&FlowPath> = paths
        .iter()
        .filter(|p| match (p.steps.first(), p.steps.last()) {
            (Some(first), Some(last)) if p.steps.len() > 1 => {
                at(claim.source, first) && at(claim.sink, last)
            }
            _ => false,
        })
        .collect();

    // A location without a line, or a bare file name that several directories share, can fit
    // unrelated paths. It names one place only when all the paths it fits agree on their ends.
    let precise = claim.source.line.is_some() && claim.sink.line.is_some();
    let ends = |p: &FlowPath| {
        let (a, b) = (&p.steps[0], &p.steps[p.steps.len() - 1]);
        let lines = if precise { (None, None) } else { (a.line, b.line) };
        (a.file.clone(), b.file.clone(), lines)
    };
    let ambiguous = matching.windows(2).any(|w| ends(w[0]) != ends(w[1]));

    let (state, reason) = if ambiguous {
        (
            ProofState::Mismatch,
            "the claimed locations fit several different paths; give full file paths and lines"
                .to_string(),
        )
    } else if let Some(witness) = matching.iter().min_by_key(|p| distance(claim, p)) {
        proof.witness = Some((*witness).clone());
        (ProofState::Proven, "a path connects the claimed source and sink".to_string())
    } else if !complete {
        (
            ProofState::NotAssessed,
            format!("none of the first {} paths is the claimed one, and there are more", paths.len()),
        )
    } else if paths.is_empty() {
        (ProofState::Refuted, "the analyzer found no path".to_string())
    } else {
        (
            ProofState::Mismatch,
            format!("the analyzer returned {} path(s), none from the claimed source to the claimed sink", paths.len()),
        )
    };
    proof.state = state;
    proof.reason = reason;
    proof
}

fn at(location: &Location, step: &FlowStep) -> bool {
    same_file(&location.file, &step.file)
        && match (location.line, step.line) {
            (Some(claimed), Some(actual)) => claimed.abs_diff(actual) <= LINE_WINDOW,
            (Some(_), None) => false,
            (None, _) => true,
        }
}

fn distance(claim: Claim<'_>, path: &FlowPath) -> u32 {
    let off = |l: &Location, s: Option<&FlowStep>| match (l.line, s.and_then(|s| s.line)) {
        (Some(a), Some(b)) => a.abs_diff(b),
        _ => 0,
    };
    off(claim.source, path.steps.first()) + off(claim.sink, path.steps.last())
}

/// Whether two paths name one file. Analyzers report paths relative to different directories, so
/// one path may be the tail of the other, compared by whole components.
pub fn same_file(a: &str, b: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn loc(file: &str, line: impl Into<Option<u32>>) -> Location {
        Location { file: file.into(), line: line.into(), tag: None }
    }

    fn path(source: (&str, u32), sink: (&str, u32)) -> FlowPath {
        let step = |(file, line): (&str, u32)| FlowStep {
            file: file.into(),
            line: (line > 0).then_some(line),
            ..Default::default()
        };
        FlowPath { id: None, steps: vec![step(source), step(sink)] }
    }

    fn check(source: Location, sink: Location, paths: &[FlowPath], complete: bool) -> Proof {
        bind(Claim { source: &source, sink: &sink }, paths, complete, "expr", None)
    }

    #[test]
    fn the_claimed_path_is_proven_and_kept() {
        let paths = [path(("src/A.java", 3), ("src/B.java", 40)), path(("src/A.java", 10), ("src/B.java", 20))];
        let p = check(loc("A.java", 11), loc("/work/src/B.java", 20), &paths, true);
        assert_eq!(p.state, ProofState::Proven);
        assert_eq!(p.witness.as_ref(), Some(&paths[1]));
        assert_eq!(p.path_count, 2);
    }

    #[test]
    fn a_flow_proves_only_what_a_flow_can_show() {
        let proven = || check(loc("a.py", 1), loc("a.py", 9), &[path(("a.py", 1), ("a.py", 9))], true);
        for cwe in [None, Some("CWE-78"), Some("22"), Some("CWE-1321")] {
            assert_eq!(proven().limit_to(cwe).state, ProofState::Proven, "{cwe:?}");
        }
        for cwe in ["CWE-306", "CWE-862", "CWE-248", "CWE-328", "CWE-9999", "a weakness"] {
            let proof = proven().limit_to(Some(cwe));
            assert_eq!(proof.state, ProofState::NotAssessed, "{cwe}");
            assert!(proof.witness.is_some());
            // That there is no path is no answer either.
            let other = [path(("c", 1), ("d", 1))];
            for paths in [&[][..], &other[..]] {
                let proof = check(loc("a.py", 1), loc("a.py", 9), paths, true).limit_to(Some(cwe));
                assert_eq!(proof.state, ProofState::NotAssessed, "{cwe}");
                assert!(proof.reason.contains("says nothing"), "{}", proof.reason);
            }
        }
        let none = check(loc("a.py", 1), loc("a.py", 9), &[], true);
        assert_eq!(none.limit_to(Some("CWE-78")).state, ProofState::Refuted);
    }

    #[test]
    fn a_path_that_ends_or_starts_elsewhere_is_a_mismatch() {
        let paths = [path(("src/A.java", 10), ("src/B.java", 20))];
        for (source, sink) in [
            (loc("src/A.java", 10), loc("src/B.java", 23)),
            (loc("src/A.java", 13), loc("src/B.java", 20)),
            (loc("src/A.java", 10), loc("src/C.java", 20)),
            (loc("src/B.java", 20), loc("src/A.java", 10)),
        ] {
            let p = check(source, sink, &paths, true);
            assert_eq!(p.state, ProofState::Mismatch);
            assert!(p.witness.is_none());
        }
    }

    #[test]
    fn no_path_refutes_only_a_complete_answer() {
        assert_eq!(check(loc("a", 1), loc("b", 1), &[], true).state, ProofState::Refuted);
        assert_eq!(check(loc("a", 1), loc("b", 1), &[], false).state, ProofState::NotAssessed);
        let other = [path(("c", 1), ("d", 1))];
        assert_eq!(check(loc("a", 1), loc("b", 1), &other, false).state, ProofState::NotAssessed);
    }

    #[test]
    fn a_location_without_a_line_must_fit_one_place() {
        let one = [path(("A.java", 10), ("B.java", 20)), path(("A.java", 10), ("B.java", 20))];
        assert_eq!(check(loc("A.java", None), loc("B.java", None), &one, true).state, ProofState::Proven);
        let two = [path(("A.java", 10), ("B.java", 20)), path(("A.java", 10), ("B.java", 90))];
        assert_eq!(check(loc("A.java", None), loc("B.java", None), &two, true).state, ProofState::Mismatch);
    }

    #[test]
    fn a_file_name_shared_by_two_directories_is_ambiguous() {
        let paths = [path(("x/A.java", 1), ("x/B.java", 5)), path(("y/A.java", 1), ("y/B.java", 5))];
        assert_eq!(check(loc("A.java", 1), loc("B.java", 5), &paths, true).state, ProofState::Mismatch);
        assert_eq!(check(loc("x/A.java", 1), loc("x/B.java", 5), &paths, true).state, ProofState::Proven);
    }

    #[test]
    fn an_unknown_line_does_not_match_a_claimed_one() {
        let paths = [path(("A.java", 0), ("B.java", 20))];
        assert_eq!(check(loc("A.java", 1), loc("B.java", 20), &paths, true).state, ProofState::Mismatch);
    }

    #[test]
    fn a_single_step_is_not_a_path() {
        let single = FlowPath { id: None, steps: vec![FlowStep { file: "A.java".into(), line: Some(1), ..Default::default() }] };
        assert_eq!(check(loc("A.java", 1), loc("A.java", 1), &[single], true).state, ProofState::Mismatch);
    }

    #[test]
    fn files_are_compared_by_component() {
        assert!(same_file("./src/a.go", "/repo/src/a.go"));
        assert!(same_file("src\\a.cs", "src/a.cs"));
        assert!(!same_file("ta.go", "a.go"));
        assert!(!same_file("", "a.go"));
    }
}
