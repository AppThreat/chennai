//! Checking a finding's claim against the data-flow slices of a rusi, golem, kosi or dosai report.
//!
//! Each backend turns its report into [`Flows`], and [`prove_flow`] decides what they show.
//! Matching a path against a claim is left to [`bind`]. What is added here is when the absence
//! of a path may be called a refutation: these analyzers list a source or a sink only when it
//! takes part in some flow, so a location they do not list is one they may not model at all.

use crate::agent::finding::Location;
use crate::agent::proof::{
    Analyzer, Claim, FlowPath, FlowStep, LINE_WINDOW, Proof, ProofKind, ProofState, bind, same_file,
};

/// The most roots a proof names.
const MAX_ROOTS: usize = 10;

/// What an analyzer calls the two ends of a path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ends {
    /// The kind of input, such as `http`.
    pub source: String,
    /// The kind of dangerous call, such as `sql`.
    pub sink: String,
    /// The full name of the dangerous call, or as much of it as the report has.
    pub call: String,
    /// The argument the value enters that call through, as the analyzer counts them, and its name
    /// when it is passed by name.
    pub argument: Option<(i64, Option<String>)>,
    /// The path ends at a call into the project's own code, and another path goes on from there.
    pub goes_on: bool,
}

/// The data-flow section of one report.
#[derive(Default)]
pub struct Flows {
    /// Every slice, from source to sink, with its report id.
    pub paths: Vec<FlowPath>,
    /// The ends of each of `paths`, in the same order.
    pub ends: Vec<Ends>,
    /// Sources and sinks the report lists, from its nodes and the ends of its slices.
    pub sources: Vec<FlowStep>,
    pub sinks: Vec<FlowStep>,
    /// Whether the analyzer ends a flow into another function at the call, not at the sink behind
    /// it. A missing path to a sink in another function than the source then shows nothing.
    pub ends_at_calls: bool,
    /// What the analyzer says it truncated, skipped or failed to read.
    pub gaps: Vec<String>,
}

impl Flows {
    pub fn add(&mut self, id: &str, steps: Vec<FlowStep>, ends: Ends) {
        if let (Some(first), Some(last)) = (steps.first(), steps.last()) {
            self.sources.push(first.clone());
            self.sinks.push(last.clone());
        }
        self.paths.push(FlowPath {
            id: (!id.is_empty()).then(|| id.to_string()),
            steps,
        });
        self.ends.push(ends);
    }
}

/// What a backend answers for all of its paths.
pub fn all_paths(flows: Option<Flows>) -> Option<(Vec<FlowPath>, bool)> {
    flows.map(|f| (f.paths, f.gaps.is_empty()))
}

/// The string in `value`, or an empty one.
pub fn text(value: &serde_json::Value) -> &str {
    value.as_str().unwrap_or("")
}

/// The elements of the array in `value`, or none.
pub fn list(value: &serde_json::Value) -> &[serde_json::Value] {
    value.as_array().map(Vec::as_slice).unwrap_or(&[])
}

/// The steps of a slice: the source, what lies between, and the sink. The ends come from the
/// slice's source and sink ids, because a long node list may be cut short.
pub fn slice_steps(
    source: &str,
    via: Option<&Vec<serde_json::Value>>,
    sink: &str,
    step: impl Fn(&str) -> Option<FlowStep>,
) -> Vec<FlowStep> {
    let mut steps = vec![step(source).unwrap_or_default()];
    for id in via.into_iter().flatten().filter_map(serde_json::Value::as_str) {
        if id != source
            && id != sink
            && let Some(s) = step(id)
        {
            steps.push(s);
        }
    }
    steps.push(step(sink).unwrap_or_default());
    steps
}

/// The first distinct, non-empty names, at most [`MAX_ROOTS`].
pub fn bounded_roots(names: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut roots: Vec<String> = Vec::new();
    for name in names {
        if roots.len() == MAX_ROOTS {
            break;
        }
        if !name.is_empty() && !roots.contains(&name) {
            roots.push(name);
        }
    }
    roots
}

/// Check `claim` against `flows`, or against the one slice `reference` names. `flows` is `None`
/// when the report has no data-flow section. `list_ids` tells the model how to see slice ids.
pub fn prove_flow(
    claim: Claim<'_>,
    reference: Option<&str>,
    analyzer: Analyzer,
    flows: Option<Flows>,
    list_ids: &str,
) -> Proof {
    let reference = reference.map(str::trim).filter(|r| !r.is_empty());
    let unproven = |state, reason: String| {
        Proof::without_witness(
            ProofKind::Dataflow,
            state,
            reference.unwrap_or(""),
            reason,
            Some(analyzer.clone()),
        )
    };
    let Some(flows) = flows else {
        return unproven(
            ProofState::NotAssessed,
            format!("the {} report has no data-flow section", analyzer.name),
        );
    };

    if let Some(id) = reference {
        let cited: Vec<FlowPath> = flows
            .paths
            .iter()
            .filter(|p| p.id.as_deref() == Some(id))
            .cloned()
            .collect();
        if cited.is_empty() {
            return unproven(
                ProofState::Error,
                format!("the report has no data-flow slice `{id}`; {list_ids}"),
            );
        }
        let mut proof = bind(claim, &cited, true, id, Some(analyzer.clone()));
        if proof.state == ProofState::Mismatch
            && let (Some(a), Some(b)) = (cited[0].steps.first(), cited[0].steps.last())
        {
            proof.reason = format!(
                "the cited slice runs from {} to {}, not from the claimed source to the claimed sink",
                position(&a.file, a.line),
                position(&b.file, b.line)
            );
        }
        return proof;
    }

    let mut proof = bind(claim, &flows.paths, flows.gaps.is_empty(), "", Some(analyzer.clone()));
    if proof.state == ProofState::Proven {
        proof.reference = proof.witness.as_ref().and_then(|w| w.id.clone()).unwrap_or_default();
        return proof;
    }
    // Some slice fits, but several places do: bind has said so.
    let fits = |p: &FlowPath| {
        bind(claim, std::slice::from_ref(p), true, "", None).state == ProofState::Proven
    };
    if flows.paths.iter().any(fits) {
        return proof;
    }

    let name = &analyzer.name;
    let sink = position(&claim.sink.file, claim.sink.line);
    let listed = |location: &Location, steps: &[FlowStep]| {
        location.line.is_some() && steps.iter().any(|s| is_at(location, s))
    };
    let (state, reason) = if !listed(claim.sink, &flows.sinks) {
        (
            ProofState::NotAssessed,
            format!(
                "{name} lists no data-flow sink at {sink}; it does not model that sink, or reports \
                 the flow at the call into another function"
            ),
        )
    } else if !listed(claim.source, &flows.sources) {
        (
            ProofState::NotAssessed,
            format!(
                "{name} lists no data-flow source at {}, so it may not model that source",
                position(&claim.source.file, claim.source.line)
            ),
        )
    } else if flows.ends_at_calls && !in_one_function(claim, &flows) {
        (
            ProofState::NotAssessed,
            format!(
                "the source and the sink at {sink} are in different functions, and {name} ends \
                 such a flow at the call"
            ),
        )
    } else if let Some(gap) = flows.gaps.first() {
        (
            ProofState::NotAssessed,
            format!("no slice matches, and the analysis was incomplete: {gap}"),
        )
    } else {
        (
            ProofState::Refuted,
            format!("{name} lists the claimed source and sink and reports no flow between them"),
        )
    };
    proof.state = state;
    proof.reason = reason;
    proof
}

fn position(file: &str, line: Option<u32>) -> String {
    match line {
        Some(line) => format!("{file}:{line}"),
        None => file.to_string(),
    }
}

/// Whether the report places the claimed source and the claimed sink in the same function.
fn in_one_function(claim: Claim<'_>, flows: &Flows) -> bool {
    flows.sources.iter().filter(|s| is_at(claim.source, s)).any(|source| {
        flows
            .sinks
            .iter()
            .any(|k| is_at(claim.sink, k) && !k.method.is_empty() && k.method == source.method)
    })
}

fn is_at(location: &Location, step: &FlowStep) -> bool {
    same_file(&location.file, &step.file)
        && matches!(
            (location.line, step.line),
            (Some(a), Some(b)) if a.abs_diff(b) <= LINE_WINDOW
        )
}

#[cfg(test)]
pub mod testing {
    use super::*;

    /// Check a claim given as two `(file, line)` pairs against a backend.
    pub fn check(
        backend: &dyn crate::shared::backend::Backend,
        source: (&str, u32),
        sink: (&str, u32),
        reference: Option<&str>,
    ) -> Proof {
        let at = |(file, line): (&str, u32)| Location {
            file: file.to_string(),
            line: Some(line),
            tag: None,
        };
        let (source, sink) = (at(source), at(sink));
        backend.prove(Claim { source: &source, sink: &sink }, reference)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(file: &str, line: u32) -> FlowStep {
        FlowStep {
            file: file.into(),
            line: Some(line),
            ..Default::default()
        }
    }

    fn run(flows: Flows, source: u32, sink: u32) -> Proof {
        let at = |line| Location { file: "a.x".into(), line: Some(line), tag: None };
        let (source, sink) = (at(source), at(sink));
        let analyzer = Analyzer { name: "test".into(), version: None, roots: Vec::new() };
        prove_flow(Claim { source: &source, sink: &sink }, None, analyzer, Some(flows), "")
    }

    fn two_flows() -> Flows {
        let mut flows = Flows::default();
        flows.add("one", vec![step("a.x", 10), step("a.x", 20)], Ends::default());
        flows.add("two", vec![step("a.x", 40), step("a.x", 50)], Ends::default());
        flows
    }

    #[test]
    fn a_refutation_needs_a_listed_source_a_listed_sink_and_a_complete_analysis() {
        assert_eq!(run(two_flows(), 10, 50).state, ProofState::Refuted);
        assert_eq!(run(two_flows(), 10, 90).state, ProofState::NotAssessed);
        assert_eq!(run(two_flows(), 90, 50).state, ProofState::NotAssessed);
        let mut cut = two_flows();
        cut.gaps.push("slice limit reached".into());
        let proof = run(cut, 10, 50);
        assert_eq!(proof.state, ProofState::NotAssessed);
        assert!(proof.reason.contains("slice limit"), "{}", proof.reason);
    }

    #[test]
    fn a_flow_that_ends_at_calls_refutes_only_within_one_function() {
        let within = |method: &str| {
            let mut flows = two_flows();
            flows.ends_at_calls = true;
            for step in flows.sinks.iter_mut().chain(flows.sources.iter_mut()) {
                step.method = if step.line < Some(30) { "f".into() } else { method.into() };
            }
            run(flows, 10, 50).state
        };
        assert_eq!(within("f"), ProofState::Refuted);
        assert_eq!(within("g"), ProofState::NotAssessed);
    }

    #[test]
    fn a_proof_without_a_reference_names_the_slice_it_used() {
        let proof = run(two_flows(), 40, 50);
        assert_eq!(proof.state, ProofState::Proven);
        assert_eq!(proof.reference, "two");
        assert_eq!(proof.path_count, 2);
    }

    #[test]
    fn roots_are_distinct_and_bounded() {
        let names = (0..50).map(|i| format!("r{}", i / 2)).chain([String::new()]);
        let roots = bounded_roots(names);
        assert_eq!(roots.len(), MAX_ROOTS);
        assert_eq!(roots[..2], ["r0", "r1"]);
    }
}
