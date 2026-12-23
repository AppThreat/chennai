//! Checking a claim against the data-flow slices of a rusi report.

use crate::agent::proof::{Analyzer, Claim, FlowStep, Proof};
use crate::shared::flow_proof::{Flows, bounded_roots, prove_flow, slice_steps};
use serde_json::Value;
use std::collections::HashMap;

pub fn prove(report: &Value, claim: Claim<'_>, reference: Option<&str>) -> Proof {
    prove_flow(
        claim,
        reference,
        analyzer(report),
        flows(report),
        "rusi_flows prints the id of each slice",
    )
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or(&[])
}

/// The entry points rusi found, or else the workspace's crates.
fn analyzer(report: &Value) -> Analyzer {
    let endpoints = list(&report["api_endpoints"])
        .iter()
        .map(|e| format!("{} {}", text(&e["method"]), text(&e["path"])).trim().to_string());
    let mut roots = bounded_roots(endpoints);
    if roots.is_empty() {
        roots = bounded_roots(list(&report["modules"]).iter().map(|m| text(&m["name"]).to_string()));
    }
    Analyzer {
        name: "rusi".into(),
        version: report["tool"]["version"].as_str().map(String::from),
        roots,
    }
}

fn step(node: &Value) -> FlowStep {
    FlowStep {
        file: text(&node["position"]["filename"]).to_string(),
        line: node["position"]["line"]
            .as_u64()
            .and_then(|l| u32::try_from(l).ok())
            .filter(|l| *l > 0),
        method: text(&node["function"]).to_string(),
        code: text(&node["name"]).to_string(),
    }
}

/// `None` when the report was made without data-flow analysis.
fn flows(report: &Value) -> Option<Flows> {
    let df = &report["data_flow"];
    if !matches!(text(&df["mode"]), "security" | "security-deps") {
        return None;
    }
    let nodes: HashMap<&str, &Value> =
        list(&df["nodes"]).iter().map(|n| (text(&n["id"]), n)).collect();
    let mut flows = Flows {
        gaps: gaps(report),
        ends_at_calls: true,
        ..Default::default()
    };
    for node in nodes.values() {
        match text(&node["kind"]) {
            "source" => flows.sources.push(step(node)),
            "sink" => flows.sinks.push(step(node)),
            _ => {}
        }
    }
    for slice in list(&df["slices"]) {
        let steps = slice_steps(
            text(&slice["source_id"]),
            slice["node_ids"].as_array(),
            text(&slice["sink_id"]),
            |id| nodes.get(id).map(|n| step(n)),
        );
        flows.add(text(&slice["id"]), steps);
    }
    Some(flows)
}

/// The diagnostics that say part of the code was not analyzed. A `resolution` note about one
/// unresolved call is normal and does not count.
fn gaps(report: &Value) -> Vec<String> {
    list(&report["diagnostics"])
        .iter()
        .filter(|d| {
            matches!(text(&d["kind"]), "parse" | "module-resolution" | "backend" | "macro")
                || text(&d["message"]).contains("truncated")
        })
        .map(|d| text(&d["message"]).to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::agent::proof::ProofState::*;
    use crate::rusi::{RusiCtx, loader::LoadedReport};
    use crate::shared::flow_proof::testing::check;
    use serde_json::{Value, json};

    const ENV_SLICE: &str = "df-slice-79f833b1e88f4faa";

    /// Cut from a rusi 4.6.0 report. `main` passes an environment variable through two calls into
    /// a `Command` in `run.rs`, and a command-line argument into `read_to_string`.
    fn report() -> Value {
        serde_json::from_str(include_str!("fixtures/flows-4.6.0.json")).unwrap()
    }

    fn ctx(report: Value) -> RusiCtx {
        RusiCtx {
            report: LoadedReport { report, report_path: String::new() },
            source_root: String::new(),
            callgraph_path: None,
            dataflow_path: None,
        }
    }

    #[test]
    fn the_claimed_flow_is_proven_with_a_witness() {
        let ctx = ctx(report());
        for reference in [None, Some(ENV_SLICE)] {
            // The sink of a flow into another function is the call, not the `Command` behind it.
            let proof = check(&ctx, ("src/main.rs", 4), ("src/main.rs", 6), reference);
            assert_eq!(proof.state, Proven, "{}", proof.reason);
            assert_eq!(proof.reference, ENV_SLICE);
            let witness = proof.witness.unwrap();
            assert_eq!(witness.id.as_deref(), Some(ENV_SLICE));
            assert_eq!(witness.steps.len(), 5);
            assert_eq!(witness.steps[0].line, Some(4));
            assert_eq!(witness.steps[4].line, Some(6));
            let analyzer = proof.analyzer.unwrap();
            assert_eq!(analyzer.version.as_deref(), Some("4.6.0"));
            assert_eq!(analyzer.roots, ["demo"]);
        }
    }

    #[test]
    fn another_sink_or_source_is_not_proven() {
        let ctx = ctx(report());
        for (source, sink) in [
            (("src/main.rs", 4), ("src/main.rs", 30)),
            (("src/main.rs", 20), ("src/main.rs", 6)),
        ] {
            assert_eq!(check(&ctx, source, sink, None).state, NotAssessed);
            assert_eq!(check(&ctx, source, sink, Some(ENV_SLICE)).state, Mismatch);
        }
    }

    #[test]
    fn two_listed_ends_without_a_slice_are_refuted() {
        let proof = check(&ctx(report()), ("src/main.rs", 4), ("src/main.rs", 9), None);
        assert_eq!(proof.state, Refuted, "{}", proof.reason);
    }

    #[test]
    fn a_sink_inside_a_callee_is_not_refuted() {
        // The flow is real, but rusi reports it at the call in `main`.
        let proof = check(&ctx(report()), ("src/main.rs", 4), ("src/run.rs", 8), None);
        assert_eq!(proof.state, NotAssessed, "{}", proof.reason);
        assert!(proof.reason.contains("different functions"), "{}", proof.reason);
    }

    #[test]
    fn a_parse_failure_stops_a_refutation() {
        let mut broken = report();
        broken["diagnostics"] = json!([{ "kind": "parse", "message": "failed to parse src/bad.rs" }]);
        let proof = check(&ctx(broken), ("src/main.rs", 4), ("src/main.rs", 9), None);
        assert_eq!(proof.state, NotAssessed);
    }

    #[test]
    fn an_unknown_slice_is_an_error_that_says_how_to_list_ids() {
        let proof = check(&ctx(report()), ("src/main.rs", 4), ("src/main.rs", 6), Some("df-slice-0"));
        assert_eq!(proof.state, Error);
        assert!(proof.reason.contains("rusi_flows"), "{}", proof.reason);
    }

    #[test]
    fn a_missing_section_is_not_assessed() {
        let mut off = report();
        off["data_flow"] = Value::Null;
        for reference in [None, Some(ENV_SLICE)] {
            let proof = check(&ctx(off.clone()), ("src/main.rs", 4), ("src/main.rs", 6), reference);
            assert_eq!(proof.state, NotAssessed);
        }
    }

    #[test]
    fn malformed_reports_do_not_panic() {
        for report in [
            json!(null),
            json!([1, 2]),
            json!({ "data_flow": "x" }),
            json!({ "data_flow": { "mode": "security" } }),
            json!({ "data_flow": { "mode": "security", "nodes": 3, "slices": [1, null, { "node_ids": [4] }] } }),
            json!({ "data_flow": { "mode": "security", "nodes": [{ "id": 1, "position": { "line": -4 } }], "slices": {} } }),
        ] {
            let proof = check(&ctx(report), ("a.rs", 1), ("a.rs", 2), None);
            assert_ne!(proof.state, Proven);
        }
    }
}
