//! Checking a claim against the data-flow slices of a golem report.

use super::query::golem_loc;
use crate::agent::proof::{Analyzer, Claim, FlowStep, Proof};
use crate::shared::flow_proof::{Ends, Flows, bounded_roots, list, prove_flow, slice_steps, text};
use serde_json::Value;
use std::collections::HashMap;

pub fn prove(report: &Value, claim: Claim<'_>, reference: Option<&str>) -> Proof {
    prove_flow(
        claim,
        reference,
        analyzer(report),
        flows(report),
        "golem_flows prints the id of each slice",
    )
}

/// The HTTP routes golem found, or else the root modules.
fn analyzer(report: &Value) -> Analyzer {
    let routes = list(&report["apiEndpoints"])
        .iter()
        .filter(|e| text(&e["kind"]) == "http-route")
        .map(|e| format!("{} {}", text(&e["method"]), text(&e["path"])).trim().to_string());
    let mut roots = bounded_roots(routes);
    if roots.is_empty() {
        let modules = list(&report["rootModules"]).iter();
        roots = bounded_roots(modules.map(|m| text(&m["path"]).to_string()));
    }
    Analyzer {
        name: "golem".into(),
        version: report["tool"]["version"].as_str().map(String::from),
        roots,
    }
}

fn step(node: &Value) -> FlowStep {
    let (file, line) = golem_loc(node);
    FlowStep {
        file,
        line: u32::try_from(line).ok().filter(|l| *l > 0),
        method: text(&node["function"]).to_string(),
        code: node["symbol"].as_str().unwrap_or_else(|| text(&node["name"])).to_string(),
    }
}

/// `None` when the report was made without taint analysis: `--dataflow none` leaves the section
/// out, and `--dataflow crypto` traces only cryptographic material.
pub fn flows(report: &Value) -> Option<Flows> {
    let df = &report["dataFlow"];
    if !matches!(text(&df["mode"]), "security" | "all") {
        return None;
    }
    let nodes: HashMap<&str, &Value> =
        list(&df["nodes"]).iter().map(|n| (text(&n["id"]), n)).collect();
    let mut flows = Flows {
        gaps: gaps(report),
        ..Default::default()
    };
    for node in nodes.values() {
        if node["source"].as_bool() == Some(true) {
            flows.sources.push(step(node));
        }
        if node["sink"].as_bool() == Some(true) {
            flows.sinks.push(step(node));
        }
    }
    // golem leaves `slices` out when there are none.
    for slice in list(&df["slices"]) {
        let steps = slice_steps(
            text(&slice["sourceId"]),
            slice["nodeIds"].as_array(),
            text(&slice["sinkId"]),
            |id| nodes.get(id).map(|n| step(n)),
        );
        let ends = Ends {
            source: text(&slice["sourceCategory"]).to_string(),
            sink: text(&slice["sinkCategory"]).to_string(),
            call: slice["sinkSymbol"].as_str().unwrap_or_else(|| text(&slice["sinkName"])).to_string(),
            // The key of a flow has the number after the name of the call.
            argument: text(&slice["flowKey"])
                .split('|')
                .skip_while(|part| Some(*part) != slice["sinkSymbol"].as_str())
                .nth(1)
                .and_then(|n| Some((n.parse().ok()?, None))),
            goes_on: false,
        };
        flows.add(text(&slice["id"]), steps, ends);
    }
    Some(flows)
}

/// What golem says it did not analyze: a budget it ran into, functions it skipped, packages that
/// did not load or type-check, and failures of the data-flow pass itself.
fn gaps(report: &Value) -> Vec<String> {
    let df = &report["dataFlow"];
    // A missing module comes first: it takes the flows of each package that uses it.
    let (missing, other): (Vec<&Value>, Vec<&Value>) = list(&report["diagnostics"])
        .iter()
        .filter(|d| text(&d["kind"]) != "memsafe")
        .partition(|d| text(&d["kind"]) == crate::golem::runner::MISSING_MODULE);
    let mut gaps: Vec<String> = missing
        .iter()
        .map(|d| {
            format!(
                "{}. Weaknesses in the packages that use it can be missed. Run `go mod download` where the network \
                 is allowed, then scan again",
                text(&d["message"])
            )
        })
        .collect();
    if df["stats"]["truncated"].as_bool() == Some(true) {
        let reasons = list(&df["stats"]["truncationReasons"]);
        gaps.push(
            reasons.first().map_or("the data-flow results were truncated", text).to_string(),
        );
    }
    let skipped = df["stats"]["skippedFunctionCount"].as_u64().unwrap_or(0);
    if skipped > 0 {
        gaps.push(format!("{skipped} large functions were skipped"));
    }
    gaps.extend(other.iter().map(|d| text(&d["message"]).to_string()));
    gaps.extend(
        list(&df["diagnostics"])
            .iter()
            .filter(|d| {
                matches!(
                    text(&d["kind"]),
                    "dataflow" | "dataflow-budget" | "dataflow-patterns" | "callgraph"
                ) || text(&d["message"]).contains("iteration cap")
                    || text(&d["message"]).contains("limit reached")
            })
            .map(|d| text(&d["message"]).to_string()),
    );
    gaps
}

#[cfg(test)]
mod tests {
    use crate::agent::proof::ProofState::*;
    use crate::golem::{GolemCtx, loader::LoadedReport};
    use crate::shared::flow_proof::testing::check;
    use serde_json::{Value, json};

    const EXEC_SINK: u32 = 17;

    /// Cut from a golem 4.6.0 report. A query parameter passes through two functions into
    /// `exec.Command` in `run.go`, and a form value is written back to the response.
    fn report() -> Value {
        serde_json::from_str(include_str!("fixtures/flows-4.6.0.json")).unwrap()
    }

    fn ctx(report: Value) -> GolemCtx {
        GolemCtx {
            report: LoadedReport { report: report.into(), report_path: String::new() },
            source_root: String::new(),
            callgraph_path: None,
            dataflow_path: None,
        }
    }

    fn command_slice() -> String {
        let report = report();
        let slices = report["dataFlow"]["slices"].as_array().unwrap();
        let slice = slices.iter().find(|s| s["sinkName"] == "Command").unwrap();
        slice["id"].as_str().unwrap().to_string()
    }

    #[test]
    fn the_claimed_flow_is_proven_with_a_witness() {
        let ctx = ctx(report());
        let id = command_slice();
        for reference in [None, Some(id.as_str())] {
            let proof = check(&ctx, ("main.go", 6), ("run.go", EXEC_SINK), reference);
            assert_eq!(proof.state, Proven, "{}", proof.reason);
            assert_eq!(proof.reference, id);
            let witness = proof.witness.unwrap();
            assert_eq!(witness.steps.len(), 6);
            assert_eq!(witness.steps[3].code, "example.com/demo.prepare");
            assert_eq!(witness.steps[5].file, "/src/go/run.go");
            let analyzer = proof.analyzer.unwrap();
            assert_eq!(analyzer.version.as_deref(), Some("4.6.0"));
            assert_eq!(analyzer.roots, ["/echo", "/run"]);
        }
    }

    #[test]
    fn a_slice_whose_node_list_is_cut_short_still_ends_at_its_sink() {
        let mut cut = report();
        for slice in cut["dataFlow"]["slices"].as_array_mut().unwrap() {
            slice["nodeIds"].as_array_mut().unwrap().truncate(2);
        }
        let proof = check(&ctx(cut), ("main.go", 6), ("run.go", EXEC_SINK), None);
        assert_eq!(proof.state, Proven, "{}", proof.reason);
    }

    #[test]
    fn another_sink_or_source_is_not_proven() {
        let ctx = ctx(report());
        let id = command_slice();
        for (source, sink) in [
            (("main.go", 6), ("run.go", 40)),
            (("main.go", 30), ("run.go", EXEC_SINK)),
        ] {
            assert_eq!(check(&ctx, source, sink, None).state, NotAssessed);
            assert_eq!(check(&ctx, source, sink, Some(&id)).state, Mismatch);
        }
    }

    #[test]
    fn two_listed_ends_without_a_slice_are_refuted() {
        let proof = check(&ctx(report()), ("main.go", 12), ("run.go", EXEC_SINK), None);
        assert_eq!(proof.state, Refuted, "{}", proof.reason);
    }

    #[test]
    fn what_golem_left_out_stops_a_refutation() {
        let load = json!([{ "kind": "package", "message": "undefined: undefined" }]);
        let budget = json!({ "truncated": true, "truncationReasons": ["slice limit reached"] });
        let skipped = json!({ "skippedFunctionCount": 3 });
        let edits: [&dyn Fn(&mut Value); 3] = [
            &|r| r["diagnostics"] = load.clone(),
            &|r| r["dataFlow"]["stats"] = budget.clone(),
            &|r| r["dataFlow"]["stats"] = skipped.clone(),
        ];
        for edit in edits {
            let mut cut = report();
            edit(&mut cut);
            let proof = check(&ctx(cut), ("main.go", 12), ("run.go", EXEC_SINK), None);
            assert_eq!(proof.state, NotAssessed, "{}", proof.reason);
        }
    }

    #[test]
    fn an_unknown_slice_is_an_error_that_says_how_to_list_ids() {
        let proof = check(&ctx(report()), ("main.go", 6), ("run.go", EXEC_SINK), Some("seam-slice|x"));
        assert_eq!(proof.state, Error);
        assert!(proof.reason.contains("golem_flows"), "{}", proof.reason);
    }

    #[test]
    fn a_missing_section_is_not_assessed() {
        for mode in [None, Some("crypto")] {
            let mut off = report();
            match mode {
                Some(mode) => off["dataFlow"]["mode"] = json!(mode),
                None => {
                    off.as_object_mut().unwrap().remove("dataFlow");
                }
            }
            let proof = check(&ctx(off), ("main.go", 6), ("run.go", EXEC_SINK), None);
            assert_eq!(proof.state, NotAssessed);
        }
    }

    #[test]
    fn malformed_reports_do_not_panic() {
        for report in [
            json!(null),
            json!("x"),
            json!({ "dataFlow": [] }),
            json!({ "dataFlow": { "mode": "all" } }),
            json!({ "dataFlow": { "mode": "all", "nodes": {}, "slices": [7, { "nodeIds": "x" }] } }),
            json!({ "dataFlow": { "mode": "all", "stats": 1, "diagnostics": [2], "nodes": [{ "position": { "line": 1e30 } }] } }),
        ] {
            let proof = check(&ctx(report), ("a.go", 1), ("a.go", 2), None);
            assert_ne!(proof.state, Proven);
        }
    }
}
