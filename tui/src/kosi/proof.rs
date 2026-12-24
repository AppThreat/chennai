//! Checking a claim against the data-flow slices of a kosi report.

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
        "kosi_flows prints the id of each slice",
    )
}

/// The HTTP routes kosi found, or else the modules.
fn analyzer(report: &Value) -> Analyzer {
    let routes = list(&report["apiEndpoints"]).iter().map(|e| {
        let method = list(&e["httpMethod"]).first().map_or("", text);
        format!("{method} {}", text(&e["pathTemplate"])).trim().to_string()
    });
    let mut roots = bounded_roots(routes);
    if roots.is_empty() {
        roots = bounded_roots(list(&report["modules"]).iter().map(|m| text(&m["name"]).to_string()));
    }
    Analyzer {
        name: "kosi".into(),
        version: report["tool"]["version"].as_str().map(String::from),
        roots,
    }
}

fn step(node: &Value, function: &str) -> FlowStep {
    let position = &node["position"];
    let line = position["line"].as_u64().and_then(|l| u32::try_from(l).ok());
    FlowStep {
        file: text(&position["filename"]).to_string(),
        line: line.filter(|l| *l > 0),
        method: function.to_string(),
        code: text(&node["name"]).to_string(),
    }
}

/// `None` when the report has no taint analysis: the `syntax` backend leaves the section out.
pub fn flows(report: &Value) -> Option<Flows> {
    let df = &report["dataFlow"];
    if !df.is_object() || text(&df["mode"]) == "none" {
        return None;
    }
    let nodes: HashMap<&str, &Value> =
        list(&df["nodes"]).iter().map(|n| (text(&n["id"]), n)).collect();
    let mut flows = Flows {
        gaps: gaps(report),
        ..Default::default()
    };
    for slice in list(&df["slices"]) {
        let id = text(&slice["id"]);
        // Such a slice rests on names alone: kosi found no path from the source to the sink.
        if text(&slice["pathKind"]) == "symbol-only" {
            flows.gaps.push(format!("kosi suspects the flow {id} but has no path for it"));
            continue;
        }
        let (source, sink) = (text(&slice["sourceId"]), text(&slice["sinkId"]));
        // A node does not name its function. The slice names those of its ends, and has one frame
        // for each node unless it was cut.
        let (ids, frames) = (list(&slice["nodeIds"]), list(&slice["frames"]));
        let mut functions: HashMap<&str, &str> = HashMap::new();
        if ids.len() == frames.len() {
            functions.extend(ids.iter().map(text).zip(frames.iter().map(|f| text(&f["function"]))));
        }
        functions.insert(source, text(&slice["sourceFunction"]));
        functions.insert(sink, text(&slice["sinkFunction"]));
        let mut steps = slice_steps(source, slice["nodeIds"].as_array(), sink, |id| {
            nodes.get(id).map(|n| step(n, functions.get(id).copied().unwrap_or("")))
        });
        // The node of an endpoint parameter is named after a register, not after the parameter.
        for (step, name) in [(0, "sourceName"), (steps.len() - 1, "sinkName")] {
            steps[step].code = text(&slice[name]).to_string();
        }
        let ends = Ends {
            source: text(&slice["sourceCategory"]).to_string(),
            sink: text(&slice["sinkCategory"]).to_string(),
            call: text(&slice["sinkName"]).to_string(),
            argument: slice["sinkArgumentIndex"].as_i64().map(|n| (n, None)),
            goes_on: false,
        };
        flows.add(id, steps, ends);
    }
    Some(flows)
}

/// What kosi says it did not analyze: a limit it ran into, a missing JDK, and its diagnostics
/// about code it could not read, resolve or follow.
pub fn gaps(report: &Value) -> Vec<String> {
    let stats = &report["stats"];
    let mut gaps: Vec<String> = Vec::new();
    for (limit, count) in stats["truncations"].as_object().into_iter().flatten() {
        if count.as_u64() != Some(0) {
            gaps.push(format!("the limit {limit} cut the analysis short"));
        }
    }
    if let Some(reason) = stats["degraded"].as_str() {
        gaps.push(format!("the analysis was degraded: {reason}"));
    }
    let limits_flows = |d: &&Value| match text(&d["code"]) {
        // These record a choice kosi made, or concern reachability, which a proof does not use.
        "callgraph-root-not-found" | "kotlin-version" | "kotlin-language-version"
        | "kotlin-api-version" => false,
        "dataflow-truncated" | "taint-unnameable-invoke" | "taint-unresolved-call"
        | "lambda-unresolved" => true,
        _ => matches!(text(&d["severity"]), "warning" | "error"),
    };
    let diagnostics = list(&report["diagnostics"]).iter();
    gaps.extend(diagnostics.filter(limits_flows).map(|d| text(&d["message"]).to_string()));
    gaps
}

#[cfg(test)]
mod tests {
    use crate::agent::proof::ProofState::*;
    use crate::kosi::tests::{ctx, report};
    use crate::shared::flow_proof::testing::check;
    use serde_json::{Value, json};

    /// The parameter of the `/ping` handler, which reaches `EXEC` through two more functions.
    const PARAMETER: (&str, u32) = ("src/main/kotlin/Main.kt", 10);
    const EXEC: (&str, u32) = ("src/main/kotlin/Runner.kt", 10);
    /// A `readLine()` whose value is only printed.
    const READ_LINE: (&str, u32) = ("src/main/kotlin/Main.kt", 20);
    const EXEC_SLICE: &str = "slice-000001";

    #[test]
    fn a_flow_across_functions_is_proven_with_a_witness() {
        for reference in [None, Some(EXEC_SLICE)] {
            let proof = check(&ctx(report()), PARAMETER, EXEC, reference);
            assert_eq!(proof.state, Proven, "{}", proof.reason);
            assert_eq!(proof.reference, EXEC_SLICE);
            let steps = proof.witness.unwrap().steps;
            assert_eq!(steps.len(), 8);
            assert_eq!(steps[0].method, "demo.Status.status");
            assert_eq!(steps[0].code, "endpoint-params demo.Status.status");
            assert_eq!(steps[3].method, "demo.Runner.ping");
            assert_eq!(steps[7].method, "demo.Runner.execute");
            assert_eq!(steps[7].code, "java.lang.Runtime.exec");
            let analyzer = proof.analyzer.unwrap();
            assert_eq!(analyzer.name, "kosi");
            assert_eq!(analyzer.version.as_deref(), Some("4.7.0"));
            assert_eq!(analyzer.roots, ["GET /ping"]);
        }
    }

    #[test]
    fn two_listed_ends_without_a_slice_are_refuted() {
        let ctx = ctx(report());
        let proof = check(&ctx, READ_LINE, EXEC, None);
        assert_eq!(proof.state, Refuted, "{}", proof.reason);
        assert_eq!(check(&ctx, READ_LINE, EXEC, Some(EXEC_SLICE)).state, Mismatch);
    }

    #[test]
    fn a_place_kosi_does_not_list_is_not_assessed() {
        let elsewhere = ("src/main/kotlin/Runner.kt", 40);
        assert_eq!(check(&ctx(report()), PARAMETER, elsewhere, None).state, NotAssessed);
        assert_eq!(check(&ctx(report()), elsewhere, EXEC, None).state, NotAssessed);
    }

    #[test]
    fn what_kosi_left_out_stops_a_refutation() {
        let diagnostic = |code: &str, severity: &str| {
            json!([{ "code": code, "severity": severity, "message": format!("about {code}") }])
        };
        let edits: [(&str, Value); 5] = [
            ("/stats/truncations", json!({ "max-slices": 4 })),
            ("/stats/degraded", json!("no-jdk")),
            ("/diagnostics", diagnostic("classpath-partial", "warning")),
            ("/diagnostics", diagnostic("taint-unnameable-invoke", "info")),
            ("/dataFlow/slices/1/pathKind", json!("symbol-only")),
        ];
        for (pointer, value) in edits {
            let mut cut = report();
            *cut.pointer_mut(pointer).unwrap() = value;
            let proof = check(&ctx(cut), READ_LINE, EXEC, None);
            assert_eq!(proof.state, NotAssessed, "{pointer}: {}", proof.reason);
        }
        let mut other = report();
        other["diagnostics"] = diagnostic("callgraph-root-not-found", "warning");
        assert_eq!(check(&ctx(other), READ_LINE, EXEC, None).state, Refuted);
    }

    #[test]
    fn a_slice_without_a_path_proves_nothing() {
        let mut suspected = report();
        suspected["dataFlow"]["slices"][0]["pathKind"] = json!("symbol-only");
        assert_ne!(check(&ctx(suspected), PARAMETER, EXEC, None).state, Proven);
    }

    #[test]
    fn a_syntax_report_is_not_assessed() {
        let mut syntax = report();
        syntax["dataFlow"] = Value::Null;
        assert_eq!(check(&ctx(syntax), PARAMETER, EXEC, None).state, NotAssessed);
    }

    #[test]
    fn malformed_reports_do_not_panic() {
        for report in [
            json!(null),
            json!({ "dataFlow": [] }),
            json!({ "dataFlow": { "nodes": {}, "slices": [7, { "nodeIds": "x", "frames": 1 }] } }),
            json!({ "stats": 1, "diagnostics": [2], "dataFlow": { "nodes": [{ "position": { "line": -1 } }] } }),
        ] {
            assert_ne!(check(&ctx(report), PARAMETER, EXEC, None).state, Proven);
        }
    }
}
