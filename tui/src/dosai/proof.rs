//! Checking a claim against the data-flow slices of a dosai report.

use crate::agent::proof::{Analyzer, Claim, FlowStep, Proof};
use crate::shared::flow_proof::{Ends, Flows, bounded_roots, list, prove_flow, slice_steps, text};
use serde_json::Value;
use std::collections::HashMap;

pub fn prove(dataflows: &Value, claim: Claim<'_>, reference: Option<&str>) -> Proof {
    prove_flow(
        claim,
        reference,
        analyzer(dataflows),
        flows(dataflows),
        "dosai_flows prints the id of each slice",
    )
}

/// Words in a diagnostic by which dosai says that part of the input is not in the report.
const GAP_MARKERS: &[&str] = &[
    "skipped",
    "not analyzed",
    "not reported",
    "missing from",
    "are missing",
    "read(s) failed",
    "Could not ",
    "timed out",
    "Suppressed ",
    "Semantic binding failed",
    "do not bind",
];

/// The entry points dosai found: HTTP routes by verb and path, others by method.
fn analyzer(dataflows: &Value) -> Analyzer {
    let roots = list(&dataflows["EntryPoints"]).iter().map(|e| {
        let route = text(&e["Route"]);
        if route.is_empty() {
            format!("{}.{}", text(&e["ClassName"]), text(&e["MethodName"]))
        } else {
            format!("{} {route}", text(&e["HttpMethod"])).trim().to_string()
        }
    });
    Analyzer {
        name: "dosai".into(),
        version: dataflows["Metadata"]["AnalyzerVersion"].as_str().map(String::from),
        roots: bounded_roots(roots),
    }
}

/// `Path` is relative to the analyzed directory, while `FileName` is the bare file name.
fn step(node: &Value) -> FlowStep {
    let or = |a: &str, b: &str| {
        let first = text(&node[a]);
        if first.is_empty() { text(&node[b]) } else { first }.to_string()
    };
    FlowStep {
        file: or("Path", "FileName"),
        line: node["LineNumber"]
            .as_u64()
            .and_then(|l| u32::try_from(l).ok())
            .filter(|l| *l > 0),
        method: match (text(&node["ClassName"]), text(&node["MethodName"])) {
            (_, "") => String::new(),
            (class, method) => format!("{class}.{method}"),
        },
        code: or("Code", "Name"),
    }
}

/// `None` when the report has no slice list.
pub fn flows(dataflows: &Value) -> Option<Flows> {
    let slices = dataflows["Slices"].as_array()?;
    let nodes: HashMap<&str, &Value> =
        list(&dataflows["Nodes"]).iter().map(|n| (text(&n["Id"]), n)).collect();
    let mut flows = Flows {
        gaps: list(&dataflows["Diagnostics"])
            .iter()
            .map(text)
            .filter(|d| GAP_MARKERS.iter().any(|marker| d.contains(marker)))
            .map(String::from)
            .collect(),
        ends_at_calls: true,
        ..Default::default()
    };
    for node in nodes.values() {
        if node["IsSource"].as_bool() == Some(true) {
            flows.sources.push(step(node));
        }
        if node["IsSink"].as_bool() == Some(true) {
            flows.sinks.push(step(node));
        }
    }
    for slice in slices {
        let steps = slice_steps(
            text(&slice["SourceId"]),
            slice["NodeIds"].as_array(),
            text(&slice["SinkId"]),
            |id| nodes.get(id).map(|n| step(n)),
        );
        let call = nodes.get(text(&slice["SinkId"])).map_or("", |n| text(&n["Symbol"]));
        let ends = Ends {
            source: text(&slice["SourceCategory"]).to_string(),
            sink: text(&slice["SinkCategory"]).to_string(),
            call: call.split('(').next().unwrap_or("").to_string(),
            argument: slice["SinkArgumentIndex"].as_i64().map(|n| (n, None)),
            goes_on: false,
        };
        flows.add(text(&slice["Id"]), steps, ends);
    }
    Some(flows)
}

#[cfg(test)]
mod tests {
    use crate::agent::proof::ProofState::*;
    use crate::dosai::{DosaiCtx, loader::LoadedReport};
    use crate::shared::flow_proof::testing::check;
    use serde_json::{Value, json};

    /// Cut from a dosai 5.2.1 report of an ASP.NET controller. `Get` passes a query parameter
    /// into `Runner.Execute`, which starts a process in `Runner.cs`. `Shell` passes another
    /// parameter to `Process.Start` and a query value to `ReadAllText`.
    fn report() -> Value {
        serde_json::from_str(include_str!("fixtures/flows-5.2.1.json")).unwrap()
    }

    fn ctx(dataflows: Value) -> DosaiCtx {
        DosaiCtx {
            dataflows: LoadedReport { report: dataflows.into(), report_path: String::new() },
            methods: None,
            crypto: None,
            source_root: String::new(),
        }
    }

    #[test]
    fn a_missing_reference_pack_is_a_gap() {
        let said = "No reference pack for 'Microsoft.AspNetCore.App' was found; calls into it do not bind.";
        let report = json!({ "Slices": [], "Diagnostics": [said, "No 8.x reference pack is installed; using 11.0.1."] });
        assert_eq!(super::flows(&report).unwrap().gaps, [said]);
    }

    #[test]
    fn the_claimed_flow_is_proven_with_a_witness() {
        let ctx = ctx(report());
        for reference in [None, Some("dfs1")] {
            // The source is the parameter of `Get`, the sink the call into `Runner`.
            let proof = check(&ctx, ("Program.cs", 11), ("Program.cs", 14), reference);
            assert_eq!(proof.state, Proven, "{}", proof.reason);
            assert_eq!(proof.reference, "dfs1");
            let witness = proof.witness.unwrap();
            assert_eq!(witness.steps.len(), 4);
            assert_eq!(witness.steps[0].method, "RunController.Get");
            assert_eq!(witness.steps[3].code, "Runner.Execute(step)");
            let analyzer = proof.analyzer.unwrap();
            assert_eq!(analyzer.version.as_deref(), Some("5.2.1.0"));
            assert!(analyzer.roots.contains(&"GET /run".to_string()), "{:?}", analyzer.roots);
        }
    }

    #[test]
    fn another_sink_or_source_is_not_proven() {
        let ctx = ctx(report());
        for (source, sink) in [
            (("Program.cs", 12), ("Program.cs", 40)),
            (("Program.cs", 40), ("Program.cs", 14)),
        ] {
            assert_eq!(check(&ctx, source, sink, None).state, NotAssessed);
            assert_eq!(check(&ctx, source, sink, Some("dfs1")).state, Mismatch);
        }
    }

    #[test]
    fn two_listed_ends_of_one_method_without_a_slice_are_refuted() {
        let proof = check(&ctx(report()), ("Program.cs", 23), ("Program.cs", 28), None);
        assert_eq!(proof.state, Refuted, "{}", proof.reason);
    }

    #[test]
    fn a_sink_behind_a_call_is_not_assessed() {
        // `Process.Start` in `Runner.cs` is reached, but dosai reports the call into `Runner`.
        let proof = check(&ctx(report()), ("Program.cs", 12), ("Runner.cs", 12), None);
        assert_eq!(proof.state, NotAssessed, "{}", proof.reason);
        assert!(proof.reason.contains("call into another function"), "{}", proof.reason);
    }

    #[test]
    fn a_diagnostic_about_skipped_code_stops_a_refutation() {
        let mut cut = report();
        cut["Diagnostics"] = json!(["1 tree file read(s) failed (open or read); the report covers the readable remainder."]);
        let proof = check(&ctx(cut), ("Program.cs", 23), ("Program.cs", 28), None);
        assert_eq!(proof.state, NotAssessed, "{}", proof.reason);
    }

    #[test]
    fn an_unknown_slice_is_an_error_that_says_how_to_list_ids() {
        let proof = check(&ctx(report()), ("Program.cs", 12), ("Program.cs", 14), Some("dfs9"));
        assert_eq!(proof.state, Error);
        assert!(proof.reason.contains("dosai_flows"), "{}", proof.reason);
    }

    #[test]
    fn a_missing_section_is_not_assessed() {
        let mut off = report();
        off.as_object_mut().unwrap().remove("Slices");
        for reference in [None, Some("dfs1")] {
            let proof = check(&ctx(off.clone()), ("Program.cs", 12), ("Program.cs", 14), reference);
            assert_eq!(proof.state, NotAssessed);
        }
    }

    #[test]
    fn malformed_reports_do_not_panic() {
        for report in [
            json!(null),
            json!([]),
            json!({ "Slices": "x" }),
            json!({ "Slices": [1, {}] }),
            json!({ "Slices": [{ "NodeIds": 5 }], "Nodes": "x", "Diagnostics": [4] }),
            json!({ "Slices": [], "Nodes": [{ "IsSink": true, "LineNumber": -1 }], "EntryPoints": [null] }),
        ] {
            let proof = check(&ctx(report), ("a.cs", 1), ("a.cs", 2), None);
            assert_ne!(proof.state, Proven);
        }
    }
}
