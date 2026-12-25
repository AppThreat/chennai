//! Checking a claim against the data-flow slices of a rusi report.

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
        "rusi_flows prints the id of each slice",
    )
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
pub fn flows(report: &Value) -> Option<Flows> {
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
        flows.add(text(&slice["id"]), steps, ends(slice, slice));
    }
    let calls = Calls::new(report, &nodes);
    for (index, slice) in list(&df["slices"]).iter().enumerate() {
        let mut steps = flows.paths[index].steps.clone();
        let (mut last, mut seen) = (slice, Vec::new());
        while let Some((callee, next)) = calls.beyond(last)
            && !seen.contains(&callee)
        {
            flows.ends[index].goes_on = true;
            seen.push(callee);
            match next[..] {
                [only] => steps.extend(slice_steps(
                    text(&only["source_id"]),
                    only["node_ids"].as_array(),
                    text(&only["sink_id"]),
                    |id| nodes.get(id).map(|n| step(n)),
                )),
                // Which parameter carries the value is not known, but where it ends is.
                _ => steps.extend(nodes.get(text(&next[0]["sink_id"])).map(|n| step(n))),
            }
            let goes_on = calls.beyond(next[0]).is_some_and(|(callee, _)| !seen.contains(&callee));
            flows.add(text(&slice["id"]), steps.clone(), Ends { goes_on, ..ends(slice, next[0]) });
            last = next[0];
        }
    }
    Some(flows)
}

/// The ends of a path that starts with one slice and finishes with another.
fn ends(first: &Value, last: &Value) -> Ends {
    Ends {
        source: text(&first["source_category"]).to_string(),
        sink: text(&last["sink_category"]).to_string(),
        call: text(&last["sink_name"]).to_string(),
        argument: None,
        goes_on: false,
    }
}

/// What follows the call at which a slice ends. rusi reports a flow into another function of the
/// project in two parts: up to the call, with the category of the sink behind it, and from the
/// parameters of that function to the sink.
struct Calls<'a> {
    nodes: &'a HashMap<&'a str, &'a Value>,
    /// The project's functions called at a file and line.
    callees: HashMap<(&'a str, u64), Vec<&'a str>>,
    /// The slices that start at a parameter, by function and category of the sink.
    from_parameters: HashMap<(&'a str, &'a str), Vec<&'a Value>>,
}

impl<'a> Calls<'a> {
    fn new(report: &'a Value, nodes: &'a HashMap<&'a str, &'a Value>) -> Self {
        let graph = &report["call_graph"];
        let local: HashMap<&str, &Value> = list(&graph["nodes"])
            .iter()
            .filter(|n| n["local"].as_bool() == Some(true))
            .map(|n| (text(&n["id"]), n))
            .collect();
        let mut callees: HashMap<_, Vec<&str>> = HashMap::new();
        for edge in list(&graph["edges"]) {
            if let (Some(from), Some(to), Some(line)) = (
                local.get(text(&edge["source_id"])),
                local.get(text(&edge["target_id"])),
                edge["line"].as_u64(),
            ) {
                let found = callees.entry((text(&from["file_path"]), line)).or_default();
                let name = text(&to["qualified_name"]);
                if !found.contains(&name) {
                    found.push(name);
                }
            }
        }
        let mut from_parameters: HashMap<_, Vec<&Value>> = HashMap::new();
        for slice in list(&report["data_flow"]["slices"]) {
            if text(&slice["source_category"]).starts_with("param-") {
                let key = (text(&slice["source_function"]), text(&slice["sink_category"]));
                from_parameters.entry(key).or_default().push(slice);
            }
        }
        Calls { nodes, callees, from_parameters }
    }

    /// The function called at the end of `slice` and its own slices to the same kind of sink.
    /// Nothing when the call can mean several functions, or the function has several such sinks.
    fn beyond(&self, slice: &'a Value) -> Option<(&'a str, &[&'a Value])> {
        let at = &self.nodes.get(text(&slice["sink_id"]))?["position"];
        let base = |name: &'a str| -> &'a str { name.rsplit("::").next().unwrap_or(name) };
        let called = text(&slice["sink_name"]).rsplit("::").next()?;
        let mut named = self
            .callees
            .get(&(text(&at["filename"]), at["line"].as_u64()?))?
            .iter()
            .filter(|callee| base(callee) == called);
        let (Some(callee), None) = (named.next(), named.next()) else {
            return None;
        };
        let next = self.from_parameters.get(&(*callee, text(&slice["sink_category"])))?;
        next.iter()
            .all(|s| s["sink_id"] == next[0]["sink_id"])
            .then_some((*callee, next.as_slice()))
    }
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
            report: LoadedReport { report: report.into(), report_path: String::new() },
            source_root: String::new(),
            callgraph_path: None,
            dataflow_path: None, memory: Vec::new(),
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

    /// From a rusi 4.7.0 report. `main` passes one variable through `Runner::go` and `inner` into
    /// a shell, and another one into `two`, which starts two commands.
    #[test]
    fn a_flow_is_followed_into_the_function_it_is_passed_to() {
        let report: Value = serde_json::from_str(include_str!("fixtures/calls-4.7.0.json")).unwrap();
        let ctx = ctx(report);
        let main = ("src/main.rs", 4);
        for (sink, steps) in [(("src/main.rs", 5), 3), (("src/run.rs", 12), 7)] {
            let proof = check(&ctx, main, sink, None);
            assert_eq!(proof.state, Proven, "{sink:?}: {}", proof.reason);
            let witness = proof.witness.unwrap();
            assert_eq!(witness.steps.len(), steps, "{:?}", witness.steps);
            assert_eq!(check(&ctx, main, sink, Some(&proof.reference)).state, Proven);
        }
        // `two` gives its first argument to `ls` and its second to a shell. rusi does not say
        // which argument is meant.
        for line in [16, 17] {
            let proof = check(&ctx, ("src/main.rs", 7), ("src/run.rs", line), None);
            assert_ne!(proof.state, Proven);
            assert_ne!(proof.state, Refuted);
        }
        assert_ne!(check(&ctx, ("src/main.rs", 7), ("src/run.rs", 12), None).state, Proven);

        // When both arguments end in one place, that place is certain and the way there is not.
        let mut report = Value::clone(&ctx.report.report);
        let slices = report["data_flow"]["slices"].as_array_mut().unwrap();
        let of_two = |s: &&mut Value| s["source_function"] == "rj::run::two";
        let shell = slices.iter_mut().filter(of_two).find(|s| s["source_category"] == "param-1");
        let shell = shell.unwrap()["sink_id"].clone();
        slices.iter_mut().filter(of_two).for_each(|s| s["sink_id"] = shell.clone());
        let proof = check(&self::ctx(report), ("src/main.rs", 7), ("src/run.rs", 17), None);
        assert_eq!(proof.state, Proven, "{}", proof.reason);
        assert_eq!(proof.witness.unwrap().steps.len(), 4);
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
