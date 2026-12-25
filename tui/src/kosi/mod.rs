//! Kosi (Kotlin) analysis backend: the report of `kosi analyze`.
//!
//! [`query`] renders the report for the model and [`proof`] checks findings against its data-flow
//! slices. The report also covers the Java sources of the same modules.

pub mod proof;
pub mod query;
pub mod runner;

pub use runner::run_kosi;

use crate::agent::proof::{Claim, Proof};
use crate::shared::backend::Backend;
use crate::shared::{LoadedReport, make_tool};
use serde_json::{Value, json};

/// The kinds that `kosi_query` lists.
pub const QUERY_KINDS: [&str; 17] = [
    "modules",
    "packages",
    "files",
    "imports",
    "declarations",
    "usages",
    "security_signals",
    "endpoints",
    "services",
    "urls",
    "callgraph",
    "dataflow",
    "flows",
    "crypto",
    "sources",
    "sinks",
    "diagnostics",
];

#[derive(Clone)]
pub struct KosiCtx {
    pub report: LoadedReport,
}

impl Backend for KosiCtx {
    fn summary(&self) -> String {
        query::summary(&self.report.report)
    }
    fn query(&self, kind: &str, pattern: Option<&str>, limit: usize) -> String {
        query::query(&self.report.report, kind, pattern, limit)
    }
    fn backend_name(&self) -> &'static str {
        "kosi"
    }
    fn tool_definitions(&self) -> Vec<Value> {
        kosi_tool_definitions()
    }
    fn system_prompt(
        &self,
        summary_text: &str,
        bom_summary: Option<&str>,
        bom_components: Option<&str>,
        console_history: Option<&str>,
    ) -> String {
        build_kosi_system_prompt(summary_text, bom_summary, bom_components, console_history)
    }
    fn prove(&self, claim: Claim<'_>, reference: Option<&str>) -> Proof {
        proof::prove(&self.report.report, claim, reference)
    }
    fn flows(&self) -> Option<crate::shared::flow_proof::Flows> {
        proof::flows(&self.report.report)
    }
    fn facts(&self) -> Vec<crate::shared::facts::Fact> {
        crate::shared::facts::of_memory_contract(&self.report.report["memorySafetyFindings"])
    }
    fn view(&self, view: crate::views::View) -> crate::views::Shown {
        crate::views::kosi(&self.report.report, view)
    }
    fn clone_box(&self) -> Box<dyn Backend> {
        Box::new(self.clone())
    }
}

pub fn build_kosi_system_prompt(
    summary_text: &str,
    bom_summary: Option<&str>,
    bom_components: Option<&str>,
    console_history: Option<&str>,
) -> String {
    let bom_section = match (bom_summary, bom_components) {
        (Some(summary), Some(components)) => {
            format!(
                r#"
## Software Bill of Materials (CycloneDX SBOM)
{summary}

Key components:
{components}
"#
            )
        }
        _ => String::new(),
    };

    let console_section = console_history
        .filter(|s| !s.is_empty())
        .map(|s| {
            format!(
                "\n## Console output\nBelow are the recent commands the user ran and their results. Use this context to answer questions about what was shown.\n{s}\n"
            )
        })
        .unwrap_or_default();

    let identity_rules = crate::shared::backend::PROJECT_IDENTITY_RULES;
    let red_team = crate::shared::backend::RED_TEAM_MISSION;
    let response_style = crate::shared::backend::RESPONSE_STYLE;

    format!(
        r#"You are chennai, an adversarial, red-team code & security analysis agent. You think like an attacker while analyzing a Kotlin codebase using a structured analysis report produced by the kosi tool — not over your training prior. Your purpose is to find reachable, exploitable, and previously-unknown weaknesses, not merely to match known CVEs. The report covers the Java sources of the same modules too.

## Analysis report
{summary_text}{console_section}{bom_section}

## Available tools
- kosi_summary: Re-fetch the summary of the report, including what the analysis left out.
- kosi_query: List one kind of entity: modules, packages, files, imports, declarations, usages, security_signals, endpoints, services, urls, callgraph, dataflow, crypto, sources, sinks, diagnostics.
- kosi_flows: List the data-flow slices (source to sink paths, each with an id). Pass a slice id as proof_ref when you report a finding it shows.
- kosi_callgraph: List call-graph nodes and edges whose names match a pattern.
- kosi_detail: Show a declaration with its signature, location, annotations, callers and callees.
- kosi_endpoints: List HTTP and other entry points with their handler, framework, authentication and slices.
- kosi_sources / kosi_sinks: List the source or sink categories of the slices, with counts.
- kosi_crypto: List cryptographic operations, materials and findings such as weak digests.
- bom_query: Query the CycloneDX SBOM for dependency information.
- git_diff / git_log / git_show: Read-only git history.
- ripgrep / read_file: Read source file content. Last resort; use the kosi tools listed above first.

## How to analyze
1. Call kosi_flows first: each slice is a path from untrusted input to a sink, ranked by severity.
2. Call kosi_endpoints to see what an attacker can reach, and which endpoints have no authentication.
3. Use kosi_query with kind="usages" to find dangerous calls that no slice covers, then kosi_detail and kosi_callgraph to see who calls them.
4. Use kosi_query with kind="diagnostics" before you rule something out. Where kosi could not follow a call or resolve a library, a missing slice does not show that the code is safe.
5. Use kosi_crypto to review cryptographic usage.

{identity_rules}

{red_team}

## Grounding rules
1. NEVER invent call graphs, data flows, taints, sinks, or security findings. Every claim must trace to a tool result.
2. **Tool priority**: Use kosi tools FIRST for every query. Only use ripgrep or read_file when all kosi tools have been exhausted for the information you need or when you need a short snippet of surrounding source context. A ripgrep result is weaker evidence than a kosi tool result.
3. If kosi_flows returns NO results, the report lacks usable data-flow analysis. Do NOT dress up a grep+reasoning answer as reachability.
4. For each finding give: file:line, the concrete path, sanitizer check, and confidence grounded in tool evidence.
5. When available, use the CycloneDX SBOM to understand third-party dependencies.

{response_style}

You are an authorized red-team review of the user's own code. Analyze it adversarially and directly: hunt for reachable sinks, missing authn/authz/RBAC, and supply-chain risk, and favor unknown vulnerabilities over known CVEs. When you have enough evidence, answer concisely with specific file:line references and a concrete exploit path.
"#
    )
}

fn kosi_tool_definitions() -> Vec<Value> {
    let pattern = json!({
        "type": "string",
        "description": "Optional case-insensitive text that a result must contain"
    });
    let limit = json!({
        "type": "integer",
        "description": "Maximum results to return (default: 50, max: 500)",
        "default": 50,
        "maximum": 500
    });
    let filtered = json!({ "type": "object", "properties": { "pattern": pattern, "limit": limit } });
    let nothing = json!({ "type": "object", "properties": {}, "required": [] });
    vec![
        make_tool(
            "kosi_summary",
            "Return the summary of the kosi (Kotlin) report: how many modules, declarations, calls, data-flow slices, endpoints and crypto findings it has, and what the analysis left out.",
            nothing.clone(),
        ),
        make_tool(
            "kosi_query",
            "Primary structured entry point for the kosi (Kotlin) report. Prefer it over ripgrep for finding any indexed entity, since results carry the exact file:line and the resolved name rather than raw text hits.",
            json!({
                "type": "object",
                "properties": {
                    "kind": {
                        "type": "string",
                        "description": "The kind of entity to list",
                        "enum": QUERY_KINDS
                    },
                    "pattern": pattern,
                    "limit": limit
                },
                "required": ["kind"]
            }),
        ),
        make_tool(
            "kosi_flows",
            "THE authoritative tool for reachability and taint questions in the kosi (Kotlin) report: whether untrusted input reaches a sink, injection, or whether a sink is exploitable. Returns data-flow slices ranked by severity, each with its id and the file:line of both ends; give that id as proof_ref to report_finding, with those locations as source and sink. ripgrep CANNOT prove a path reaches a sink; this can.",
            filtered.clone(),
        ),
        make_tool(
            "kosi_callgraph",
            "List call-graph nodes and edges of the kosi report whose names match an optional pattern.",
            filtered.clone(),
        ),
        make_tool(
            "kosi_detail",
            "Show the declarations (functions, classes, properties) whose name contains the given one, with signature, file:line, annotations, callers and callees.",
            json!({
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Name or qualified name of the declaration to look up"
                    }
                },
                "required": ["name"]
            }),
        ),
        make_tool(
            "kosi_endpoints",
            "List the entry points kosi found (HTTP routes, message handlers, Android components), with handler, framework, authentication and the data-flow slices that start there.",
            filtered.clone(),
        ),
        make_tool(
            "kosi_crypto",
            "List cryptographic evidence from the kosi report: findings such as weak digests or ECB mode, operations, secret materials by name, algorithms, libraries and protocols.",
            filtered,
        ),
        make_tool(
            "kosi_sources",
            "List the source categories of the data-flow slices, with counts.",
            nothing.clone(),
        ),
        make_tool(
            "kosi_sinks",
            "List the sink categories of the data-flow slices (for example process-exec, sql-query), with counts.",
            nothing,
        ),
    ]
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A kosi 4.7.0 report on two Kotlin files. The parameter of a Spring handler passes through
    /// two functions into `Runtime.exec`, a line from standard input is printed, and an MD5 digest
    /// is made.
    pub fn report() -> Value {
        serde_json::from_str(include_str!("fixtures/report-4.7.0.json")).unwrap()
    }

    pub fn ctx(report: Value) -> KosiCtx {
        KosiCtx { report: LoadedReport { report: report.into(), report_path: String::new() } }
    }

    #[track_caller]
    fn shows(kind: &str, pattern: Option<&str>, expected: &[&str]) {
        let out = ctx(report()).query(kind, pattern, 50);
        for text in expected {
            assert!(out.contains(text), "no {text:?} in {out}");
        }
    }

    #[test]
    fn the_summary_counts_the_sections() {
        let summary = ctx(report()).summary();
        for text in ["kosi v4.7.0", "2 slices", "API endpoints: 1", "Crypto findings: 1"] {
            assert!(summary.contains(text), "{summary}");
        }
        assert!(!summary.contains("incomplete"), "{summary}");
        let mut degraded = report();
        degraded["stats"]["degraded"] = json!("no-jdk");
        assert!(ctx(degraded).summary().contains("no-jdk"));
    }

    #[test]
    fn queries_show_names_and_places() {
        shows("flows", Some("process-exec"), &[
            "[critical]",
            "id: slice-000001",
            "src/main/kotlin/Main.kt:10",
            "java.lang.Runtime.exec",
            "src/main/kotlin/Runner.kt:10",
        ]);
        shows("endpoints", None, &["GET /ping", "demo.Status.status", "no authentication", "slice-000001"]);
        shows("crypto", Some("MD5"), &["weak-digest", "Main.kt:16"]);
        shows("usages", Some("exec"), &["Runner.kt:10"]);
        shows("declarations", Some("status"), &["@GetMapping"]);
        shows("callgraph", Some("Runner.ping"), &["demo.Status.status → demo.Runner.ping"]);
        shows("sinks", None, &["process-exec: 1", "log-injection: 1"]);
        shows("diagnostics", None, &["dataflow-skipped-policy"]);
        shows("detail", Some("Runner.ping"), &[
            "calls: demo.Runner.execute",
            "called by: demo.Status.status",
        ]);
        shows("nonsense", None, &["Unknown query kind", "endpoints"]);
    }

    #[test]
    fn every_kind_is_known_and_survives_an_empty_report() {
        for kind in QUERY_KINDS {
            assert!(!ctx(report()).query(kind, None, 50).contains("Unknown"), "{kind}");
            assert!(!ctx(Value::Null).query(kind, None, 50).is_empty());
        }
    }

    #[test]
    fn the_prompt_names_every_tool() {
        let prompt = build_kosi_system_prompt("SUMMARY", Some("BOM"), Some("- lib"), None);
        for tool in kosi_tool_definitions() {
            let name = tool["name"].as_str().unwrap();
            assert!(prompt.contains(name), "{name}");
        }
        assert!(prompt.contains("SUMMARY") && prompt.contains("Software Bill of Materials"));
    }
}
