//! The `--json` document of the audit, orchestrate and single modes.
//!
//! `chennai.audit.v2` is described by `docs/schema/chennai.audit.v2.schema.json`. The
//! `chennai.audit.v1` rendering is kept for consumers of the old shape.

use super::audit::{AuditOutcome, StageResult};
use super::finding::{Confidence, Finding, FindingSet, RunProfile};
use super::proof::{Analyzer, ProofState};
use super::AgentCtx;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SchemaVersion {
    V1,
    V2,
}

/// Render the run held by `ctx`. `outcome` is the audit pipeline's; the other modes take their
/// stages from the run profile.
pub fn render(
    schema: SchemaVersion,
    ctx: &AgentCtx,
    mode: &str,
    path: Option<&str>,
    outcome: Option<&AuditOutcome>,
) -> Value {
    let findings = ctx.findings.lock().unwrap();
    let profile = ctx.run_profile.lock().unwrap();
    let run = ctx.run.lock().unwrap();
    let (pipeline, stages) = match outcome {
        Some(o) => (o.pipeline.clone(), o.stages.clone()),
        None => profile_stages(&profile),
    };
    match schema {
        SchemaVersion::V2 => {
            let session = [
                ctx.engine.as_ref().map(|_| "atom"),
                ctx.backend.as_deref().map(|b| b.backend_name()),
            ];
            json!({
                "schema": "chennai.audit.v2",
                "tool": {"name": "chennai", "version": env!("CARGO_PKG_VERSION")},
                "mode": mode,
                "path": path,
                "pipeline": pipeline,
                "analyzers": analyzers(&findings, session.into_iter().flatten()),
                "findings": findings.findings,
                "groups": run.groups,
                "threat_model": run.threat_model,
                "totals": totals(&findings),
                "stages": stages,
                "profile": profile.to_json(),
            })
        }
        SchemaVersion::V1 => {
            let old: Vec<Value> = findings.findings.iter().map(v1_finding).collect();
            let mut document = json!({
                "schema": "chennai.audit.v1",
                "mode": mode,
                "pipeline": pipeline,
                "findings": {
                    "findings": old,
                    "total": findings.findings.len(),
                    "confirmed": findings.confirmed_count(),
                },
                "totals": {
                    "findings": findings.findings.len(),
                    "confirmed": findings.confirmed_count(),
                },
                "stages": stages,
                "profile": profile.to_json(),
            });
            if outcome.is_some() {
                document["path"] = json!(path);
            }
            document
        }
    }
}

/// The sub-agents of a run without a fixed pipeline. The segments of the coordinator and the
/// flat loop are not stages.
fn profile_stages(profile: &RunProfile) -> (Vec<String>, Vec<StageResult>) {
    let stages: Vec<StageResult> = profile
        .segments
        .iter()
        .filter(|s| !matches!(s.label.as_str(), "orchestrator" | "audit-driver" | "single"))
        .map(|s| StageResult {
            role: s.label.clone(),
            summary: String::new(),
            findings_delta: s.findings_delta,
            completed: s.status.is_completed(),
            status: s.status,
            tokens: s.tokens.total_tokens(),
            elapsed_secs: s.elapsed.as_secs_f64(),
        })
        .collect();
    (stages.iter().map(|s| s.role.clone()).collect(), stages)
}

/// The analyzers behind the proofs, followed by those loaded that no proof names.
fn analyzers<'a>(findings: &FindingSet, loaded: impl Iterator<Item = &'a str>) -> Vec<Analyzer> {
    let mut all: Vec<Analyzer> = Vec::new();
    for used in findings.findings.iter().filter_map(|f| f.proof.analyzer.as_ref()) {
        match all.iter_mut().find(|a| a.name == used.name && a.version == used.version) {
            Some(known) => known.roots.extend(used.roots.iter().cloned()),
            None => all.push(used.clone()),
        }
    }
    for name in loaded {
        if all.iter().all(|a| a.name != name) {
            all.push(Analyzer { name: name.into(), version: None, roots: Vec::new() });
        }
    }
    for analyzer in &mut all {
        analyzer.roots.sort();
        analyzer.roots.dedup();
    }
    all.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    all
}

fn totals(findings: &FindingSet) -> Value {
    let all = &findings.findings;
    let in_state = |state| all.iter().filter(|f| f.proof.state == state).count();
    json!({
        "findings": all.len(),
        "asserted": all.iter().filter(|f| f.asserted).count(),
        "confirmed": all.iter().filter(|f| f.confidence == Confidence::Confirmed).count(),
        "by_state": {
            "proven": in_state(ProofState::Proven),
            "refuted": in_state(ProofState::Refuted),
            "mismatch": in_state(ProofState::Mismatch),
            "error": in_state(ProofState::Error),
            "not_assessed": in_state(ProofState::NotAssessed),
        },
    })
}

fn v1_finding(f: &Finding) -> Value {
    let proven = f.proof.state == ProofState::Proven;
    json!({
        "id": f.id,
        "title": f.title,
        "severity": f.severity,
        "cwe": f.cwe,
        "confidence": f.confidence,
        "source": f.source,
        "sink": f.sink,
        "proof": {
            "expr": f.proof.reference,
            "path_count": f.proof.path_count,
            "verified": proven,
        },
        "reachable": proven,
        "sanitizers_checked": f.sanitizers_checked,
        "grounded_by": f.grounded_by,
        "remediation": f.remediation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::record::StageStatus;
    use crate::agent::finding::{LedgerDelta, Location, OtherSink, ProfileSegment, Severity, TokenLedger};
    use crate::agent::proof::{FlowPath, FlowStep, Proof, ProofKind};
    use crate::agent::provider::{EventSink, LlmProvider, ProviderError, TurnRequest, TurnResult};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    struct NoProvider;

    impl LlmProvider for NoProvider {
        fn stream_turn(
            &self,
            _req: &TurnRequest,
            _sink: &mut dyn EventSink,
        ) -> Result<TurnResult, ProviderError> {
            unreachable!("rendering a report does not call the model")
        }
    }

    /// A run with one finding in each proof state and one sub-agent.
    fn run() -> AgentCtx {
        let states = [
            ProofState::Proven,
            ProofState::Refuted,
            ProofState::Mismatch,
            ProofState::Error,
            ProofState::NotAssessed,
        ];
        let mut findings = FindingSet::new();
        for (line, state) in (1..).zip(states) {
            let file = format!("app{line}.py");
            let location = Location { file: file.clone(), line: Some(line), tag: None };
            let mut proof =
                Proof::without_witness(ProofKind::Dataflow, state, "atom.flows", "why", None);
            if state == ProofState::Proven {
                let step = FlowStep { file: file.clone(), line: Some(line), ..Default::default() };
                proof.witness = Some(FlowPath { id: None, steps: vec![step.clone(), step] });
                proof.path_count = 1;
                proof.analyzer = Some(Analyzer {
                    name: "atom".into(),
                    version: None,
                    roots: vec!["framework-input".into()],
                });
            }
            let mut finding = Finding {
                id: String::new(),
                fingerprint: String::new(),
                title: format!("finding {line}"),
                severity: Severity::High,
                cwe: Some("CWE-89".into()),
                confidence: Confidence::Confirmed,
                asserted: false,
                source: location.clone(),
                sink: location,
                other_sinks: vec![OtherSink { file, line: None, tag: None, state }],
                proof,
                sanitizers_checked: vec![],
                grounded_by: None,
                remediation: None,
                review: None,
                reproduction: None,
                rating: None,
                group: None,
            };
            finding.settle(None);
            findings.add(finding);
        }
        let mut profile = RunProfile::new();
        profile.push_segment(ProfileSegment {
            label: "recon".into(),
            tokens: LedgerDelta { input: 1, output: 2, cache_read: 3, turns: 1 },
            elapsed: std::time::Duration::from_secs(1),
            turns: 1,
            findings_delta: 5,
            status: StageStatus::Completed,
        });
        AgentCtx {
            provider: Box::new(NoProvider),
            engine: None,
            backend: None,
            source_root: None,
            reports_dir: None,
            system_prompt: String::new(),
            max_tokens: 1,
            no_thinking: true,
            effort: String::new(),
            allowed_tools: None,
            orchestrate: false,
            cancel: Arc::new(AtomicBool::new(false)),
            debug_logger: None,
            findings: Arc::new(Mutex::new(findings)),
            token_ledger: Arc::new(Mutex::new(TokenLedger::default())),
            process_note: Arc::new(Mutex::new(Default::default())),
            run_profile: Arc::new(Mutex::new(profile)),
            run: Default::default(),
            max_subagents: 1,
            turn_budget: 1,
            token_budget: 1,
        }
    }

    fn schema() -> jsonschema::Validator {
        let text = include_str!("../../../docs/schema/chennai.audit.v2.schema.json");
        jsonschema::validator_for(&serde_json::from_str(text).unwrap()).unwrap()
    }

    fn assert_valid(document: &Value) {
        let errors: Vec<String> = schema()
            .iter_errors(document)
            .map(|e| format!("{}: {e}", e.instance_path()))
            .collect();
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn v2_documents_match_the_schema() {
        let ctx = run();
        let outcome = AuditOutcome {
            pipeline: vec!["recon".into()],
            stages: profile_stages(&ctx.run_profile.lock().unwrap()).1,
            total_findings: 5,
            confirmed_findings: 1,
        };
        let audit = render(SchemaVersion::V2, &ctx, "audit", Some("/p"), Some(&outcome));
        assert_valid(&audit);
        assert_valid(&render(SchemaVersion::V2, &ctx, "orchestrate", Some("/p"), None));
        assert_valid(&render(SchemaVersion::V2, &ctx, "single", None, None));

        assert_eq!(audit["findings"].as_array().unwrap().len(), 5);
        assert_eq!(audit["pipeline"], json!(["recon"]));
        assert_eq!(audit["analyzers"], json!([{"name": "atom", "version": null, "roots": ["framework-input"]}]));
        assert_eq!(
            audit["totals"],
            json!({
                "findings": 5, "asserted": 3, "confirmed": 1,
                "by_state": {"proven": 1, "refuted": 1, "mismatch": 1, "error": 1, "not_assessed": 1},
            })
        );
    }

    #[test]
    fn the_schema_rejects_what_chennai_does_not_write() {
        let document = render(SchemaVersion::V2, &run(), "single", None, None);
        let proven = document["findings"]
            .as_array()
            .unwrap()
            .iter()
            .position(|f| f["proof"]["state"] == "proven")
            .unwrap();
        let mut unknown_key = document.clone();
        unknown_key["findings"][proven]["reachable"] = json!(true);
        let mut unproven_confirmed = document.clone();
        unproven_confirmed["findings"][proven]["proof"]["state"] = json!("not_assessed");
        for bad in [unknown_key, unproven_confirmed] {
            assert!(!schema().is_valid(&bad));
        }
    }

    #[test]
    fn v1_keeps_the_old_keys() {
        let ctx = run();
        let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        let single = render(SchemaVersion::V1, &ctx, "single", Some("/p"), None);
        assert_eq!(single["schema"], "chennai.audit.v1");
        assert_eq!(keys(&single), ["findings", "mode", "pipeline", "profile", "schema", "stages", "totals"]);
        assert_eq!(keys(&single["findings"]), ["confirmed", "findings", "total"]);
        assert_eq!(keys(&single["totals"]), ["confirmed", "findings"]);
        for finding in single["findings"]["findings"].as_array().unwrap() {
            assert_eq!(
                keys(finding),
                ["confidence", "cwe", "grounded_by", "id", "proof", "reachable", "remediation",
                 "sanitizers_checked", "severity", "sink", "source", "title"]
            );
            assert_eq!(keys(&finding["proof"]), ["expr", "path_count", "verified"]);
            assert_eq!(finding["reachable"], finding["proof"]["verified"]);
        }
        let proven = single["findings"]["findings"].as_array().unwrap().iter();
        assert_eq!(proven.filter(|f| f["reachable"] == true).count(), 1);

        let outcome = AuditOutcome {
            pipeline: vec![],
            stages: vec![],
            total_findings: 5,
            confirmed_findings: 1,
        };
        let audit = render(SchemaVersion::V1, &ctx, "audit", Some("/p"), Some(&outcome));
        assert_eq!(audit["path"], "/p");
    }
}
