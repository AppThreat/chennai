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
            completed: s.completed,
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
