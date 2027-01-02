//! The `report_finding` tool: check a claimed weakness with an analyzer and record it.

use super::finding::{self, CachedPaths, Finding};
use super::markdown::{brief_path, step_position};
use super::cwe::cwe_family;
use super::proof::{bind, same_file, shown_by_data_flow, Analyzer, Claim, FlowPath, FlowStep, Proof, ProofKind, ProofState};
use super::{ToolEnv, ToolExecResult};
use crate::engine::{Engine, EngineError};
use crate::evidence;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

/// The most paths asked of the engine for one expression. They are asked for in one request,
/// because the engine evaluates the expression again for every page.
const MAX_PATHS: usize = 1000;

/// Check the claim of a `report_finding` call, record it in `env.findings` and tell the model
/// what came of it.
pub fn report_finding(env: &ToolEnv, call_id: &str, input: &Value) -> ToolExecResult {
    let reply = |content: String, is_error: bool| ToolExecResult {
        call_id: call_id.into(),
        content,
        is_error,
    };
    let Some(findings) = env.findings else {
        return reply("findings accumulator not available".into(), true);
    };
    let text = |key: &str| input.get(key).and_then(Value::as_str).map(str::trim);
    let given = |key: &str| text(key).filter(|s| !s.is_empty());
    let source = match finding::parse_location(input.get("source")) {
        Ok(s) => s,
        Err(e) => return reply(format!("bad source: {e}"), true),
    };
    let sink = match finding::parse_location(input.get("sink")) {
        Ok(s) => s,
        Err(e) => return reply(format!("bad sink: {e}"), true),
    };
    // Accept sanitizers_checked as either a JSON array of strings or a single
    // comma/semicolon-separated string (the schema advertises a string).
    let sanitizers_checked: Vec<String> = match input.get("sanitizers_checked") {
        Some(Value::Array(arr)) => arr.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
        Some(Value::String(s)) => s
            .split([',', ';'])
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect(),
        _ => Vec::new(),
    };

    let claim = Claim { source: &source, sink: &sink };
    let record = given("proof_ref").filter(|r| r.starts_with(evidence::ID_PREFIX));
    let (proof, returned) = match record {
        Some(id) => match prove_record(&env.evidence(), claim, id, given("cwe")) {
            Ok(proof) => (proof, Vec::new()),
            Err(e) => return reply(e, true),
        },
        None => check(env, claim, given("proof_expr"), given("proof_ref")),
    };
    let proof = proof.limit_to(given("cwe"));
    let state = proof.state;

    let mut finding = Finding {
        id: String::new(),
        fingerprint: String::new(),
        title: given("title").unwrap_or("Untitled Finding").to_string(),
        severity: finding::parse_severity(text("severity").unwrap_or("Medium")),
        cwe: given("cwe").map(String::from),
        confidence: finding::parse_confidence(text("confidence").unwrap_or("Low")),
        asserted: false,
        source,
        sink,
        other_sources: Vec::new(),
        other_sinks: Vec::new(),
        proof,
        sanitizers_checked,
        grounded_by: given("grounded_by").map(String::from),
        origin: Some(finding::Origin::Agent),
        remediation: given("remediation").map(String::from),
        review: None,
        reproduction: None,
        rating: None,
        group: None,
        scope: Default::default(),
        triage: None,
        code_digest: None,
    };
    finding.settle(env.source_root);
    let reason = finding.proof.reason.clone();
    let (kept, known) = {
        let mut findings = findings.lock().unwrap();
        let known = findings.findings.iter().any(|f| f.is_same(&finding));
        (findings.add(finding), known)
    };

    let mut content = format!(
        "Finding {} recorded ({:?}, {:?}, {}).\nProof: {}: {reason}.",
        kept.id,
        kept.severity,
        kept.confidence,
        if kept.asserted { "asserted" } else { "not asserted, hidden from the report" },
        state.words(),
    );
    if known {
        content.push_str(&format!(
            "\nAn earlier record names the same weakness at this place, so both are one finding with the id {}.",
            kept.id
        ));
    }
    if kept.refuted() {
        content.push_str("\nThis finding was refuted, and reporting it again does not change that.");
    } else if kept.proof.state != state {
        content.push_str(&format!(
            "\nThis finding was already recorded with a better proof, which is kept: {}.",
            kept.proof.state.words()
        ));
    } else {
        content.push_str(&advice(&kept, &returned));
        if kept.proof.state == ProofState::NotAssessed && kept.confidence == finding::Confidence::Low {
            content.push_str(
                "\nThe report leaves it out because its confidence is Low and nothing proved it, \
                 not because of its place. Do not record it again, and name it in your answer.",
            );
        }
    }
    reply(content, false)
}

/// What the model should know or do after a proof in this state.
fn advice(finding: &Finding, returned: &[FlowPath]) -> String {
    match finding.proof.state {
        ProofState::Proven => finding
            .proof
            .witness
            .as_ref()
            .map(|w| format!("\nWitness: {}", brief_path(w)))
            .unwrap_or_default(),
        ProofState::Matched => "\nOnly a pattern or a name fits a rule of chennai there. It is not proven."
            .to_string(),
        ProofState::Refuted => "\nThis says what the analyzer found, not that the code is safe. \
                                If the expression was too narrow, correct it and report the \
                                finding again; otherwise do not claim this path."
            .to_string(),
        ProofState::Mismatch => {
            let mut ends: Vec<String> = returned
                .iter()
                .filter_map(|p| Some((p.steps.first()?, p.steps.last()?)))
                .map(|(a, b)| format!("{} -> {}", step_position(a), step_position(b)))
                .collect();
            ends.sort();
            ends.dedup();
            let shown = ends.len().min(3);
            let listed = if shown > 0 {
                format!("\nThe paths returned run {}.", ends[..shown].join("; "))
            } else {
                String::new()
            };
            format!(
                "{listed}\nThe claim is not proven. Report it again with the source and sink \
                 where a real path starts and ends, or with an expression that reaches the \
                 claimed ones."
            )
        }
        ProofState::Error => "\nNothing is known about the path, and this does not mean it is \
                              unreachable. The proof can be retried: call report_finding again \
                              with the same or a corrected input."
            .to_string(),
        ProofState::NotAssessed => {
            "\nThe claim was not checked. This does not mean the path is unreachable.".to_string()
        }
    }
}

/// Ask the analyzer that can check `claim`: atom for an expression, and otherwise the loaded
/// backend. The second value holds the paths atom returned.
fn check(
    env: &ToolEnv,
    claim: Claim<'_>,
    expr: Option<&str>,
    proof_ref: Option<&str>,
) -> (Proof, Vec<FlowPath>) {
    if let (Some(engine), Some(expr), Some(findings)) = (env.engine, expr, env.findings) {
        return prove_atom(engine, findings, claim, expr);
    }
    if let Some(backend) = env.backend {
        return (backend.prove(claim, proof_ref), Vec::new());
    }
    let reason = if expr.is_some() {
        "no atom is open, so the expression could not be run"
    } else if proof_ref.is_some() {
        "no analyzer here can look up the reference"
    } else if env.engine.is_some() {
        "no proof expression was given"
    } else {
        "no analyzer was available to check the claim"
    };
    let reference = expr.or(proof_ref).unwrap_or_default();
    let proof = Proof::without_witness(
        ProofKind::Dataflow,
        ProofState::NotAssessed,
        reference,
        reason,
        None,
    );
    (proof, Vec::new())
}

/// Check a claim against a record of the BOM evidence. An `Err` means that the claim is not one to
/// record at all.
fn prove_record(
    evidence: &evidence::Evidence,
    claim: Claim<'_>,
    id: &str,
    cwe: Option<&str>,
) -> Result<Proof, String> {
    let record = evidence.find(id).ok_or_else(|| format!("there is no evidence record {id}"))?;
    if record.claim == evidence::Claim::Transition {
        return Err(
            "This record is about the move to post-quantum cryptography, which is not a weakness \
             today. The report lists it in its own section, so do not report it as a finding."
                .into(),
        );
    }
    let near = |line: Option<u32>, place: Option<u32>| match (line, place) {
        (Some(a), Some(b)) => a.abs_diff(b) <= 2,
        // A record without a line is about the whole file.
        (_, None) => true,
        (None, Some(_)) => false,
    };
    let placed = if record.places.is_empty() {
        // Nothing in a source tree stands for a host, so the record is the place.
        claim.sink.file == record.id
    } else {
        record
            .places
            .iter()
            .any(|p| same_file(&p.file, &claim.sink.file) && near(claim.sink.line, p.line))
    };
    // Loading an unsafe format is the weakness itself. In the other cases input has to arrive.
    let needs_flow = cwe.is_some_and(|c| shown_by_data_flow(c) && cwe_family(c) != "deserialization");
    let rule = record.rule.as_deref().unwrap_or("a rule");
    let (state, reason) = if record.claim == evidence::Claim::Inventory {
        (ProofState::NotAssessed, "the record says that this exists, not that it is a weakness".to_string())
    } else if record.from_project {
        (ProofState::NotAssessed, "the record is from a file of the analyzed project".to_string())
    } else if !placed {
        let expected = record.places.first().map_or_else(
            || format!("give {id} as the file of the sink"),
            |p| format!("it is about {}", super::markdown::place(&p.file, p.line)),
        );
        (ProofState::Mismatch, format!("the record {id} is not about the claimed sink; {expected}"))
    } else if needs_flow {
        (ProofState::NotAssessed, format!("{rule} matched there, but only a data flow shows that input arrives"))
    } else {
        (ProofState::Proven, format!("{rule} matched at the claimed place"))
    };
    let analyzer = record.analyzer();
    let mut proof = Proof::without_witness(ProofKind::Evidence, state, id, reason, Some(analyzer));
    proof.path_count = 1;
    Ok(proof)
}

/// The engine reports the atom's own metadata version, which is not the version of atom, so no
/// version is claimed.
fn atom_analyzer(roots: Vec<String>) -> Analyzer {
    Analyzer { name: "atom".into(), version: None, roots }
}

fn prove_atom(
    engine: &Arc<Mutex<Engine>>,
    findings: &Arc<Mutex<super::finding::FindingSet>>,
    claim: Claim<'_>,
    expr: &str,
) -> (Proof, Vec<FlowPath>) {
    let cached = findings.lock().unwrap().proof_cache.get(expr).cloned();
    let answer = match cached {
        Some(answer) => Ok((answer, true)),
        None => {
            let args = json!({ "expr": expr, "limit": MAX_PATHS });
            let reply = engine.lock().unwrap().request::<Value>("flows", args);
            reply
                .map_err(|e| match e {
                    EngineError::Remote(message) => message,
                    other => other.to_string(),
                })
                .and_then(|data| read_flows(&data))
        }
    };
    match answer {
        Ok((answer, complete)) => {
            if complete {
                findings.lock().unwrap().proof_cache.insert(expr.to_string(), answer.clone());
            }
            let analyzer = Some(atom_analyzer(answer.roots));
            if answer.paths.is_empty() && sink_matches_nothing(engine, expr) {
                // A wrong name must not read as a refutation.
                let reason = "the sink of the expression matches no code in the atom; calls are \
                              matched by their short name";
                let kind = ProofKind::Dataflow;
                let proof = Proof::without_witness(kind, ProofState::Error, expr, reason, analyzer);
                return (proof, Vec::new());
            }
            let proof = bind(claim, &answer.paths, complete, expr, analyzer);
            (proof, answer.paths)
        }
        Err(message) => {
            let proof = Proof::without_witness(
                ProofKind::Dataflow,
                ProofState::Error,
                expr,
                message,
                Some(atom_analyzer(Vec::new())),
            );
            (proof, Vec::new())
        }
    }
}

/// Whether the part of a data-flow expression before `reachableByFlows` selects nothing. `false` when
/// that cannot be told.
fn sink_matches_nothing(engine: &Arc<Mutex<Engine>>, expr: &str) -> bool {
    let Some((sink, _)) = expr.split_once(".reachableByFlows(") else {
        return false;
    };
    let args = json!({ "expr": format!("{sink}.take(1)") });
    let reply = engine.lock().unwrap().request::<Value>("eval", args);
    reply.is_ok_and(|data| data["rows"].as_array().is_some_and(Vec::is_empty))
}

/// The steps of one flow of a `flows` reply.
pub fn flow_steps(flow: &Value) -> Vec<FlowStep> {
    let text = |v: &Value, key: &str| v[key].as_str().unwrap_or_default().to_string();
    let step = |v: &Value| FlowStep {
        file: text(v, "file"),
        line: v["line"].as_u64().filter(|n| *n > 0).map(|n| n as u32),
        method: text(v, "method"),
        code: text(v, "code"),
    };
    flow["steps"].as_array().map(|steps| steps.iter().map(step).collect()).unwrap_or_default()
}

/// The paths of a `flows` reply that started at offset 0, and whether they are all there are.
pub(super) fn read_flows(data: &Value) -> Result<(CachedPaths, bool), String> {
    let flows = data
        .get("flows")
        .and_then(Value::as_array)
        .ok_or("the engine's reply has no flows")?;
    let paths = flows.iter().map(|flow| FlowPath { id: None, steps: flow_steps(flow) }).collect();
    let mut roots: Vec<String> = flows
        .iter()
        .filter_map(|flow| flow.get("sourceTags")?.as_array())
        .flatten()
        .filter_map(|tag| tag.as_str().map(String::from))
        .collect();
    roots.sort();
    roots.dedup();
    let total = data.get("total").and_then(Value::as_u64).unwrap_or(0) as usize;
    let complete = data.get("nextOffset").is_none_or(Value::is_null)
        && data.get("capped").and_then(Value::as_bool) != Some(true)
        && total <= flows.len();
    Ok((CachedPaths { paths, roots }, complete))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::agent::finding::{Confidence, FindingSet};
    use crate::shared::backend::Backend;

    /// An engine that answers each request with the next of `replies`, and fails when they run
    /// out.
    #[cfg(unix)]
    fn scripted_engine(dir: &std::path::Path, replies: &[Value]) -> Arc<Mutex<Engine>> {
        let lines: String = replies.iter().map(|r| format!("{r}\n")).collect();
        std::fs::write(dir.join("replies"), lines).unwrap();
        std::fs::write(
            dir.join("engine.sh"),
            "exec 3< \"$1\"\n\
             while read -r request; do\n\
             read -r reply <&3 || reply='{\"ok\":false,\"error\":\"no reply left\"}'\n\
             printf '%s\\n' \"$reply\"\n\
             done\n",
        )
        .unwrap();
        let mut command = crate::shared::run::Launch::new(crate::shared::run::Tool::Engine, std::path::Path::new("sh"));
        command.arg(dir.join("engine.sh")).arg(dir.join("replies"));
        Arc::new(Mutex::new(Engine::start(command).unwrap()))
    }

    /// A `flows` reply with one two-step path per `(source line, sink line)` of app.py.
    #[cfg(unix)]
    fn flows(ends: &[(u32, u32)], next_offset: Option<u32>, capped: bool) -> Value {
        let step = |line: u32| json!({"file": "app.py", "line": line, "method": "lookup", "code": format!("line{line}")});
        let flows: Vec<Value> = ends
            .iter()
            .map(|(a, b)| json!({"sourceTags": ["framework-input"], "steps": [step(*a), step(*b)]}))
            .collect();
        json!({"ok": true, "data": {
            "flows": flows,
            "total": ends.len() + usize::from(next_offset.is_some()),
            "nextOffset": next_offset,
            "capped": capped,
        }})
    }

    fn env<'a>(
        findings: &'a Arc<Mutex<FindingSet>>,
        engine: Option<&'a Arc<Mutex<Engine>>>,
        backend: Option<&'a dyn Backend>,
        source_root: Option<&'a str>,
    ) -> ToolEnv<'a> {
        ToolEnv {
            engine,
            backend,
            source_root,
            reports_dir: None,
            debug_logger: None,
            findings: Some(findings),
            process_note: None,
            run: None,
            fuzz: false,
        }
    }

    fn input(source_line: u32, sink_line: u32, expr: &str) -> Value {
        json!({
            "title": "SQL injection",
            "severity": "High",
            "confidence": "Confirmed",
            "cwe": "CWE-89",
            "source": {"file": "app.py", "line": source_line},
            "sink": {"file": "app.py", "line": sink_line},
            "proof_expr": expr,
        })
    }

    fn submit(env: &ToolEnv, input: &Value) -> String {
        let result = report_finding(env, "id", input);
        assert!(!result.is_error, "{}", result.content);
        result.content
    }

    fn only_finding(findings: &Arc<Mutex<FindingSet>>) -> Finding {
        let set = findings.lock().unwrap();
        assert_eq!(set.findings.len(), 1);
        set.findings[0].clone()
    }

    #[test]
    fn a_doubtful_claim_that_nothing_checked_says_why_the_report_leaves_it_out() {
        let findings = Arc::new(Mutex::new(FindingSet::new()));
        let claim = |confidence: &str, line: u32| {
            json!({
                "title": "No login check", "severity": "Low", "confidence": confidence, "cwe": "CWE-306",
                "source": {"file": "app.py", "line": line}, "sink": {"file": "app.py", "line": line},
            })
        };
        let env = env(&findings, None, None, None);
        let doubtful = submit(&env, &claim("Low", 5));
        assert!(doubtful.contains("because its confidence is Low"), "{doubtful}");
        let plausible = submit(&env, &claim("Plausible", 9));
        assert!(!plausible.contains("leaves it out"), "{plausible}");
    }

    #[cfg(unix)]
    #[test]
    fn a_path_to_the_claimed_sink_is_proven() {
        let dir = tempfile::tempdir().unwrap();
        let engine = scripted_engine(dir.path(), &[flows(&[(18, 12)], None, false)]);
        let findings = Arc::new(Mutex::new(FindingSet::new()));
        let reply = submit(&env(&findings, Some(&engine), None, None), &input(18, 12, "e"));

        let f = only_finding(&findings);
        assert_eq!(f.proof.state, ProofState::Proven);
        assert_eq!((f.confidence, f.asserted), (Confidence::Confirmed, true));
        assert_eq!(f.proof.analyzer.unwrap().roots, ["framework-input"]);
        assert!(reply.contains("Proof: proven"), "{reply}");
        assert!(reply.contains("Witness: app.py:18 `line18` -> app.py:12 `line12` (2 steps)"), "{reply}");
    }

    #[cfg(unix)]
    #[test]
    fn a_proof_ending_elsewhere_is_a_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let engine = scripted_engine(dir.path(), &[flows(&[(18, 12), (25, 27)], None, false)]);
        let findings = Arc::new(Mutex::new(FindingSet::new()));
        let reply = submit(&env(&findings, Some(&engine), None, None), &input(18, 40, "e"));

        let f = only_finding(&findings);
        assert_eq!(f.proof.state, ProofState::Mismatch);
        assert_eq!((f.confidence, f.asserted, f.proof.path_count), (Confidence::Low, false, 2));
        assert!(reply.contains("app.py:18 -> app.py:12; app.py:25 -> app.py:27"), "{reply}");
    }

    #[cfg(unix)]
    #[test]
    fn an_engine_error_is_not_cached_and_can_be_retried() {
        let dir = tempfile::tempdir().unwrap();
        let failure = json!({"ok": false, "error": "-- Error: out of memory"});
        let engine = scripted_engine(dir.path(), &[failure, flows(&[(18, 12)], None, false)]);
        let findings = Arc::new(Mutex::new(FindingSet::new()));
        let env = env(&findings, Some(&engine), None, None);

        let reply = submit(&env, &input(18, 12, "e"));
        let f = only_finding(&findings);
        assert_eq!(f.proof.state, ProofState::Error);
        assert_eq!(f.proof.reason, "out of memory");
        assert_eq!((f.confidence, f.asserted), (Confidence::Plausible, true));
        assert!(reply.contains("out of memory") && reply.contains("can be retried"), "{reply}");
        assert!(findings.lock().unwrap().proof_cache.is_empty());

        submit(&env, &input(18, 12, "e"));
        let f = only_finding(&findings);
        assert_eq!(f.proof.state, ProofState::Proven);
        assert_eq!(f.confidence, Confidence::Confirmed);
    }

    #[cfg(unix)]
    #[test]
    fn a_cached_answer_is_judged_against_each_claim() {
        let dir = tempfile::tempdir().unwrap();
        let engine = scripted_engine(dir.path(), &[flows(&[(18, 12)], None, false)]);
        let findings = Arc::new(Mutex::new(FindingSet::new()));
        let env = env(&findings, Some(&engine), None, None);

        assert!(submit(&env, &input(18, 12, "e")).contains("Proof: proven"));
        // The engine has no second reply, so this verdict comes from the cache.
        assert!(submit(&env, &input(18, 40, "e")).contains("Proof: mismatch"));
        assert_eq!(findings.lock().unwrap().findings.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_truncated_answer_refutes_nothing_and_is_not_cached() {
        for reply in [flows(&[(1, 2)], Some(1), false), flows(&[], None, true)] {
            let dir = tempfile::tempdir().unwrap();
            let engine = scripted_engine(dir.path(), &[reply]);
            let findings = Arc::new(Mutex::new(FindingSet::new()));
            submit(&env(&findings, Some(&engine), None, None), &input(18, 12, "e"));

            assert_eq!(only_finding(&findings).proof.state, ProofState::NotAssessed);
            assert!(findings.lock().unwrap().proof_cache.is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_complete_empty_answer_refutes() {
        let dir = tempfile::tempdir().unwrap();
        let engine = scripted_engine(dir.path(), &[flows(&[], None, false)]);
        let findings = Arc::new(Mutex::new(FindingSet::new()));
        let env = env(&findings, Some(&engine), None, None);
        let reply = submit(&env, &input(18, 12, "e"));
        assert!(reply.contains("Proof: refuted (no path found)"), "{reply}");
        assert_eq!(only_finding(&findings).confidence, Confidence::Low);

        // Reporting it again without a proof does not bring it back.
        let again = submit(&env, &input(18, 12, ""));
        assert!(again.contains("already recorded with a better proof"), "{again}");
        let f = only_finding(&findings);
        assert_eq!((f.proof.state, f.asserted), (ProofState::Refuted, false));
    }

    #[cfg(unix)]
    #[test]
    fn a_reply_without_flows_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let engine = scripted_engine(dir.path(), &[json!({"ok": true, "data": {}})]);
        let findings = Arc::new(Mutex::new(FindingSet::new()));
        submit(&env(&findings, Some(&engine), None, None), &input(18, 12, "e"));
        assert_eq!(only_finding(&findings).proof.state, ProofState::Error);
    }

    #[test]
    fn a_finding_is_recorded_without_an_engine() {
        let findings = Arc::new(Mutex::new(FindingSet::new()));
        let env = env(&findings, None, None, None);
        for (expr, reason) in [
            ("some.flow", "no atom is open, so the expression could not be run"),
            ("", "no analyzer was available to check the claim"),
        ] {
            findings.lock().unwrap().findings.clear();
            let result = crate::agent::dispatch_tool(&env, "id", "report_finding", &input(1, 2, expr));
            assert!(!result.is_error, "{}", result.content);
            assert!(result.content.contains("does not mean the path is unreachable"));
            let f = only_finding(&findings);
            assert_eq!((f.proof.state, f.proof.reason.as_str()), (ProofState::NotAssessed, reason));
            assert_eq!((f.confidence, f.asserted), (Confidence::Plausible, true));
        }
    }

    /// Answers with the reference it was asked for as the reason.
    pub(crate) struct EchoBackend;

    impl Backend for EchoBackend {
        fn summary(&self) -> String {
            String::new()
        }
        fn query(&self, _kind: &str, _pattern: Option<&str>, _limit: usize) -> String {
            String::new()
        }
        fn backend_name(&self) -> &'static str {
            "rusi"
        }
        fn tool_definitions(&self) -> Vec<Value> {
            vec![json!({"name": "rusi_query"})]
        }
        fn system_prompt(
            &self,
            _summary: &str,
            _bom: Option<&str>,
            _components: Option<&str>,
            _history: Option<&str>,
        ) -> String {
            String::new()
        }
        fn prove(&self, _claim: Claim<'_>, reference: Option<&str>) -> Proof {
            Proof::without_witness(
                ProofKind::Dataflow,
                ProofState::Proven,
                reference.unwrap_or("searched"),
                "found",
                Some(Analyzer { name: "rusi".into(), version: Some("4.6".into()), roots: vec![] }),
            )
        }
        fn clone_box(&self) -> Box<dyn Backend> {
            Box::new(EchoBackend)
        }
    }

    #[test]
    fn the_backend_checks_what_atom_cannot() {
        let findings = Arc::new(Mutex::new(FindingSet::new()));
        let env = env(&findings, None, Some(&EchoBackend), None);
        let mut with_ref = input(1, 2, "");
        with_ref["proof_ref"] = json!("slice-7");
        for (input, reference) in [
            (with_ref, "slice-7"),
            (input(1, 2, ""), "searched"),
            (input(1, 2, "atom.flows"), "searched"),
        ] {
            findings.lock().unwrap().findings.clear();
            submit(&env, &input);
            assert_eq!(only_finding(&findings).proof.reference, reference);
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_fingerprint_follows_the_code_and_not_the_lines_or_title() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("src");
        std::fs::create_dir(&root).unwrap();
        let report = |code: &str, source_line: u32, sink_line: u32, ends: (u32, u32), title: &str| {
            std::fs::write(root.join("app.py"), code).unwrap();
            let engine = scripted_engine(dir.path(), &[flows(&[ends], None, false)]);
            let findings = Arc::new(Mutex::new(FindingSet::new()));
            let mut input = input(source_line, sink_line, "e");
            input["title"] = json!(title);
            submit(&env(&findings, Some(&engine), None, root.to_str()), &input);
            let f = only_finding(&findings);
            assert_eq!(f.proof.state, ProofState::Proven);
            assert_eq!(f.id, format!("F-{}", &f.fingerprint[3..19]));
            f.fingerprint
        };

        let code = "name = input()\nrun(\"q\" + name)\n";
        let first = report(code, 1, 2, (1, 2), "SQL injection");
        let moved = format!("import os\n\n\n{code}");
        assert_eq!(report(&moved, 4, 5, (4, 5), "SQL injection"), first);
        assert_eq!(report(code, 1, 2, (1, 2), "Another title"), first);
        assert_eq!(report(code, 2, 4, (1, 2), "SQL injection"), first, "claim a line or two off");
        let reindented = "name  =  input()\n    run(\"q\"  + name)\n";
        assert_eq!(report(reindented, 1, 2, (1, 2), "SQL injection"), first);
        let changed = "name = input()\nrun(\"q\", name)\n";
        assert_ne!(report(changed, 1, 2, (1, 2), "SQL injection"), first);
    }

    /// Drives a built engine over the Python smoke atom. Set `CHENNAI_ENGINE` and run with
    /// `cargo test real_engine -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs a built engine in CHENNAI_ENGINE"]
    fn real_engine_checks_claims_against_the_python_smoke_atom() {
        let command = std::env::var("CHENNAI_ENGINE").expect("set CHENNAI_ENGINE");
        let smoke = concat!(env!("CARGO_MANIFEST_DIR"), "/../ci/smoke/python");
        let mut engine = Engine::spawn(std::path::Path::new(&command), None, &[]).unwrap();
        engine
            .request::<Value>("open", json!({"path": format!("{smoke}/app.atom"), "sourceRoot": smoke}))
            .unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let findings = Arc::new(Mutex::new(FindingSet::new()));
        let env = env(&findings, Some(&engine), None, Some(smoke));

        let tagged = "atom.tag.name(\"framework-input\")";
        let expr = format!(
            "atom.call.name(\"execute\").argument.reachableByFlows({tagged}.parameter, {tagged}.identifier, {tagged}.call)"
        );
        let empty = "atom.call.name(\"call\").argument.reachableByFlows(atom.call.name(\"get\").argument.isLiteral.code(\"none\"))";
        let mut states = Vec::new();
        for (cwe, sink_line, expr) in [
            ("CWE-89", 12, expr.as_str()),
            ("CWE-78", 27, expr.as_str()),
            ("CWE-22", 27, empty),
            ("CWE-79", 12, "atom.nonsense"),
            ("CWE-94", 27, "atom.call.name(\"no.such\").argument.reachableByFlows(atom.call.name(\"get\"))"),
        ] {
            let mut input = input(18, sink_line, expr);
            input["cwe"] = json!(cwe);
            println!("--- {cwe} sink app.py:{sink_line}\n{}\n", submit(&env, &input));
            let set = findings.lock().unwrap();
            let f = set.findings.iter().find(|f| f.cwe.as_deref() == Some(cwe)).unwrap();
            states.push(f.proof.state);
        }
        println!("{}", findings.lock().unwrap().render_markdown());
        assert_eq!(
            states,
            [ProofState::Proven, ProofState::Mismatch, ProofState::Refuted, ProofState::Error, ProofState::Error]
        );
    }

    /// A project with one lead at `main.go:10` and one post-quantum item.
    fn with_evidence(from_project: bool) -> (tempfile::TempDir, Arc<Mutex<crate::agent::record::RunRecord>>) {
        let dir = tempfile::tempdir().unwrap();
        let bom = json!({"bomFormat": "CycloneDX", "components": [
            {"type": "cryptographic-asset", "name": "MD5", "bom-ref": "md5",
             "evidence": {"occurrences": [{"location": "main.go", "line": 10}]}},
        ]});
        let rule = |id: &str, category: &str| json!({"ruleId": id, "category": category,
            "severity": "high", "location": {"bomRef": "md5"}});
        let audit = json!({"tool": {"name": "cdx-audit", "version": "13.12.0"}, "results": [
            {"status": "audited", "findings": [rule("CBS-001", "cbom-security"), rule("PQC-001", "cbom-pqc")]}]});
        std::fs::write(dir.path().join("bom.json"), bom.to_string()).unwrap();
        std::fs::write(dir.path().join(evidence::produce::AUDIT_FILE), audit.to_string()).unwrap();
        let (project, reports) = if from_project { (Some(dir.path()), None) } else { (None, Some(dir.path())) };
        let run = crate::agent::record::RunRecord {
            evidence: Some(Arc::new(evidence::Evidence::load(project, reports, &[]))),
            ..Default::default()
        };
        (dir, Arc::new(Mutex::new(run)))
    }

    #[test]
    fn a_lead_proves_only_its_own_weakness_at_its_own_place() {
        let state = |from_project: bool, cwe: &str, line: u32, inventory: bool| {
            let (_dir, run) = with_evidence(from_project);
            let wanted = if inventory { evidence::Claim::Inventory } else { evidence::Claim::Lead };
            let id = {
                let run = run.lock().unwrap();
                let records = &run.evidence.as_ref().unwrap().records;
                records.iter().find(|r| r.claim == wanted).unwrap().id.clone()
            };
            let findings = Arc::new(Mutex::new(FindingSet::new()));
            let env = ToolEnv { run: Some(&run), ..env(&findings, None, None, None) };
            let place = json!({"file": "main.go", "line": line});
            submit(&env, &json!({"title": "t", "severity": "High", "confidence": "Confirmed",
                "cwe": cwe, "source": place, "sink": place, "proof_ref": id}));
            only_finding(&findings).proof.state
        };
        assert_eq!(state(false, "CWE-328", 10, false), ProofState::Proven);
        assert_eq!(state(false, "CWE-328", 40, false), ProofState::Mismatch);
        assert_eq!(state(false, "CWE-78", 10, false), ProofState::NotAssessed);
        assert_eq!(state(false, "CWE-328", 10, true), ProofState::NotAssessed);
        assert_eq!(state(true, "CWE-328", 10, false), ProofState::NotAssessed);
    }

    #[test]
    fn a_post_quantum_item_is_never_recorded_as_a_finding() {
        let (_dir, run) = with_evidence(false);
        let ids: Vec<String> = {
            let run = run.lock().unwrap();
            let records = &run.evidence.as_ref().unwrap().records;
            let of = records.iter().filter(|r| r.claim == evidence::Claim::Transition);
            of.map(|r| r.id.clone()).chain(["E-000000000000".to_string()]).collect()
        };
        assert_eq!(ids.len(), 2);
        let findings = Arc::new(Mutex::new(FindingSet::new()));
        let env = ToolEnv { run: Some(&run), ..env(&findings, None, None, None) };
        let place = json!({"file": "main.go", "line": 10});
        for id in ids {
            let input = json!({"title": "t", "severity": "High", "confidence": "Confirmed",
                "cwe": "CWE-327", "source": place, "sink": place, "proof_ref": id});
            assert!(report_finding(&env, "id", &input).is_error);
        }
        assert!(findings.lock().unwrap().findings.is_empty());
    }
}
