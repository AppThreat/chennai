//! The parts of chennai's JSON output that are scored: `chennai.audit.v2`, and the older
//! `chennai.audit.v1`.

use crate::corpus::Severity;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
pub enum Confidence {
    Confirmed,
    Plausible,
    Low,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ProofState {
    Proven,
    Matched,
    Refuted,
    Mismatch,
    Error,
    NotAssessed,
    /// A v1 finding that is not reachable: v1 does not say why.
    #[serde(skip_deserializing)]
    Unrecorded,
}

impl ProofState {
    pub const ALL: [ProofState; 7] = [
        ProofState::Proven,
        ProofState::Matched,
        ProofState::Refuted,
        ProofState::Mismatch,
        ProofState::Error,
        ProofState::NotAssessed,
        ProofState::Unrecorded,
    ];

    pub fn name(self) -> &'static str {
        match self {
            ProofState::Proven => "proven",
            ProofState::Matched => "matched",
            ProofState::Refuted => "refuted",
            ProofState::Mismatch => "mismatch",
            ProofState::Error => "error",
            ProofState::NotAssessed => "not_assessed",
            ProofState::Unrecorded => "unrecorded",
        }
    }
}

/// How a finding was reproduced.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Marker,
    Bypass,
    Access,
}

#[derive(Debug, Clone)]
pub struct Finding {
    /// Empty for v1.
    pub fingerprint: String,
    pub cwe: Option<String>,
    pub severity: Severity,
    pub confidence: Confidence,
    /// Whether chennai reports the finding. Only asserted findings are judged.
    pub asserted: bool,
    pub proof: ProofState,
    /// The method of a test that reproduced the finding. A report from before methods were named
    /// ran the one that looks for a marker.
    pub reproduced: Option<Method>,
    /// `sink` followed by those `other_sinks` that chennai still claims, which are the places of
    /// the findings it merged into this one. No place is listed twice.
    pub sinks: Vec<Place>,
}

/// Token counts as chennai records them: the three do not overlap for Anthropic, and an
/// OpenAI-compatible provider counts cached tokens within `input`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Tokens {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
}

#[derive(Debug, Clone)]
pub struct Output {
    /// `tool.version`; v1 does not have it.
    pub version: Option<String>,
    pub findings: Vec<Finding>,
    pub tokens: Option<Tokens>,
    pub turns: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Location {
    pub file: String,
    pub line: Option<u32>,
}

/// A sink of a finding, with the state of the proof for that sink.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Place {
    #[serde(flatten)]
    pub location: Location,
    pub state: ProofState,
}

fn sinks(sink: Place, others: Vec<Place>) -> Vec<Place> {
    let mut all = vec![sink];
    for other in others {
        let claimed = !matches!(other.state, ProofState::Refuted | ProofState::Mismatch);
        if claimed && all.iter().all(|p| p.location != other.location) {
            all.push(other);
        }
    }
    all
}

#[derive(Deserialize, Default)]
struct Profile {
    segments: Option<Vec<Segment>>,
    totals: Option<ProfileTotals>,
}

#[derive(Deserialize)]
struct Segment {
    tokens: Tokens,
}

#[derive(Deserialize)]
struct ProfileTotals {
    turns: u64,
}

#[derive(Deserialize)]
struct V2 {
    tool: Tool,
    findings: Vec<V2Finding>,
    #[serde(default)]
    profile: Profile,
}

#[derive(Deserialize)]
struct Tool {
    version: String,
}

#[derive(Deserialize)]
struct V2Finding {
    fingerprint: String,
    cwe: Option<String>,
    severity: Severity,
    confidence: Confidence,
    asserted: bool,
    proof: V2Proof,
    #[serde(default)]
    reproduction: Option<V2Reproduction>,
    sink: Location,
    #[serde(default)]
    other_sinks: Vec<Place>,
}

#[derive(Deserialize)]
struct V2Reproduction {
    state: String,
    #[serde(default)]
    method: Option<Method>,
}

impl V2Reproduction {
    fn reproduced(&self) -> Option<Method> {
        (self.state == "reproduced").then(|| self.method.unwrap_or(Method::Marker))
    }
}

#[derive(Deserialize)]
struct V2Proof {
    state: ProofState,
}

#[derive(Deserialize)]
struct V1 {
    findings: V1Set,
    #[serde(default)]
    profile: Profile,
}

#[derive(Deserialize)]
struct V1Set {
    findings: Vec<V1Finding>,
}

#[derive(Deserialize)]
struct V1Finding {
    cwe: Option<String>,
    severity: Severity,
    confidence: Confidence,
    reachable: bool,
    sink: Location,
}

/// Read one output. Anything that is not a well-formed v1 or v2 document is an error, never an
/// output without findings.
pub fn parse(json: &Value) -> Result<Output, String> {
    let schema = json.get("schema").and_then(Value::as_str);
    let malformed = |e: serde_json::Error| format!("malformed {}: {e}", schema.unwrap_or_default());
    match schema {
        Some("chennai.audit.v2") => {
            let doc = V2::deserialize(json).map_err(malformed)?;
            let findings = doc.findings.into_iter().map(|f| Finding {
                fingerprint: f.fingerprint,
                cwe: f.cwe,
                severity: f.severity,
                confidence: f.confidence,
                asserted: f.asserted,
                proof: f.proof.state,
                reproduced: f.reproduction.as_ref().and_then(V2Reproduction::reproduced),
                sinks: sinks(Place { location: f.sink, state: f.proof.state }, f.other_sinks),
            });
            Ok(output(Some(doc.tool.version), findings.collect(), doc.profile))
        }
        Some("chennai.audit.v1") => {
            let doc = V1::deserialize(json).map_err(malformed)?;
            let findings = doc.findings.findings.into_iter().map(|f| {
                let state = if f.reachable {
                    ProofState::Proven
                } else {
                    ProofState::Unrecorded
                };
                Finding {
                    fingerprint: String::new(),
                    cwe: f.cwe,
                    severity: f.severity,
                    confidence: f.confidence,
                    asserted: f.reachable && f.confidence != Confidence::Low,
                    proof: state,
                    reproduced: None,
                    sinks: vec![Place { location: f.sink, state }],
                }
            });
            Ok(output(None, findings.collect(), doc.profile))
        }
        Some(other) => Err(format!("unknown schema `{other}`")),
        None => Err("no `schema` field".to_string()),
    }
}

fn output(version: Option<String>, findings: Vec<Finding>, profile: Profile) -> Output {
    let tokens = profile.segments.map(|segments| {
        segments.iter().fold(Tokens::default(), |sum, s| Tokens {
            input: sum.input + s.tokens.input,
            output: sum.output + s.tokens.output,
            cache_read: sum.cache_read + s.tokens.cache_read,
        })
    });
    Output {
        version,
        findings,
        tokens,
        turns: profile.totals.map(|t| t.turns),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn v2_finding(asserted: bool, state: &str) -> Value {
        json!({
            "id": "F-1", "fingerprint": "v1:ab", "title": "t", "severity": "High",
            "confidence": "Plausible", "asserted": asserted, "cwe": "CWE-89",
            "source": {"file": "a.java", "line": 1, "tag": null},
            "sink": {"file": "a.java", "line": 2, "tag": null},
            "proof": {"kind": "dataflow", "state": state},
        })
    }

    #[test]
    fn reads_v2() {
        let out = parse(&json!({
            "schema": "chennai.audit.v2",
            "tool": {"name": "chennai", "version": "2.0.0"},
            "findings": [v2_finding(true, "not_assessed")],
            "profile": {
                "segments": [
                    {"tokens": {"input": 10, "output": 2, "cache_read": 3, "total": 15}},
                    {"tokens": {"input": 1, "output": 1, "cache_read": 0, "total": 2}},
                ],
                "totals": {"tokens": 17, "turns": 4},
            },
        }))
        .unwrap();
        assert_eq!(out.version.as_deref(), Some("2.0.0"));
        assert_eq!(out.tokens, Some(Tokens { input: 11, output: 3, cache_read: 3 }));
        assert_eq!(out.turns, Some(4));
        let f = &out.findings[0];
        assert!(f.asserted);
        assert_eq!(f.proof, ProofState::NotAssessed);
        assert_eq!(f.sinks, [at("a.java", 2, ProofState::NotAssessed)]);
    }

    #[test]
    fn a_reproduced_finding_names_its_method() {
        let of = |reproduction: Value| {
            let mut finding = v2_finding(true, "proven");
            finding["reproduction"] = reproduction;
            let doc = json!({"schema": "chennai.audit.v2", "tool": {"version": "2"},
                             "findings": [finding]});
            parse(&doc).map(|out| out.findings[0].reproduced)
        };
        assert_eq!(of(Value::Null), Ok(None));
        // A report from before methods were named.
        assert_eq!(of(json!({"state": "reproduced"})), Ok(Some(Method::Marker)));
        assert_eq!(of(json!({"state": "reproduced", "method": "bypass"})), Ok(Some(Method::Bypass)));
        assert_eq!(of(json!({"state": "reproduced", "method": "access"})), Ok(Some(Method::Access)));
        assert_eq!(of(json!({"state": "not_reproduced", "method": "bypass"})), Ok(None));
        assert!(of(json!({"state": "reproduced", "method": "other"})).is_err());
    }

    #[test]
    fn a_match_of_a_pattern_is_not_proven_and_its_places_count() {
        let mut finding = v2_finding(true, "matched");
        let place = json!({"file": "a.java", "line": 9, "tag": null, "state": "matched"});
        finding["other_sinks"] = json!([place]);
        let out = parse(&json!({"schema": "chennai.audit.v2", "tool": {"version": "2"}, "findings": [finding]}))
            .unwrap();
        assert_eq!(out.findings[0].proof, ProofState::Matched);
        assert_eq!(out.findings[0].sinks.len(), 2);
        assert_eq!(out.findings[0].proof.name(), "matched");
    }

    fn at(file: &str, line: u32, state: ProofState) -> Place {
        Place { location: Location { file: file.into(), line: Some(line) }, state }
    }

    #[test]
    fn other_sinks_that_are_still_claimed_follow_the_sink() {
        let mut finding = v2_finding(true, "proven");
        let place = |line, state| json!({"file": "a.java", "line": line, "tag": null, "state": state});
        finding["other_sinks"] = json!([
            place(9, "not_assessed"), place(2, "proven"), place(9, "not_assessed"),
            place(12, "refuted"), place(15, "mismatch"),
        ]);
        let doc = json!({"schema": "chennai.audit.v2", "tool": {"version": "2"},
                         "findings": [finding]});
        assert_eq!(
            parse(&doc).unwrap().findings[0].sinks,
            [at("a.java", 2, ProofState::Proven), at("a.java", 9, ProofState::NotAssessed)]
        );

        let mut bad = v2_finding(true, "proven");
        bad["other_sinks"] = json!([9]);
        let doc = json!({"schema": "chennai.audit.v2", "tool": {"version": "2"},
                         "findings": [bad]});
        assert!(parse(&doc).unwrap_err().contains("malformed"));
    }

    #[test]
    fn an_empty_profile_has_no_token_counts() {
        let out = parse(&json!({
            "schema": "chennai.audit.v2", "tool": {"version": "2"}, "findings": [], "profile": {},
        }))
        .unwrap();
        assert!(out.findings.is_empty());
        assert_eq!(out.tokens, None);
        assert_eq!(out.turns, None);
    }

    #[test]
    fn v1_asserts_reachable_findings_that_are_not_low() {
        let finding = |reachable: bool, confidence: &str| {
            json!({"cwe": "CWE-89", "severity": "High", "confidence": confidence,
                   "reachable": reachable, "sink": {"file": "A.java", "line": 42}})
        };
        let out = parse(&json!({
            "schema": "chennai.audit.v1",
            "findings": {"findings": [
                finding(true, "Confirmed"), finding(true, "Plausible"),
                finding(true, "Low"), finding(false, "Plausible"),
            ], "total": 4, "confirmed": 1},
        }))
        .unwrap();
        let asserted: Vec<bool> = out.findings.iter().map(|f| f.asserted).collect();
        assert_eq!(asserted, [true, true, false, false]);
        assert_eq!(out.findings[2].proof, ProofState::Proven);
        assert_eq!(out.findings[3].proof, ProofState::Unrecorded);
        assert_eq!(out.version, None);
    }

    #[test]
    fn rejects_unknown_schemas_and_malformed_documents() {
        for (doc, expected) in [
            (json!({"schema": "chennai.audit.v3", "findings": []}), "unknown schema"),
            (json!({"findings": []}), "no `schema`"),
            (json!([]), "no `schema`"),
            // No findings array at all.
            (json!({"schema": "chennai.audit.v2", "tool": {"version": "2"}}), "findings"),
            // The v1 nesting under the v2 name.
            (json!({"schema": "chennai.audit.v2", "tool": {"version": "2"},
                    "findings": {"findings": []}}), "malformed"),
            (json!({"schema": "chennai.audit.v1", "findings": []}), "malformed"),
            (json!({"schema": "chennai.audit.v2", "tool": {"version": "2"},
                    "findings": [v2_finding(true, "maybe")]}), "maybe"),
        ] {
            let error = parse(&doc).unwrap_err();
            assert!(error.contains(expected), "{doc}: {error}");
        }
    }
}
