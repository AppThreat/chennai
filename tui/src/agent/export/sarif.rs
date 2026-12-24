//! SARIF 2.1.0, for code scanning.
//!
//! Asserted findings are results, and so are those that a person dismissed or postponed or that a
//! baseline lists, with their reason under `suppressions`. A finding that was refuted, or that
//! nothing supports, is left out. The run's properties count what was left out, and `report.json`
//! holds all of it.

use super::{cwe_number, severity_name};
use crate::agent::finding::{Finding, Severity};
use crate::agent::markdown::{impact, review_words, reproduction_words, visible};
use crate::agent::record::StageStatus;
use crate::agent::triage::TriageState;
use crate::agent::report::{Report, View, hidden_lines, select};
use serde_json::{Map, Value, json};

const SCHEMA: &str = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
const SOURCE_ROOT: &str = "SRCROOT";
const UNCLASSIFIED: &str = "chennai/unclassified";

pub fn render(report: &Report, view: &View) -> Value {
    let mut selection = select(&report.findings, view, false);
    let notes = hidden_lines(&selection, view);
    let (set_aside, left_out) = selection.not_asserted.into_iter().partition(|f| f.set_aside());
    selection.not_asserted = left_out;
    let mut set_aside: Vec<&Finding> = set_aside;
    set_aside.retain(|f| view.min_severity.as_ref().is_none_or(|minimum| f.severity <= *minimum));
    selection.shown.extend(set_aside);
    let mut rules: Vec<(String, Severity, &Finding)> = Vec::new();
    for finding in &selection.shown {
        let id = rule_id(finding);
        match rules.iter_mut().find(|(known, _, _)| *known == id) {
            // A rule's security severity is that of its worst result.
            Some(rule) => rule.1 = rule.1.clone().min(finding.severity.clone()),
            None => rules.push((id, finding.severity.clone(), finding)),
        }
    }
    rules.sort_by(|a, b| a.0.cmp(&b.0));

    let results: Vec<Value> = selection
        .shown
        .iter()
        .map(|finding| {
            let id = rule_id(finding);
            let index = rules.iter().position(|(known, _, _)| *known == id);
            result(finding, &id, index.unwrap_or_default())
        })
        .collect();
    let rules: Vec<Value> = rules.iter().map(|(id, worst, f)| rule(id, worst, f)).collect();

    let coverage = &report.coverage;
    let mut notifications: Vec<Value> = coverage
        .stages
        .iter()
        .filter(|s| !s.status.is_completed())
        .map(|s| {
            let level = match s.status {
                StageStatus::Failed | StageStatus::Refused => "error",
                _ => "warning",
            };
            notification(level, &format!("Stage {} was {}.", s.name, s.status.words()))
        })
        .collect();
    let level = if coverage.complete { "note" } else { "warning" };
    notifications.extend(coverage.not_assessed.iter().map(|text| notification(level, text)));
    notifications
        .extend(notes.iter().map(|text| notification("note", text)));

    json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "chennai",
                "version": report.tool.version,
                "informationUri": "https://github.com/AppThreat/chennai",
                "rules": rules,
            }},
            "originalUriBaseIds": {
                SOURCE_ROOT: {"description": {"text": "The source root of the analysis."}},
            },
            "invocations": [{
                "executionSuccessful": coverage.complete,
                "toolExecutionNotifications": notifications,
            }],
            "results": results,
            "properties": {
                "complete": coverage.complete,
                "languages": coverage.languages,
                "belowMinimumSeverity": selection.below_minimum,
                "notAssertedLeftOut": selection.not_asserted.len(),
            },
        }],
    })
}

fn rule_id(finding: &Finding) -> String {
    finding
        .cwe
        .as_deref()
        .and_then(cwe_number)
        .map_or_else(|| UNCLASSIFIED.to_string(), |n| format!("CWE-{n}"))
}

fn level(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// The score by which code scanning ranks a security result.
fn security_severity(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "0.0",
    }
}

fn rule(id: &str, worst: &Severity, example: &Finding) -> Value {
    let impact = impact(example.cwe.as_deref());
    let mut rule = json!({
        "id": id,
        "shortDescription": {"text": if id == UNCLASSIFIED {
            "A weakness without a CWE identifier".to_string()
        } else {
            format!("Weakness {id}")
        }},
        "fullDescription": {"text": impact},
        "help": {"text": impact},
        "defaultConfiguration": {"level": level(worst)},
        "properties": {
            "tags": ["security"],
            "security-severity": security_severity(worst),
        },
    });
    if let Some(number) = id.strip_prefix("CWE-") {
        rule["helpUri"] = json!(format!("https://cwe.mitre.org/data/definitions/{number}.html"));
        rule["properties"]["tags"] = json!(["security", format!("external/cwe/cwe-{number}")]);
    }
    rule
}

/// Plain message text, in which brackets would start a link.
fn message(text: &str) -> Value {
    let text = visible(text).replace('\\', "\\\\").replace('[', "\\[").replace(']', "\\]");
    json!({"text": text})
}

fn notification(level: &str, text: &str) -> Value {
    json!({"level": level, "message": message(text)})
}

/// `file` as a URI: relative to the source root, or a `file` URI when it lies outside it.
fn artifact(file: &str) -> Value {
    let drive = file.len() > 2
        && file.as_bytes()[0].is_ascii_alphabetic()
        && &file[1..3] == ":/";
    let mut encoded = String::with_capacity(file.len());
    for (at, byte) in file.bytes().enumerate() {
        let plain = byte.is_ascii_alphanumeric()
            || b"/-._~!$'()*+,;=@".contains(&byte)
            || (drive && at == 1);
        if plain {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    if drive {
        json!({"uri": format!("file:///{encoded}")})
    } else if file.starts_with('/') {
        json!({"uri": format!("file://{encoded}")})
    } else {
        json!({"uri": encoded, "uriBaseId": SOURCE_ROOT})
    }
}

fn location(file: &str, line: Option<u32>, id: Option<usize>, text: &str) -> Value {
    let mut physical = Map::new();
    physical.insert("artifactLocation".into(), artifact(file));
    if let Some(line) = line.filter(|l| *l > 0) {
        physical.insert("region".into(), json!({"startLine": line}));
    }
    let mut location = json!({"physicalLocation": physical});
    if let Some(id) = id {
        location["id"] = json!(id);
    }
    if !text.is_empty() {
        location["message"] = message(text);
    }
    location
}

fn result(f: &Finding, rule_id: &str, rule_index: usize) -> Value {
    let mut related = vec![location(&f.source.file, f.source.line, Some(1), "Source")];
    related.extend(f.other_sinks.iter().enumerate().map(|(n, s)| {
        let text = format!("Another sink, proof {}", s.state.words());
        location(&s.file, s.line, Some(n + 2), &text)
    }));
    let first = related.len() + 1;
    related.extend(f.other_sources.iter().enumerate().map(|(n, s)| {
        location(&s.file, s.line, Some(first + n), "Another source")
    }));
    let text = format!(
        "{}. {} Proof: {}. Review: {}.",
        f.title.trim_end_matches('.'),
        impact(f.cwe.as_deref()),
        f.proof.state.words(),
        review_words(f),
    );
    let mut result = json!({
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "level": level(&f.severity),
        "message": message(&text),
        "locations": [location(&f.sink.file, f.sink.line, None, "")],
        "relatedLocations": related,
        "partialFingerprints": {"chennai/v1": f.fingerprint},
        "properties": {
            "id": f.id,
            "severity": severity_name(&f.severity),
            "security-severity": security_severity(&f.severity),
            "confidence": format!("{:?}", f.confidence),
            "proofState": f.proof.state,
            "review": review_words(f),
            "reproduction": reproduction_words(f),
        },
    });
    if let Some(triage) = f.triage.as_ref().filter(|t| t.hides()) {
        // A postponed finding is not settled, which SARIF calls a suppression under review.
        let status = if triage.state == TriageState::Postponed { "underReview" } else { "accepted" };
        result["suppressions"] =
            json!([{"kind": "external", "status": status, "justification": visible(&triage.words())}]);
    }
    if let Some(witness) = f.proof.witness.as_ref().filter(|w| !w.steps.is_empty()) {
        let steps: Vec<Value> = witness
            .steps
            .iter()
            .filter(|s| !s.file.is_empty())
            .map(|s| json!({"location": location(&s.file, s.line, None, &s.code)}))
            .collect();
        if !steps.is_empty() {
            result["codeFlows"] = json!([{"threadFlows": [{"locations": steps}]}]);
        }
    }
    result
}
