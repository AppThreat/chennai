//! Records from the results of `cdx-audit` and of dep-scan.

use super::cyclonedx::parse_place;
use super::{add_fact, clean, Claim, Evidence, Kind, Record};
use crate::agent::finding::Location;
use crate::agent::proof::same_file;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

/// Rules outside the `cbom-pqc` category that also describe the transition.
const TRANSITION_RULES: [&str; 7] =
    ["CBS-007", "CBS-008", "CBC-005", "CBC-006", "CBC-007", "CBC-009", "CBC-010"];

/// What the producer of a record from dep-scan's findings starts with.
pub const DEP_SCAN: &str = "dep-scan with";

pub const ANALYZER_REPORTS: [&str; 3] = [
    crate::golem::runner::GOLEM_REPORT_FILENAME,
    crate::rusi::runner::RUSI_REPORT_FILENAME,
    crate::kosi::runner::KOSI_REPORT_FILENAME,
];

/// The parts of an analyzer's report that are read here. The rest can be very large.
#[derive(Deserialize)]
pub struct AnalyzerReport {
    tool: Value,
    #[serde(default)]
    runtime: Value,
    crypto: Option<AnalyzerCrypto>,
}

#[derive(Deserialize)]
struct AnalyzerCrypto {
    #[serde(default)]
    findings: Option<Vec<Value>>,
    #[serde(default)]
    operations: Value,
    #[serde(default)]
    protocols: Value,
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

/// Whether somebody decided that a finding needs no work. The project itself cannot decide that.
pub(super) fn is_settled(state: &str, from_project: bool) -> bool {
    !from_project && matches!(state, "not_affected" | "false_positive" | "resolved" | "resolved_with_pedigree")
}

fn is_transition(category: &str, rule: &str) -> bool {
    category == "cbom-pqc" || rule.starts_with("PQC-") || TRANSITION_RULES.contains(&rule)
}

fn kind_of(category: &str) -> Kind {
    let has = |words: &[&str]| words.iter().any(|w| category.contains(w));
    if has(&["cbom", "crypto"]) {
        Kind::Crypto
    } else if has(&["memory-safety"]) {
        Kind::Memory
    } else if has(&["ai-", "mcp", "agent"]) {
        Kind::Ai
    } else if has(&["obom", "hbom", "host", "container", "rootfs"]) {
        Kind::Host
    } else {
        Kind::Package
    }
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(_) | Value::Bool(_) => Some(value.to_string()),
        _ => None,
    }
}

pub fn read_audit(evidence: &mut Evidence, report: &Value, from_project: bool) -> bool {
    let producer = clean(&format!("cdx-audit {}", text(&report["tool"], "version")), 80);
    let Some(results) = report["results"].as_array() else { return false };
    for result in results {
        if text(result, "status") != "audited" {
            continue;
        }
        // The package rules are in every run but one of the post-quantum rules alone.
        if text(&result["auditOptions"], "bomAuditCategories") != "cbom-pqc" {
            evidence.looked_for(Kind::Package, &producer);
        }
        for finding in result["findings"].as_array().into_iter().flatten() {
            let (category, rule) = (text(finding, "category"), text(finding, "ruleId"));
            let kind = kind_of(category);
            let mut facts = BTreeMap::new();
            for (key, value) in finding["evidence"].as_object().into_iter().flatten() {
                if let Some(value) = scalar(value) {
                    add_fact(&mut facts, key, &value);
                }
            }
            let place = [&finding["evidence"]["sourceLocation"], &finding["location"]["file"]]
                .into_iter()
                .find_map(Value::as_str)
                .and_then(parse_place);
            evidence.looked_for(kind, &producer);
            let reference = text(&finding["location"], "bomRef");
            evidence.add(Record {
                id: String::new(),
                kind,
                claim: if is_transition(category, rule) { Claim::Transition } else { Claim::Lead },
                name: match text(&finding["_match"], "name") {
                    "" => text(finding, "name").to_string(),
                    name => name.to_string(),
                },
                message: Some(text(finding, "message").to_string()),
                advice: Some(text(finding, "mitigation").to_string()),
                rule: Some(rule.to_string()),
                severity: Some(clean(text(finding, "severity"), 20)),
                places: place.into_iter().collect(),
                facts,
                producer: producer.clone(),
                from_project,
                reference: reference.to_string(),
                links: Vec::new(),
            });
        }
    }
    true
}

pub fn read_depscan(evidence: &mut Evidence, report: &Value, from_project: bool) -> bool {
    evidence.looked_for(Kind::Package, "dep-scan");
    read_findings(evidence, report, from_project)
}

/// The findings alone, without the word that dep-scan looked at all packages.
pub fn read_findings(evidence: &mut Evidence, report: &Value, from_project: bool) -> bool {
    for finding in report["findings"].as_array().into_iter().flatten() {
        if is_settled(text(&finding["triage"], "state"), from_project) {
            continue;
        }
        let (category, rule) = (text(finding, "category"), text(finding, "rule"));
        let kind = kind_of(category);
        let producer = &finding["producer"];
        let producer =
            clean(&format!("{DEP_SCAN} {} {}", text(producer, "name"), text(producer, "version")), 80);
        let mut facts = BTreeMap::new();
        let mut transition = is_transition(category, rule);
        let mut advice = text(&finding["fix"], "recommendation").to_string();
        for property in finding["properties"].as_array().into_iter().flatten() {
            let (name, value) = (text(property, "name"), text(property, "value"));
            match name {
                "crypto.kind" => transition |= value == "migration",
                "crypto:mitigation" | "crypto:recommendation" => advice = value.to_string(),
                "cdx-audit:message" | "crypto:rule-source" | "cdx-audit:bomRef" => {}
                _ => add_fact(&mut facts, name, value),
            }
        }
        for axis in ["reach", "exposure"] {
            add_fact(&mut facts, axis, text(&finding["exploitability"]["axes"], axis));
        }
        let places = finding["locations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|l| {
                let mut place = parse_place(text(l, "file"))?;
                place.line = l["line"].as_u64().and_then(|n| u32::try_from(n).ok()).filter(|n| *n > 0);
                Some(place)
            })
            .collect();
        let asset = finding["assets"].as_array().and_then(|a| a.first());
        let reference = asset.map(|a| text(a, "ref")).unwrap_or_default();
        let package = finding["components"].as_array().and_then(|c| c.first()).and_then(Value::as_str);
        evidence.looked_for(kind, &producer);
        evidence.add(Record {
            id: String::new(),
            kind,
            claim: if transition { Claim::Transition } else { Claim::Lead },
            name: match (reference, package) {
                ("", Some(package)) => package.to_string(),
                ("", None) => rule.to_string(),
                (reference, _) => reference.to_string(),
            },
            message: Some(text(finding, "title").to_string()),
            advice: Some(advice),
            rule: Some(rule.to_string()),
            severity: Some(clean(text(finding, "severity"), 20)),
            places,
            facts,
            producer,
            from_project,
            reference: match reference {
                "" => package.unwrap_or_default().to_string(),
                reference => reference.to_string(),
            },
            links: Vec::new(),
        });
    }
    true
}

pub fn read_analyzer(evidence: &mut Evidence, report: &AnalyzerReport, directory: &str) {
    let Some(crypto) = &report.crypto else { return };
    let producer = clean(&format!("{} {}", text(&report.tool, "name"), text(&report.tool, "version")), 80);
    let root = format!("{}/", text(&report.runtime, "workingDir").trim_end_matches('/'));
    evidence.looked_for(Kind::Crypto, &producer);
    let inventory = serde_json::json!({"operations": crypto.operations, "protocols": crypto.protocols});
    let from_inventory = crate::shared::facts::of_golem_crypto(&inventory).into_iter().map(|fact| {
        serde_json::json!({"ruleId": fact.rule, "severity": fact.severity, "summary": fact.title,
            "recommendation": fact.advice, "position": {"filename": fact.file, "line": fact.line}})
    });
    let findings: Vec<Value> = crypto.findings.iter().flatten().cloned().chain(from_inventory).collect();
    for finding in &findings {
        if text(finding, "usageScope") == "test" {
            continue;
        }
        let first = |keys: &[&str]| {
            keys.iter().map(|k| text(finding, k)).find(|t| !t.is_empty()).unwrap_or_default().to_string()
        };
        // golem gives a range, and the others a position.
        let position = match &finding["position"] {
            Value::Null => &finding["range"]["start"],
            position => position,
        };
        let file = text(position, "filename");
        let own = file.strip_prefix(&root).unwrap_or(file);
        let place = Location {
            file: match directory {
                "" => own.to_string(),
                _ if file.is_empty() || Path::new(own).is_absolute() => own.to_string(),
                directory => format!("{directory}/{own}"),
            },
            line: position["line"].as_u64().map(|n| n as u32),
            tag: None,
        };
        let known = evidence.leads(Kind::Crypto).any(|lead| {
            lead.places.iter().any(|p| p.line == place.line && same_file(&p.file, &place.file))
        });
        if known || place.file.is_empty() {
            continue;
        }
        let message = first(&["summary", "message"]);
        evidence.add(Record {
            id: String::new(),
            kind: Kind::Crypto,
            claim: Claim::Lead,
            name: match first(&["asset"]) {
                asset if asset.is_empty() => message.clone(),
                asset => asset,
            },
            message: Some(message),
            advice: Some(first(&["recommendation"])),
            rule: Some(first(&["ruleId", "code", "category"])),
            severity: Some(clean(text(finding, "severity"), 20)),
            places: vec![place],
            facts: BTreeMap::new(),
            producer: producer.clone(),
            from_project: false,
            reference: String::new(),
            links: Vec::new(),
        });
    }
}
