//! A CycloneDX 1.6 vulnerability disclosure report.
//!
//! Every vulnerability affects the component of the analyzed project, which the document holds
//! as `metadata.component`. Only asserted findings are listed, as in the SARIF export. A finding
//! is stated `exploitable` only when a reproducer showed it; a proven data flow alone is
//! `in_triage`.

use super::{RootComponent, cwe_number, severity_name};
use crate::agent::finding::Finding;
use crate::agent::markdown::{impact, place, review_words, reproduction_words, visible};
use crate::agent::record::ReproductionState;
use crate::agent::report::{Report, View, select};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

pub fn render(
    report: &Report,
    view: &View,
    root: Option<&RootComponent>,
    timestamp: &str,
) -> Value {
    let selection = select(&report.findings, view, false);
    let component = component(report, root);
    let target = component["bom-ref"].clone();
    let vulnerabilities: Vec<Value> =
        selection.shown.iter().map(|f| vulnerability(f, &target)).collect();

    // The same content gets the same serial number.
    let digest = Sha256::digest(json!([component, vulnerabilities]).to_string().as_bytes());
    let hex: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
    let serial = format!(
        "urn:uuid:{}-{}-8{}-a{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    );

    let property = |name: &str, value: String| json!({"name": name, "value": value});
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {"components": [
                {"type": "application", "name": "chennai", "version": report.tool.version},
            ]},
            "component": component,
            "properties": [
                property("chennai:complete", report.coverage.complete.to_string()),
                property("chennai:belowMinimumSeverity", selection.below_minimum.to_string()),
                property("chennai:notAssertedLeftOut", selection.not_asserted.len().to_string()),
            ],
        },
        "vulnerabilities": vulnerabilities,
    })
}

fn component(report: &Report, root: Option<&RootComponent>) -> Value {
    let fallback = || {
        let path = report.path.as_deref().unwrap_or("");
        let name = path.rsplit(['/', '\\']).find(|part| !part.is_empty());
        RootComponent {
            component_type: "application".into(),
            name: name.unwrap_or("analyzed-project").to_string(),
            ..Default::default()
        }
    };
    let root = root.cloned().unwrap_or_else(fallback);
    const TYPES: [&str; 13] = [
        "application", "framework", "library", "container", "platform", "operating-system",
        "device", "device-driver", "firmware", "file", "machine-learning-model", "data",
        "cryptographic-asset",
    ];
    let component_type = TYPES
        .iter()
        .find(|t| **t == root.component_type)
        .copied()
        .unwrap_or("application");
    let mut component = Map::new();
    component.insert("type".into(), json!(component_type));
    let reference = root
        .bom_ref
        .clone()
        .or_else(|| root.purl.clone())
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "chennai:project".to_string());
    component.insert("bom-ref".into(), json!(reference));
    component.insert("name".into(), json!(root.name));
    for (key, value) in [("group", root.group), ("version", root.version), ("purl", root.purl)] {
        if let Some(value) = value.filter(|v| !v.is_empty()) {
            component.insert(key.into(), json!(value));
        }
    }
    Value::Object(component)
}

fn vulnerability(f: &Finding, target: &Value) -> Value {
    let reproduced = f
        .reproduction
        .as_ref()
        .is_some_and(|r| r.state == ReproductionState::Reproduced);
    let detail = format!(
        "Sink {}, source {}. Proof: {}: {} Review: {}. Reproduction: {}.",
        place(&f.sink.file, f.sink.line),
        place(&f.source.file, f.source.line),
        f.proof.state.words(),
        visible(&f.proof.reason),
        review_words(f),
        reproduction_words(f),
    );
    let mut rating = json!({
        "source": {"name": "chennai"},
        "severity": severity_name(&f.severity),
        "method": "other",
    });
    if let Some(reasons) = f.rating.as_ref().map(|r| &r.reasons).filter(|r| !r.is_empty()) {
        rating["justification"] = json!(visible(&reasons.join(" ")));
    }
    let property = |name: &str, value: String| json!({"name": name, "value": value});
    let mut vulnerability = json!({
        "bom-ref": f.id,
        "id": f.id,
        "source": {"name": "chennai"},
        "ratings": [rating],
        "description": visible(&f.title),
        "detail": detail,
        "analysis": {
            "state": if reproduced { "exploitable" } else { "in_triage" },
            "detail": format!("{} Written by an automated tool.", impact(f.cwe.as_deref())),
        },
        "affects": [{"ref": target}],
        "properties": [
            property("chennai:fingerprint", f.fingerprint.clone()),
            property("chennai:confidence", format!("{:?}", f.confidence)),
            property("chennai:proofState", f.proof.state.words().to_string()),
            property("chennai:sink", location_text(&f.sink.file, f.sink.line)),
            property("chennai:source", location_text(&f.source.file, f.source.line)),
        ],
    });
    if let Some(number) = f.cwe.as_deref().and_then(cwe_number) {
        vulnerability["cwes"] = json!([number]);
    }
    if let Some(remediation) = &f.remediation {
        vulnerability["recommendation"] = json!(visible(remediation));
    }
    vulnerability
}

fn location_text(file: &str, line: Option<u32>) -> String {
    match line {
        Some(line) => format!("{}:{line}", visible(file)),
        None => visible(file),
    }
}
