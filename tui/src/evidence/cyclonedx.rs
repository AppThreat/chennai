//! Records from a CycloneDX document: SBOM, CBOM, SaaSBOM, AI-BOM, OBOM, HBOM or VDR.

use super::results::is_settled;
use super::{add_fact, clean, Claim, Evidence, Kind, Record};
use crate::agent::finding::Location;
use serde_json::Value;
use std::collections::BTreeMap;

const HOST_PREFIXES: [&str; 6] =
    ["cdx:osquery:", "cdx:hbom:", "cdx:gtfobins:", "cdx:lolbas:", "cdx:container:", "cdx:hostview:"];
const AI_PREFIXES: [&str; 4] = ["cdx:ai:", "cdx:mcp:", "cdx:agent:", "cdx:skill:"];

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map(Vec::as_slice).unwrap_or_default()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn properties(value: &Value) -> impl Iterator<Item = (&str, &str)> {
    list(value, "properties").iter().map(|p| (text(p, "name"), text(p, "value")))
}

pub fn read(evidence: &mut Evidence, bom: &Value, from_project: bool) -> bool {
    let tools = &bom["metadata"]["tools"];
    let tool = tools["components"].as_array().or(tools.as_array()).and_then(|t| t.first());
    let producer = match tool {
        Some(t) => clean(&format!("{} {}", text(t, "name"), text(t, "version")), 80),
        None => "a BOM without a named tool".to_string(),
    };

    let mut components: Vec<&Value> = Vec::new();
    let mut open: Vec<&Value> = vec![&bom["metadata"]["component"]];
    open.extend(list(bom, "components"));
    while let Some(component) = open.pop() {
        open.extend(list(component, "components"));
        if component.is_object() {
            components.push(component);
        }
    }
    let all_properties = || {
        components.iter().copied().chain(std::iter::once(&bom["metadata"])).flat_map(properties)
    };

    if !components.is_empty() {
        evidence.looked_for(Kind::Package, &producer);
    }
    // cdxgen records what its cryptography pass covered even when it found nothing.
    if all_properties().any(|(n, _)| n.starts_with("cdx:crypto:")) {
        evidence.looked_for(Kind::Crypto, &producer);
    }
    let references = components.iter().map(|c| text(c, "bom-ref")).filter(|r| !r.is_empty());
    evidence.components.extend(references.map(String::from));
    for component in &components {
        let packages = text(component, "type") != "file";
        let Some(record) = component_record(component, &producer, from_project) else {
            continue;
        };
        evidence.looked_for(record.kind, &producer);
        // Plain packages stay with `bom_query`.
        if record.kind != Kind::Package || !packages {
            evidence.add(record);
        }
    }
    let mut services: Vec<&Value> = list(bom, "services").iter().collect();
    while let Some(service) = services.pop() {
        services.extend(list(service, "services"));
        evidence.looked_for(Kind::Service, &producer);
        evidence.add(service_record(service, &producer, from_project));
    }
    let advisories = list(bom, "vulnerabilities").iter();
    for advisory in advisories.filter(|a| !is_settled(text(&a["analysis"], "state"), from_project)) {
        evidence.add(advisory_record(advisory, &producer, from_project));
    }
    !components.is_empty() || !evidence.assessed.is_empty()
}

fn component_record(component: &Value, producer: &str, from_project: bool) -> Option<Record> {
    let kind_of = text(component, "type");
    let named = |prefixes: &[&str]| {
        properties(component).any(|(n, _)| prefixes.iter().any(|p| n.starts_with(p)))
    };
    let kind = if kind_of == "cryptographic-asset" {
        Kind::Crypto
    } else if named(&HOST_PREFIXES) {
        Kind::Host
    } else if kind_of == "machine-learning-model" || named(&AI_PREFIXES) {
        Kind::Ai
    } else {
        return None;
    };

    let mut facts = BTreeMap::new();
    for (name, value) in properties(component) {
        let name = name.strip_prefix("cdx:").unwrap_or(name);
        if !name.starts_with("internal:") && !name.starts_with("crypto:sourceLocation") {
            add_fact(&mut facts, name, value);
        }
    }
    let crypto = &component["cryptoProperties"];
    let mut links = Vec::new();
    if kind == Kind::Crypto {
        add_fact(&mut facts, "asset", text(crypto, "assetType"));
        let algorithm = &crypto["algorithmProperties"];
        for key in ["primitive", "mode", "padding", "parameterSetIdentifier", "curve"] {
            add_fact(&mut facts, key, text(algorithm, key));
        }
        let certificate = &crypto["certificateProperties"];
        for key in ["subjectName", "notValidAfter"] {
            add_fact(&mut facts, key, text(certificate, key));
        }
        add_fact(&mut facts, "protocol", text(&crypto["protocolProperties"], "type"));
        add_fact(&mut facts, "protocolVersion", text(&crypto["protocolProperties"], "version"));
        // CycloneDX has one object here, and older files a list of them.
        let material = &crypto["relatedCryptoMaterialProperties"];
        let material = material.as_array().and_then(|m| m.first()).unwrap_or(material);
        add_fact(&mut facts, "material", text(material, "type"));
        links = refs(crypto);
    }
    Some(Record {
        id: String::new(),
        kind,
        claim: Claim::Inventory,
        name: full_name(component),
        message: None,
        advice: None,
        rule: None,
        severity: None,
        places: places(component),
        facts,
        producer: producer.to_string(),
        from_project,
        reference: text(component, "bom-ref").to_string(),
        links,
    })
}

fn service_record(service: &Value, producer: &str, from_project: bool) -> Record {
    let mut facts = BTreeMap::new();
    if let Some(authenticated) = service["authenticated"].as_bool() {
        add_fact(&mut facts, "authenticated", &authenticated.to_string());
    }
    let endpoints: Vec<&str> =
        list(service, "endpoints").iter().filter_map(Value::as_str).take(8).collect();
    add_fact(&mut facts, "endpoints", &endpoints.join(", "));
    for (name, value) in properties(service) {
        if !name.starts_with("internal:") {
            add_fact(&mut facts, name.strip_prefix("cdx:").unwrap_or(name), value);
        }
    }
    Record {
        id: String::new(),
        kind: Kind::Service,
        claim: Claim::Inventory,
        name: full_name(service),
        message: None,
        advice: None,
        rule: None,
        severity: None,
        places: places(service),
        facts,
        producer: producer.to_string(),
        from_project,
        reference: text(service, "bom-ref").to_string(),
        links: Vec::new(),
    }
}

fn advisory_record(advisory: &Value, producer: &str, from_project: bool) -> Record {
    let mut facts = BTreeMap::new();
    let mut transition = false;
    let mut crypto = false;
    for (name, value) in properties(advisory) {
        transition |= name == "depscan:crypto:kind" && value == "migration";
        crypto |= name.starts_with("depscan:crypto:");
        let short = name.rsplit(':').next().unwrap_or(name);
        add_fact(&mut facts, short, value);
    }
    let affected: Vec<&str> = list(advisory, "affects").iter().map(|a| text(a, "ref")).collect();
    add_fact(&mut facts, "analysis", text(&advisory["analysis"], "state"));
    Record {
        id: String::new(),
        kind: if crypto { Kind::Crypto } else { Kind::Package },
        claim: if transition { Claim::Transition } else { Claim::Lead },
        name: affected.first().copied().unwrap_or_default().to_string(),
        message: Some(text(advisory, "description").to_string()),
        advice: Some(text(advisory, "recommendation").to_string()),
        rule: Some(text(advisory, "id").to_string()),
        severity: list(advisory, "ratings").first().map(|r| clean(text(r, "severity"), 20)),
        places: Vec::new(),
        facts,
        producer: producer.to_string(),
        from_project,
        reference: affected.first().copied().unwrap_or_default().to_string(),
        links: affected.iter().map(|s| s.to_string()).collect(),
    }
}

fn full_name(value: &Value) -> String {
    let (group, name, version) = (text(value, "group"), text(value, "name"), text(value, "version"));
    let mut out = if group.is_empty() { name.to_string() } else { format!("{group}/{name}") };
    if !version.is_empty() && version != "observed" {
        out.push_str(&format!("@{version}"));
    }
    out
}

/// Every `...Ref` and `ref` value below the cryptographic properties.
fn refs(value: &Value) -> Vec<String> {
    let mut found = Vec::new();
    let mut open = vec![value];
    while let Some(value) = open.pop() {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    match value {
                        Value::String(s) if key == "ref" || key.ends_with("Ref") => found.push(s.clone()),
                        _ => open.push(value),
                    }
                }
            }
            Value::Array(items) => open.extend(items),
            _ => {}
        }
    }
    found
}

fn places(component: &Value) -> Vec<Location> {
    let mut out: Vec<Location> = Vec::new();
    for occurrence in list(&component["evidence"], "occurrences") {
        let mut place = parse_place(text(occurrence, "location"));
        if let (Some(p), Some(line)) = (&mut place, occurrence["line"].as_u64()) {
            p.line = u32::try_from(line).ok().filter(|l| *l > 0);
        }
        out.extend(place);
    }
    for (name, value) in properties(component) {
        if matches!(name, "cdx:crypto:sourceLocation" | "internal:SrcFile" | "SrcFile") {
            out.extend(parse_place(value));
        }
    }
    // A place with a line says more than the same file without one.
    let with_line: Vec<String> =
        out.iter().filter(|p| p.line.is_some()).map(|p| p.file.clone()).collect();
    out.retain(|p| p.line.is_some() || !with_line.contains(&p.file));
    let mut seen = Vec::new();
    out.retain(|p| {
        let new = !seen.contains(&(p.file.clone(), p.line));
        seen.push((p.file.clone(), p.line));
        new
    });
    out
}

/// `file`, `file:line`, `file:line:column` or `file#Lline`.
pub(super) fn parse_place(text: &str) -> Option<Location> {
    let text = clean(text, 400);
    let (file, line) = if let Some((file, line)) = text.rsplit_once("#L") {
        (file.to_string(), line.parse().ok())
    } else {
        let mut parts: Vec<&str> = text.split(':').collect();
        let mut numbers = Vec::new();
        while parts.len() > 1 && numbers.len() < 2 {
            let Some(n) = parts.last().and_then(|p| p.parse::<u32>().ok()) else { break };
            numbers.push(n);
            parts.pop();
        }
        (parts.join(":"), numbers.last().copied())
    };
    (!file.is_empty()).then(|| Location { file, line: line.filter(|l| *l > 0), tag: None })
}
