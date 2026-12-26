//! Rendering the parts of a kosi report as text for the model.

use crate::shared::flow_proof::{list, text};
use crate::shared::{ListHeader, field_i64, pattern_match};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

/// `file:line` of an entity. Call-graph nodes and flow nodes of external code have no position.
fn place(entity: &Value) -> String {
    let position = &entity["position"];
    match position["line"].as_i64() {
        Some(line) => format!("{}:{line}", text(&position["filename"])),
        None => match text(&entity["filePath"]) {
            "" => "external".to_string(),
            file => file.to_string(),
        },
    }
}

fn joined(value: &Value) -> String {
    list(value).iter().map(text).collect::<Vec<_>>().join(", ")
}

/// Render the entities whose text contains `pattern`, at most `limit` of them.
fn entities(
    title: &'static str,
    items: &[Value],
    pattern: Option<&str>,
    limit: usize,
    render: impl Fn(&Value) -> String,
) -> String {
    if items.is_empty() {
        return format!("The kosi report has no {}.", title.to_lowercase());
    }
    let matched: Vec<String> =
        items.iter().map(render).filter(|line| pattern_match(line, pattern)).collect();
    let header = ListHeader {
        title,
        total: items.len(),
        matched: matched.len(),
        shown: matched.len().min(limit),
    };
    let mut lines = vec![header.to_string()];
    lines.extend(matched.into_iter().take(limit).map(|line| format!("  {line}")));
    lines.join("\n")
}

pub fn summary(report: &Value) -> String {
    let count = |section: &Value| list(section).len();
    let stats = &report["stats"];
    let (calls, flows) = (&report["callGraph"], &report["dataFlow"]);
    let mut out = format!(
        "Analysis tool: kosi v{}\n\
         Modules: {} | Packages: {} | Files: {} | Imports: {}\n\
         Declarations: {} | Usages (calls): {} | Security signals: {}\n\
         Call graph: {} nodes, {} edges\n\
         Data flow: {} source sites, {} sink sites, {} slices\n\
         API endpoints: {} | Services: {} | Crypto findings: {}",
        report["tool"]["version"].as_str().unwrap_or("?"),
        count(&report["modules"]),
        count(&report["packages"]),
        count(&report["files"]),
        count(&report["imports"]),
        count(&report["declarations"]),
        count(&report["usages"]),
        count(&report["securitySignals"]),
        count(&calls["nodes"]),
        count(&calls["edges"]),
        field_i64(stats, "sourceCount"),
        field_i64(stats, "sinkCount"),
        count(&flows["slices"]),
        count(&report["apiEndpoints"]),
        count(&report["services"]),
        count(&report["crypto"]["findings"]),
    );
    if flows.is_null() {
        out.push_str("\nNote: this report has no data flow. Make one with `kosi analyze --backend resolved`.");
    }
    let gaps = super::proof::gaps(report);
    if let Some(first) = gaps.first() {
        out.push_str(&format!(
            "\nNote: the analysis was incomplete in {} way(s), so a missing flow does not show that \
             code is safe. Query kind=diagnostics for all of them. The first: {first}",
            gaps.len()
        ));
    }
    out
}

pub fn query(report: &Value, kind: &str, pattern: Option<&str>, limit: usize) -> String {
    let named = |title, key: &str, render: fn(&Value) -> String| {
        entities(title, list(&report[key]), pattern, limit, render)
    };
    match kind {
        "modules" => named("Modules", "modules", |m| {
            format!("{} ({}) {}", text(&m["name"]), text(&m["platform"]), text(&m["purl"]))
        }),
        "packages" => named("Packages", "packages", |p| {
            format!("{} ({} files) {}", text(&p["name"]), list(&p["files"]).len(), text(&p["purl"]))
        }),
        "files" => named("Files", "files", |f| {
            format!("{} ({})", text(&f["path"]), text(&f["language"]))
        }),
        "imports" => named("Imports", "imports", |i| {
            let star = if i["star"] == true { ".*" } else { "" };
            format!("{}{star} at {}", text(&i["name"]), place(i))
        }),
        "declarations" => named("Declarations", "declarations", declaration),
        "usages" => named("Usages", "usages", |u| {
            format!("[{}] {} at {}", text(&u["usageKind"]), text(&u["name"]), place(u))
        }),
        "security_signals" => named("Security signals", "securitySignals", |s| {
            let symbol = text(&s["symbol"]);
            format!("{} {symbol} at {}: {}", text(&s["code"]), place(s), text(&s["message"]))
        }),
        "endpoints" | "api_endpoints" => named("API endpoints", "apiEndpoints", |e| {
            let auth = match joined(&e["authentication"]) {
                auth if auth.is_empty() => "no authentication found".to_string(),
                auth => format!("authentication: {auth}"),
            };
            format!(
                "{} {} → {} ({}) at {}, {auth}, slices: [{}]",
                joined(&e["httpMethod"]),
                text(&e["pathTemplate"]),
                text(&e["handlerSymbol"]),
                text(&e["framework"]),
                place(e),
                joined(&e["sliceIds"]),
            )
        }),
        "services" => named("Services", "services", |s| {
            let client = text(&s["clientLibrary"]);
            format!("{} {} through {client} at {}", text(&s["protocol"]), text(&s["name"]), place(s))
        }),
        "urls" => named("URLs", "urls", |u| {
            format!("{} in {} at {}", text(&u["url"]), text(&u["enclosingSymbol"]), place(u))
        }),
        "diagnostics" => named("Diagnostics", "diagnostics", |d| {
            format!("[{}] {}: {}", text(&d["severity"]), text(&d["code"]), text(&d["message"]))
        }),
        "callgraph" => callgraph(report, pattern, limit),
        "dataflow" | "flows" => slices(report, pattern, limit),
        "sources" => categories(report, "source"),
        "sinks" => categories(report, "sink"),
        "crypto" => crypto(report, pattern, limit),
        "detail" => detail(report, pattern.unwrap_or(""), limit),
        _ => format!(
            "Unknown query kind '{kind}'. Valid kinds: {}, detail",
            super::QUERY_KINDS.join(", ")
        ),
    }
}

fn declaration(d: &Value) -> String {
    let name = text(&d["canonicalName"]);
    let mut line = format!("[{} {}] {name}", text(&d["visibility"]), text(&d["kind"]));
    if let Some(signature) = d["signature"].as_str() {
        line.push_str(&format!(" {}", signature.chars().take(120).collect::<String>()));
    }
    line.push_str(&format!(" at {}", place(d)));
    let annotations: Vec<String> = list(&d["annotations"])
        .iter()
        .map(|a| format!("@{}", text(&a["name"])))
        .collect();
    if !annotations.is_empty() {
        line.push_str(&format!(" {}", annotations.join(" ")));
    }
    line
}

/// The canonical names of the call graph's nodes by id.
fn callables(report: &Value) -> HashMap<&str, &str> {
    list(&report["callGraph"]["nodes"])
        .iter()
        .map(|n| (text(&n["id"]), text(&n["canonicalName"])))
        .collect()
}

fn callgraph(report: &Value, pattern: Option<&str>, limit: usize) -> String {
    let graph = &report["callGraph"];
    let names = callables(report);
    let name = |id: &Value| names.get(text(id)).copied().unwrap_or("?");
    let nodes = entities("Call graph nodes", list(&graph["nodes"]), pattern, limit, |n| {
        format!("[{}] {} at {}", text(&n["kind"]), text(&n["canonicalName"]), place(n))
    });
    let edges = entities("Call graph edges", list(&graph["edges"]), pattern, limit, |e| {
        format!(
            "{} → {} ({}, call on line {})",
            name(&e["sourceId"]),
            name(&e["targetId"]),
            text(&e["callType"]),
            field_i64(e, "line")
        )
    });
    // A library that kosi did not resolve is not in the graph, and its calls are still known.
    let calls: Vec<Value> = list(&report["usages"]).iter().filter(|u| u["usageKind"] == "call").cloned().collect();
    let calls = entities("Calls by name", &calls, pattern, limit, |u| format!("{} at {}", text(&u["name"]), place(u)));
    format!("{nodes}\n{edges}\n{calls}")
}

fn severity_rank(slice: &Value) -> u8 {
    match text(&slice["severity"]) {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

fn slices(report: &Value, pattern: Option<&str>, limit: usize) -> String {
    if report["dataFlow"].is_null() {
        return "The kosi report has no data-flow section, so it shows nothing about flows.".into();
    }
    let nodes: HashMap<&str, &Value> =
        list(&report["dataFlow"]["nodes"]).iter().map(|n| (text(&n["id"]), n)).collect();
    let at = |id: &Value| nodes.get(text(id)).map_or("?".to_string(), |n| place(n));
    let mut ranked = list(&report["dataFlow"]["slices"]).to_vec();
    ranked.sort_by_key(severity_rank);
    entities("Data-flow slices", &ranked, pattern, limit, |s| {
        format!(
            "[{}][conf={}] {}\n       id: {} ({} path of {} steps)\n       source: {} ({}) in {} at {}\n       sink:   {} ({}) in {} at {}",
            text(&s["severity"]),
            text(&s["confidence"]),
            text(&s["ruleName"]),
            text(&s["id"]),
            text(&s["pathKind"]),
            field_i64(s, "pathLength"),
            text(&s["sourceName"]),
            text(&s["sourceCategory"]),
            text(&s["sourceFunction"]),
            at(&s["sourceId"]),
            text(&s["sinkName"]),
            text(&s["sinkCategory"]),
            text(&s["sinkFunction"]),
            at(&s["sinkId"]),
        )
    })
}

/// The source or sink categories of the slices. kosi names a category only on a slice.
fn categories(report: &Value, end: &str) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for slice in list(&report["dataFlow"]["slices"]) {
        *counts.entry(text(&slice[format!("{end}Category")])).or_default() += 1;
    }
    if counts.is_empty() {
        return format!("No slice was found, so the report names no {end} category.");
    }
    let mut lines = vec![format!("# {end} categories, with the number of slices")];
    lines.extend(counts.iter().map(|(category, count)| format!("  {category}: {count}")));
    lines.join("\n")
}

fn crypto(report: &Value, pattern: Option<&str>, limit: usize) -> String {
    let crypto = &report["crypto"];
    let part = |title, key: &str, render: fn(&Value) -> String| {
        entities(title, list(&crypto[key]), pattern, limit, render)
    };
    [
        part("Crypto findings", "findings", |f| {
            let asset = text(&f["asset"]);
            let head = format!("[{}] {} {asset}", text(&f["severity"]), text(&f["code"]));
            format!("{head} at {}: {}", place(f), text(&f["message"]))
        }),
        part("Crypto operations", "operations", |o| {
            let function = text(&o["function"]);
            format!("{} {} in {function} at {}", text(&o["kind"]), text(&o["asset"]), place(o))
        }),
        part("Crypto materials", "materials", |m| {
            format!("[{}] {} at {}", text(&m["kind"]), text(&m["name"]), place(m))
        }),
        part("Crypto algorithms", "assets", |a| {
            format!("{} ({})", text(&a["algorithm"]), text(&a["primitive"]))
        }),
        part("Crypto libraries", "libraries", |l| text(l).to_string()),
        part("Crypto protocols", "protocols", |p| text(p).to_string()),
    ]
    .join("\n")
}

/// The declarations whose name contains `name`, with their callers and callees.
fn detail(report: &Value, name: &str, limit: usize) -> String {
    let matches: Vec<&Value> = list(&report["declarations"])
        .iter()
        .filter(|d| !name.is_empty() && pattern_match(text(&d["canonicalName"]), Some(name)))
        .take(limit.min(10))
        .collect();
    if matches.is_empty() {
        return format!("No declaration matching '{name}' found.");
    }
    let names = callables(report);
    let edges = list(&report["callGraph"]["edges"]);
    // `near` is the end of the edge at the declaration, `far` the other one.
    let related = |declared: &str, near: &str, far: &str| {
        let calls = edges.iter().filter(|e| names.get(text(&e[near])) == Some(&declared));
        let others: Vec<&str> =
            calls.filter_map(|e| names.get(text(&e[far])).copied()).take(20).collect();
        if others.is_empty() { "none in the call graph".to_string() } else { others.join(", ") }
    };
    let details = matches.into_iter().map(|d| {
        let declared = text(&d["canonicalName"]);
        format!(
            "{}\n  calls: {}\n  called by: {}",
            declaration(d),
            related(declared, "sourceId", "targetId"),
            related(declared, "targetId", "sourceId")
        )
    });
    details.collect::<Vec<_>>().join("\n")
}
