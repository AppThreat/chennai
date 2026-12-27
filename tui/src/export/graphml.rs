//! A graph as GraphML, which Gephi, yEd and networkx read.

use super::Meta;
use crate::graph::Graph;
use std::collections::{BTreeSet, HashMap};

/// The names of the properties of a node that have a key of their own.
const OWN: [&str; 4] = ["label", "kind", "file", "line"];

/// Whether XML 1.0 can hold the character, also as a reference.
fn allowed(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..)
}

/// `text` as the content of an element. A character that XML forbids becomes U+FFFD.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            // A reader turns a plain return into a new line.
            '\r' => out.push_str("&#13;"),
            c if allowed(c) => out.push(c),
            _ => out.push('\u{fffd}'),
        }
    }
    out
}

fn key(id: &str, on: &str, name: &str, kind: &str) -> String {
    format!("  <key id=\"{id}\" for=\"{on}\" attr.name=\"{}\" attr.type=\"{kind}\"/>\n", escape(name))
}

fn data(out: &mut String, indent: &str, key: &str, value: &str) {
    if !value.is_empty() {
        out.push_str(&format!("{indent}<data key=\"{key}\">{}</data>\n", escape(value)));
    }
}

pub(super) fn graphml(graph: &Graph, meta: &Meta) -> String {
    // The source line of a node has the key `code`, whether the graph has any or not.
    let more: BTreeSet<&str> = graph
        .nodes
        .iter()
        .flat_map(|n| n.more.iter().map(|(name, _)| name.as_str()))
        .filter(|name| !OWN.contains(name) && *name != "code")
        .collect();
    let mut keys: HashMap<&str, String> = [("code", "code".to_string())].into_iter().collect();
    keys.extend(more.iter().enumerate().map(|(i, name)| (*name, format!("p{i}"))));

    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n",
    );
    for name in ["title", "project", "query", "exported", "chennai"] {
        out.push_str(&key(&format!("g_{name}"), "graph", name, "string"));
    }
    out.push_str(&key("g_cut", "graph", "cut", "boolean"));
    out.push_str(&key("label", "node", "label", "string"));
    out.push_str(&key("kind", "node", "kind", "string"));
    out.push_str(&key("file", "node", "file", "string"));
    out.push_str(&key("line", "node", "line", "int"));
    out.push_str(&key("code", "node", "code", "string"));
    for name in &more {
        out.push_str(&key(&keys[name], "node", name, "string"));
    }
    out.push_str(&key("edge_kind", "edge", "kind", "string"));
    out.push_str("  <graph id=\"G\" edgedefault=\"directed\">\n");
    data(&mut out, "    ", "g_title", &graph.title);
    data(&mut out, "    ", "g_project", &meta.project);
    data(&mut out, "    ", "g_query", &crate::agent::redact::redact_secrets(&meta.query));
    data(&mut out, "    ", "g_exported", &meta.time.to_rfc3339());
    data(&mut out, "    ", "g_chennai", env!("CARGO_PKG_VERSION"));
    data(&mut out, "    ", "g_cut", if graph.cut { "true" } else { "false" });

    // The ids of a result can be any text, so the file has ids of its own.
    let mut ids: HashMap<&str, usize> = HashMap::new();
    for node in &graph.nodes {
        let at = ids.len();
        if ids.contains_key(node.id.as_str()) {
            continue;
        }
        ids.insert(&node.id, at);
        out.push_str(&format!("    <node id=\"n{at}\">\n"));
        data(&mut out, "      ", "label", &node.label);
        data(&mut out, "      ", "kind", &node.kind);
        data(&mut out, "      ", "file", &node.file);
        if node.line > 0 {
            data(&mut out, "      ", "line", &node.line.to_string());
        }
        for (name, value) in &node.more {
            if let Some(key) = keys.get(name.as_str()) {
                data(&mut out, "      ", key, value);
            }
        }
        out.push_str("    </node>\n");
    }
    let edges = graph.edges.iter().filter_map(|e| Some((ids.get(e.from.as_str())?, ids.get(e.to.as_str())?, &e.kind)));
    for (i, (from, to, kind)) in edges.enumerate() {
        out.push_str(&format!("    <edge id=\"e{i}\" source=\"n{from}\" target=\"n{to}\">\n"));
        data(&mut out, "      ", "edge_kind", kind);
        out.push_str("    </edge>\n");
    }
    out.push_str("  </graph>\n</graphml>\n");
    out
}
