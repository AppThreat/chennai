//! A graph as GraphML, which Gephi, yEd and networkx read. yEd gives a node without a place and
//! a text neither, so the file also has the drawing of each node and edge in the words of yEd.

use super::Meta;
use crate::graph::{Graph, Node};
use crate::layout::{self, Input};
use std::collections::{BTreeSet, HashMap};

/// The size of a node in the drawing, and the characters of a line of its text.
const NODE: [f32; 2] = [250.0, 44.0];
const LINE: usize = 36;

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

fn shortened(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= LINE {
        return line;
    }
    line.chars().take(LINE - 1).chain(['\u{2026}']).collect()
}

/// The node at `at` as yEd draws it, with its label, its kind and its place in the code.
fn drawn(node: &Node, [x, y]: [f32; 2]) -> String {
    let (shape, fill, border) = match node.kind.as_str() {
        "source" => ("ellipse", "#DCE9FB", "#2563C9"),
        "sink" => ("rectangle", "#FBE0E0", "#C62F2F"),
        "sanitizer" => ("roundrectangle", "#DDF3E1", "#2B8A3E"),
        _ => ("roundrectangle", "#F4F4F5", "#8A8A93"),
    };
    let file = node.file.rsplit(['/', '\\']).next().unwrap_or_default();
    let place = if node.line > 0 { format!("{file}:{}", node.line) } else { file.to_string() };
    let below = [node.kind.as_str(), &place].into_iter().filter(|t| !t.is_empty()).collect::<Vec<_>>().join("  ");
    let text = format!("{}\n{}", shortened(&node.label), shortened(&below));
    let [width, height] = NODE;
    format!(
        "      <data key=\"drawn_node\"><y:ShapeNode><y:Geometry x=\"{x:.1}\" y=\"{y:.1}\" width=\"{width}\" height=\"{height}\"/>\
         <y:Fill color=\"{fill}\"/><y:BorderStyle color=\"{border}\" type=\"line\" width=\"1.0\"/>\
         <y:NodeLabel fontSize=\"11\" textColor=\"#1B1B1F\">{}</y:NodeLabel><y:Shape type=\"{shape}\"/></y:ShapeNode></data>\n",
        escape(text.trim_end())
    )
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
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\" \
         xmlns:y=\"http://www.yworks.com/xml/graphml\">\n",
    );
    for name in ["title", "project", "query", "exported", "chennai"] {
        out.push_str(&key(&format!("g_{name}"), "graph", name, "string"));
    }
    let aside = meta.aside.words();
    if aside.is_some() {
        out.push_str(&key("g_aside", "graph", "set_aside", "string"));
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
    for on in ["node", "edge"] {
        out.push_str(&format!("  <key id=\"drawn_{on}\" for=\"{on}\" yfiles.type=\"{on}graphics\"/>\n"));
    }
    out.push_str("  <graph id=\"G\" edgedefault=\"directed\">\n");
    data(&mut out, "    ", "g_title", &graph.title);
    data(&mut out, "    ", "g_project", &meta.project);
    data(&mut out, "    ", "g_query", &crate::agent::redact::redact_secrets(&meta.query));
    data(&mut out, "    ", "g_exported", &meta.time.to_rfc3339());
    data(&mut out, "    ", "g_chennai", env!("CARGO_PKG_VERSION"));
    if let Some(words) = &aside {
        data(&mut out, "    ", "g_aside", words);
    }
    data(&mut out, "    ", "g_cut", if graph.cut { "true" } else { "false" });

    // The ids of a result can be any text, so the file has ids of its own.
    let mut ids: HashMap<&str, usize> = HashMap::new();
    let mut nodes: Vec<&Node> = Vec::new();
    for node in &graph.nodes {
        ids.entry(&node.id).or_insert_with(|| {
            nodes.push(node);
            nodes.len() - 1
        });
    }
    let (ends, kinds): (Vec<(usize, usize)>, Vec<&str>) = graph
        .edges
        .iter()
        .filter_map(|e| Some(((*ids.get(e.from.as_str())?, *ids.get(e.to.as_str())?), e.kind.as_str())))
        .unzip();
    let places =
        layout::packed(&Input { nodes: nodes.len(), edges: &ends, node: NODE, gap: [30.0, 50.0], aspect: 1.5 });
    for (at, node) in nodes.into_iter().enumerate() {
        out.push_str(&format!("    <node id=\"n{at}\">\n"));
        // Before the label, because networkx takes the last text that it finds as the label.
        out.push_str(&drawn(node, places.at[at]));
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
    for (i, ((from, to), kind)) in ends.into_iter().zip(kinds).enumerate() {
        out.push_str(&format!("    <edge id=\"e{i}\" source=\"n{from}\" target=\"n{to}\">\n"));
        let bends: String =
            places.bends[i].iter().map(|[x, y]| format!("<y:Point x=\"{x:.1}\" y=\"{y:.1}\"/>")).collect();
        out.push_str(&format!(
            "      <data key=\"drawn_edge\"><y:PolyLineEdge><y:Path sx=\"0.0\" sy=\"0.0\" tx=\"0.0\" ty=\"0.0\">{bends}</y:Path>\
             <y:LineStyle color=\"#70707A\" type=\"line\" width=\"1.0\"/><y:Arrows source=\"none\" target=\"standard\"/>\
             </y:PolyLineEdge></data>\n"
        ));
        data(&mut out, "      ", "edge_kind", kind);
        out.push_str("    </edge>\n");
    }
    out.push_str("  </graph>\n</graphml>\n");
    out
}
