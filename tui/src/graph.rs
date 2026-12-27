//! A result as a graph: what the interfaces draw and what is exported as GraphML.

/// What a node or an edge stands for, in a word such as `method`, `source`, `sink` or `call`.
pub type Kind = String;

use crate::model::{CallTreeNode, FlowSet, ResultTable};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Node {
    /// Unique in its graph and the same each time the same result is made into one.
    pub id: String,
    pub label: String,
    pub kind: Kind,
    pub file: String,
    /// 0 where it is not known.
    pub line: u32,
    /// Further properties, as names and values.
    pub more: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Edge {
    /// The ids of the nodes.
    pub from: String,
    pub to: String,
    pub kind: Kind,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Graph {
    pub title: String,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    /// Whether nodes or edges were left out because of a limit.
    pub cut: bool,
}

/// The kinds of the places of flows, the most telling last. A place that is several of them in
/// different flows has the most telling one.
const STEP_KINDS: [&str; 4] = ["external", "source", "check", "sink"];

/// Older data names the step of a check `sanitizer`.
fn named_now(kind: &str) -> &str {
    if kind == "sanitizer" { "check" } else { kind }
}

/// A graph that nodes and edges are added to once each.
#[derive(Default)]
struct Builder {
    graph: Graph,
    nodes: HashMap<String, usize>,
    edges: HashSet<(String, String, Kind)>,
}

impl Builder {
    fn new(title: &str) -> Self {
        Builder { graph: Graph { title: title.into(), ..Default::default() }, ..Default::default() }
    }

    /// The node `id`, which is made by `node` when it is new.
    fn node(&mut self, id: &str, node: impl FnOnce() -> Node) -> &mut Node {
        let at = *self.nodes.entry(id.to_string()).or_insert_with(|| {
            self.graph.nodes.push(Node { id: id.into(), ..node() });
            self.graph.nodes.len() - 1
        });
        &mut self.graph.nodes[at]
    }

    fn named(&mut self, name: &str, kind: &str, file: &str) {
        let node = self.node(name, || Node { label: name.into(), kind: kind.into(), ..Default::default() });
        if node.file.is_empty() {
            node.file = file.into();
        }
    }

    fn edge(&mut self, from: &str, to: &str, kind: &str) {
        if self.edges.insert((from.into(), to.into(), kind.into())) {
            self.graph.edges.push(Edge { from: from.into(), to: to.into(), kind: kind.into() });
        }
    }
}

impl Graph {
    /// The steps of the flows as nodes, equal places joined, and each step's way to the next.
    pub fn of_flows(flows: &FlowSet) -> Graph {
        let mut builder = Builder::new(&flows.title);
        let mut places: HashMap<(&str, i64, &str), String> = HashMap::new();
        let rank = |kind: &str| STEP_KINDS.iter().position(|k| *k == kind).map_or(0, |at| at + 1);
        for flow in &flows.flows {
            let mut before: Option<String> = None;
            for step in &flow.steps {
                let file = if step.file.is_empty() { &step.method } else { &step.file };
                let next = places.len() + 1;
                let kind = named_now(&step.kind);
                let id = places.entry((file, step.line, &step.code)).or_insert_with(|| format!("p{next}")).clone();
                let node = builder.node(&id, || Node {
                    label: step.code.clone(),
                    kind: kind.to_string(),
                    file: step.file.clone(),
                    line: u32::try_from(step.line).unwrap_or(0),
                    more: [("code", &step.code), ("method", &step.method)]
                        .iter()
                        .filter(|(_, v)| !v.is_empty())
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                    ..Default::default()
                });
                if rank(kind) > rank(&node.kind) {
                    node.kind = kind.to_string();
                }
                if let Some(before) = before.replace(id.clone()).filter(|b| *b != id) {
                    builder.edge(&before, &id, "flow");
                }
            }
        }
        builder.graph.cut = flows.capped || flows.total > flows.flows.len() as i64;
        builder.graph
    }

    /// The relations that the rows of a table say, or nothing for a table that says none: who calls
    /// what, what dominates what, and the chain of a shortest path.
    pub fn of_table(table: &ResultTable) -> Option<Graph> {
        let column = |name: &str| table.columns.iter().position(|c| c == name);
        let mut builder = Builder::new(&table.title);
        fn value(row: &[crate::model::Cell], at: usize) -> &str {
            row.get(at).map_or("", |c| c.v.as_str())
        }
        let file = column("File");
        let of_file = |row| file.map_or("", |at| value(row, at));
        if let (Some(from), Some(to)) = (column("Caller"), column("Calls")) {
            for row in &table.rows {
                builder.named(value(row, from), "method", of_file(row));
                builder.named(value(row, to), "method", "");
                builder.edge(value(row, from), value(row, to), "call");
            }
        } else if let (Some(to), Some(from)) = (column("In"), column("Name")) {
            for row in &table.rows {
                builder.named(value(row, to), "method", of_file(row));
                builder.named(value(row, from), "call", "");
                builder.edge(value(row, to), value(row, from), "call");
            }
        } else if let (Some(of), Some(by)) = (column("Full Name"), column("Immediate Dominator")) {
            // A dominator is a method of the graph, or words that say that there is none.
            for row in &table.rows {
                builder.named(value(row, of), "method", of_file(row));
                let dominator = value(row, by);
                if !dominator.starts_with("no single function") {
                    builder.named(dominator, "method", "");
                    builder.edge(dominator, value(row, of), "dominates");
                }
            }
        } else if let (Some(target), Some(_), Some(name)) = (column("Target"), column("Dominator"), column("Full Name")) {
            // The rows of a target are the functions that every chain to it passes, in order.
            let rows: Vec<_> = table.rows.iter().filter(|r| !value(r, name).is_empty()).collect();
            for chain in rows.chunk_by(|a, b| value(a, target) == value(b, target)) {
                let mut before: Option<&str> = None;
                for row in chain {
                    builder.named(value(row, name), "method", of_file(row));
                    if let Some(before) = before.replace(value(row, name)) {
                        builder.edge(before, value(row, name), "dominates");
                    }
                }
                let of = value(chain[0], target);
                builder.named(of, "method", "");
                if let Some(last) = before.filter(|last| *last != of) {
                    builder.edge(last, of, "dominates");
                }
            }
        } else {
            let name = column("Full Name").filter(|_| table.title.starts_with("Shortest Path"))?;
            let mut before: Option<&str> = None;
            for row in &table.rows {
                builder.named(value(row, name), "method", of_file(row));
                if let Some(before) = before.replace(value(row, name)) {
                    builder.edge(before, value(row, name), "call");
                }
            }
        }
        builder.graph.cut = table.total > table.rows.len() as i64;
        (!builder.graph.edges.is_empty()).then_some(builder.graph)
    }

    /// The callees of a method, as its details list them: each below the one before it that is less
    /// deep.
    pub fn of_call_tree(title: &str, tree: &[CallTreeNode]) -> Graph {
        let mut builder = Builder::new(title);
        let mut path: Vec<&str> = Vec::new();
        for node in tree {
            let line = node.line.parse().unwrap_or(0);
            builder.node(&node.label, || Node {
                label: node.label.clone(),
                kind: "method".into(),
                file: node.file.clone(),
                line,
                ..Default::default()
            });
            path.truncate(node.depth);
            if let Some(parent) = path.last() {
                builder.edge(parent, &node.label, "call");
            }
            path.push(&node.label);
        }
        builder.graph
    }

    /// The engine's answer to `graph`: the nodes of a result and the edges among them.
    pub fn of_engine(title: &str, answer: &Value) -> Result<Graph, String> {
        let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
        let list = |name: &str| answer[name].as_array().ok_or_else(|| format!("the engine's graph has no {name}"));
        let nodes = list("nodes")?.iter().map(|n| Node {
            id: text(&n["id"]),
            label: text(&n["label"]),
            kind: named_now(&text(&n["kind"])).to_string(),
            file: text(&n["file"]),
            line: n["line"].as_u64().and_then(|l| u32::try_from(l).ok()).unwrap_or(0),
            more: n["more"].as_object().into_iter().flatten().map(|(k, v)| (k.clone(), text(v))).collect(),
        });
        let edges = list("edges")?.iter().map(|e| Edge { from: text(&e["from"]), to: text(&e["to"]), kind: text(&e["kind"]) });
        Ok(Graph { title: title.into(), nodes: nodes.collect(), edges: edges.collect(), cut: answer["cut"] == true })
    }
}
