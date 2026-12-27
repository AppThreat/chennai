//! A result as a graph: what the interfaces draw and what is exported as GraphML.

/// What a node or an edge stands for, in a word such as `method`, `source`, `sink` or `call`.
pub type Kind = String;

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
