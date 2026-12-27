//! Serde structs mirroring the engine's NDJSON protocol responses.

use serde::{Deserialize, Serialize};

/// A clickable starter question shown in the empty Output panel.
#[derive(Debug, Clone)]
pub struct StarterQuestion {
    /// Short display label (shown to the user).
    pub label: String,
    /// Full command text sent to the agent/REPL when clicked.
    pub command: String,
}

/// A single row of the atom summary table.
#[derive(Debug, Clone, Deserialize)]
pub struct SummaryRow {
    pub label: String,
    pub count: i64,
}

/// Payload of a `summary` response.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct Summary {
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub rows: Vec<SummaryRow>,
}

/// Payload of an `open` response. Fields are validated on deserialization even though the TUI
/// currently surfaces the atom metadata through the subsequent `summary` response.
#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize, Default)]
pub struct OpenInfo {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub language: String,
}

/// A single styled cell of a query result. `k` (kind) drives column styling in the TUI.
#[derive(Debug, Clone, Deserialize)]
pub struct Cell {
    pub v: String,
    #[serde(default)]
    pub k: String,
}

/// A single step in a data flow, as emitted by the engine's `flows` command. `kind` is one of
/// `source` / `propagation` / `check` / `external` / `sink` and drives icon + colour. `check` marks a
/// step in a condition or a call that stands between the value and the sink; older data names it
/// `sanitizer`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FlowStep {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub label: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub line: i64,
    /// The tainted/tracked symbol, highlighted in the detail view.
    #[serde(default)]
    pub symbol: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl FlowStep {
    /// Whether the step is in a check, which may or may not be enough.
    pub fn is_check(&self) -> bool {
        matches!(self.kind.as_str(), "check" | "sanitizer")
    }
}

/// A single data flow: an ordered list of steps from a source to a sink.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Flow {
    #[serde(default)]
    #[allow(dead_code)]
    pub id: i64,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub sink: String,
    #[serde(default, rename = "sourceTags")]
    pub source_tags: Vec<String>,
    #[serde(default, rename = "sinkTags")]
    pub sink_tags: Vec<String>,
    /// A condition on the way says something of the value, which does not mean that it is enough.
    #[serde(default)]
    pub mitigated: bool,
    /// The conditions and the changes by the project's own code on the way.
    #[serde(default)]
    pub checks: i64,
    /// Any step carries a package-url tag (flow attributable to a known dependency).
    #[serde(default, rename = "hasPurl")]
    pub has_purl: bool,
    #[serde(default)]
    pub length: i64,
    /// Set when this flow is a sub-path of a longer flow (the id of that flow).
    #[serde(default, rename = "subFlowOf")]
    pub sub_flow_of: Option<i64>,
    #[serde(default)]
    pub steps: Vec<FlowStep>,
}

impl Flow {
    /// Whether a check or a change by the project's own code is on the way, to be read.
    pub fn has_check(&self) -> bool {
        self.mitigated || self.checks > 0 || self.steps.iter().any(FlowStep::is_check)
    }
}

/// Payload of a `flows` response: a set of data flows.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct FlowSet {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub total: i64,
    #[serde(default)]
    #[allow(dead_code)]
    pub shown: i64,
    #[serde(default)]
    #[allow(dead_code)]
    pub offset: i64,
    /// Window size requested for this page (0 when not reported by the engine).
    #[serde(default)]
    #[allow(dead_code)]
    pub limit: i64,
    /// True when path enumeration stopped at the `take` budget, so `total` is a lower bound and
    /// more flows likely exist. The UI surfaces this so users know to widen `take`.
    #[serde(default)]
    pub capped: bool,
    /// Offset to pass back to fetch the next page, or `None` when this is the last page.
    #[serde(default, rename = "nextOffset")]
    #[allow(dead_code)]
    pub next_offset: Option<i64>,
    #[serde(default)]
    pub flows: Vec<Flow>,
}

/// Payload of a `complete` response: REPL autocomplete candidates.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct Completions {
    #[serde(default)]
    pub completions: Vec<String>,
}

/// A single property shown in the node detail panel.
#[derive(Debug, Clone, Deserialize)]
pub struct Prop {
    pub label: String,
    pub value: String,
}

/// A node in the call tree returned by the engine for a method detail.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct CallTreeNode {
    #[serde(default)]
    pub label: String,
    /// 1-based depth from the root method (root itself is depth 0, not included).
    #[serde(default)]
    pub depth: usize,
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub line: String,
}

/// Payload of a `detail` response: properties + child table/calltree + optional source code.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct NodeDetail {
    #[serde(default)]
    pub props: Vec<Prop>,
    #[serde(default, rename = "childTitle")]
    pub child_title: String,
    #[serde(default, rename = "childColumns")]
    pub child_columns: Vec<String>,
    #[serde(default, rename = "childRows")]
    pub child_rows: Vec<Vec<Cell>>,
    /// Callee call-graph tree (flat list with depth), present only for method details.
    #[serde(default, rename = "callTree")]
    pub call_tree: Vec<CallTreeNode>,
    #[serde(default)]
    pub code: Option<String>,
}

/// Payload of a `query` response: a generic, paged table.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct ResultTable {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub columns: Vec<String>,
    #[serde(default)]
    pub rows: Vec<Vec<Cell>>,
    #[serde(default)]
    pub total: i64,
    /// Window offset reported by the engine; retained for future incremental paging.
    #[serde(default)]
    #[allow(dead_code)]
    pub offset: i64,
}

#[cfg(test)]
mod check_tests {
    use super::*;

    #[test]
    fn a_check_is_recognised_in_new_and_in_saved_data() {
        let flow = |json: serde_json::Value| serde_json::from_value::<Flow>(json).unwrap();
        assert!(flow(serde_json::json!({"checks": 1})).has_check());
        assert!(flow(serde_json::json!({"mitigated": true})).has_check());
        assert!(flow(serde_json::json!({"steps": [{"kind": "sanitizer"}]})).has_check());
        assert!(flow(serde_json::json!({"steps": [{"kind": "check"}]})).has_check());
        assert!(!flow(serde_json::json!({"steps": [{"kind": "sink"}]})).has_check());
    }
}
