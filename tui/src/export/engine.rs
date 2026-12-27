//! What an export asks the engine for: the whole result of an expression, the graph of a result,
//! and again what one of the agent's tools that was typed at the command line was asked.

use crate::graph::Graph;
use crate::model::{FlowSet, ResultTable};
use serde_json::{Value, json};

/// Sends a command with its arguments to the engine and gives its answer, or why there is none.
pub type Ask<'a> = dyn FnMut(&str, Value) -> Result<Value, String> + 'a;

/// The most nodes of a graph.
const MOST_NODES: u64 = 5000;

/// An engine from before the export does not know its requests.
fn asked(ask: &mut Ask, cmd: &str, args: Value) -> Result<Value, String> {
    ask(cmd, args).map_err(|why| {
        if why.contains("unknown command") {
            "this chennai-engine is older than the window and cannot give the whole result or its graph. \
             Update the engine, or export Markdown or CSV."
                .into()
        } else {
            why
        }
    })
}

/// The whole result of `expr`, or nothing when the engine no longer has it. With `rerun` the
/// expression is evaluated again then.
pub fn whole_result(ask: &mut Ask, expr: &str, rerun: bool) -> Result<Option<Value>, String> {
    let answer = asked(ask, "raw", json!({"expr": expr, "rerun": rerun}))?;
    Ok((answer["kept"] != false).then(|| answer["result"].clone()))
}

/// The graph of the nodes that `expr` yields, or nothing when the engine no longer has the result.
pub fn graph_of_result(ask: &mut Ask, title: &str, expr: &str, rerun: bool) -> Result<Option<Graph>, String> {
    let answer = asked(ask, "graph", json!({"expr": expr, "rerun": rerun, "limit": MOST_NODES}))?;
    (answer["kept"] != false).then(|| Graph::of_engine(title, &answer)).transpose()
}

/// The graph of the nodes that a structured query lists.
pub fn graph_of_query(ask: &mut Ask, title: &str, kind: &str, pattern: Option<&str>) -> Result<Graph, String> {
    let mut args = json!({"kind": kind, "limit": MOST_NODES});
    if let Some(pattern) = pattern {
        args["pattern"] = json!(pattern);
    }
    Graph::of_engine(title, &asked(ask, "graph", args)?)
}

/// A tool of the agent that was typed at the command line and whose answer has a structure. Its
/// answer on screen is text, so the engine is asked again. These traversals change nothing.
#[derive(Debug, Clone, PartialEq)]
pub enum Tool {
    /// The methods or calls around others: an expression for them with those they are around.
    Relations(String),
    /// A table, such as the call sites of a name or the answer of a graph algorithm.
    Table(&'static str, Value),
    Flows(Value),
}

pub enum ToolAnswer {
    Graph(Graph),
    Table(ResultTable),
    Flows(FlowSet),
}

/// The tool that the command line `asked` ran.
pub fn tool_of(asked: &str) -> Option<Tool> {
    let rest = asked.trim().strip_prefix(':')?;
    let (name, args) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    let input = crate::app::parse_tool_args(args.trim()).ok()?;
    let limit = crate::agent::traversal_limit(&input);
    match name {
        "atom_callgraph" | "atom_controlflow" => {
            let expr = crate::agent::build_traversal_expr(name, &input).ok()?;
            // The anchor is what stands before the step.
            let (anchor, step) = expr.strip_suffix(&format!(".dedup.take({limit})"))?.rsplit_once('.')?;
            Some(Tool::Relations(format!(
                "{{ val a = {anchor}.l; (a.iterator ++ a.iterator.{step}).distinct.take({limit}) }}"
            )))
        }
        "atom_callsites" => match crate::agent::named_calls(&input) {
            Some(args) => Some(Tool::Table("query", args)),
            None => Some(Tool::Table("eval", json!({"expr": crate::agent::build_traversal_expr(name, &input).ok()?}))),
        },
        "atom_algorithms" => Some(Tool::Table("algo", input)),
        "atom_query" => Some(Tool::Table("query", input)),
        "atom_reaches" => {
            let (expr, limit) = crate::agent::build_reaches_expr(&input).ok()?;
            Some(Tool::Flows(json!({"expr": expr, "limit": limit})))
        }
        "atom_flows" | "atom_flows_through" => Some(Tool::Flows(input)),
        _ => None,
    }
}

impl Tool {
    pub fn run(&self, ask: &mut Ask, title: &str) -> Result<ToolAnswer, String> {
        let read = |answer: Value| serde_json::from_value(answer).map_err(|e| e.to_string());
        match self {
            Tool::Relations(expr) => graph_of_result(ask, title, expr, true)?
                .map(ToolAnswer::Graph)
                .ok_or_else(|| "the engine gave no graph".into()),
            Tool::Table(cmd, args) => {
                let mut table: ResultTable = read(asked(ask, cmd, args.clone())?)?;
                crate::views::clean_table(&mut table);
                Ok(ToolAnswer::Table(table))
            }
            Tool::Flows(args) => {
                let answer = asked(ask, "flows", args.clone())?;
                let mut flows: FlowSet = serde_json::from_value(answer).map_err(|e| e.to_string())?;
                crate::views::clean_flows(&mut flows);
                Ok(ToolAnswer::Flows(flows))
            }
        }
    }
}
