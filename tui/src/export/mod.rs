//! A result written to a file: Markdown, JSON, CSV or GraphML.
//!
//! [`render`] turns a [`Content`] into the text of a file. What comes from the project or a model is
//! escaped for the format, and every format says when rows were left out. A conversation is its
//! questions and answers and nothing else, with secrets taken out.

mod engine;
mod graphml;
#[cfg(test)]
mod tests;

pub use engine::{Ask, Tool, ToolAnswer, graph_of_query, graph_of_result, tool_of, whole_result};

use crate::agent::diff::Diff;
use crate::agent::finding::Finding;
use crate::agent::markdown::visible;
use crate::agent::redact::{redact_secrets, redact_value};
use crate::app::{AgentEntry, findings_markdown, flows_markdown, table_markdown, transcript_markdown};
use crate::flows::decide::Aside;
use crate::graph::Graph;
use crate::model::{Cell, FlowSet, ResultTable};
use crate::present::csv;
use chrono::{DateTime, Local};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};

/// The name of the shape of a JSON export.
pub const SCHEMA: &str = "chennai.export.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Markdown,
    Json,
    Csv,
    GraphMl,
}

impl Format {
    pub fn label(self) -> &'static str {
        match self {
            Format::Markdown => "Markdown",
            Format::Json => "JSON",
            Format::Csv => "CSV",
            Format::GraphMl => "GraphML",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Format::Markdown => "md",
            Format::Json => "json",
            Format::Csv => "csv",
            Format::GraphMl => "graphml",
        }
    }
}

/// The time of an export.
pub fn now() -> DateTime<Local> {
    Local::now()
}

/// What an export says about itself.
#[derive(Debug, Clone)]
pub struct Meta {
    /// The name of the project.
    pub project: String,
    /// The command, view or title that gave the result.
    pub query: String,
    pub time: DateTime<Local>,
    /// How many of how many are written, when a filter left some out.
    pub filtered: Option<(usize, usize)>,
    /// Which of the data flows a decision sets aside.
    pub aside: Aside,
}

/// One question of a conversation and what was answered.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Turn {
    pub question: String,
    pub answer: String,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    /// How many findings there are.
    pub total: usize,
    /// Whether all of the project was looked at.
    pub complete: bool,
    pub left_out: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum Content {
    Conversation(Vec<Turn>),
    Table {
        table: ResultTable,
        /// The whole result of an expression, of which the table has only some columns.
        result: Option<Value>,
        /// The relations that the rows say, or their nodes and the edges among them.
        graph: Option<Graph>,
    },
    Flows(FlowSet),
    Findings(Report),
    /// Nodes and relations only, such as a call tree.
    Graph(Graph),
    /// What differs between the reports of two runs.
    Comparison(Box<Diff>),
}

impl Content {
    fn kind(&self) -> &'static str {
        match self {
            Content::Conversation(_) => "conversation",
            Content::Table { .. } => "table",
            Content::Flows(_) => "flows",
            Content::Findings(_) => "findings",
            Content::Graph(_) => "graph",
            Content::Comparison(_) => "comparison",
        }
    }

    /// How many there are in all, and whether some of them are not here.
    fn count(&self) -> (i64, bool) {
        match self {
            Content::Conversation(turns) => (turns.len() as i64, false),
            Content::Table { table, .. } => (table.total, table.total > table.rows.len() as i64),
            Content::Flows(flows) => (flows.total, flows.capped || flows.total > flows.flows.len() as i64),
            Content::Findings(report) => (report.total as i64, !report.complete),
            Content::Graph(graph) => (graph.nodes.len() as i64, graph.cut),
            Content::Comparison(diff) => (diff.sections().iter().map(|(_, e)| e.len()).sum::<usize>() as i64, false),
        }
    }
}

/// The words for rows that are missing, or nothing when none are.
fn missing(content: &Content, meta: &Meta) -> Option<String> {
    let (total, cut) = content.count();
    // What a filter left out was asked for.
    if meta.filtered.is_some() && !matches!(content, Content::Findings(_)) && !cut {
        return None;
    }
    let shown = match content {
        Content::Table { table, .. } => table.rows.len(),
        Content::Flows(flows) => flows.flows.len(),
        Content::Graph(graph) => graph.nodes.len(),
        Content::Findings(_) => return cut.then(|| "The scan was not complete, so findings may be missing.".into()),
        Content::Conversation(_) | Content::Comparison(_) => return None,
    };
    cut.then(|| match content {
        Content::Flows(flows) if flows.capped => {
            format!("Flows were left out: {shown} are here, of at least {total}.")
        }
        Content::Graph(_) => format!("Nodes or edges were left out because of a limit: {shown} nodes are here."),
        _ => format!("Rows were left out: {shown} of {total} are here."),
    })
}

/// The text of the file.
pub fn render(content: &Content, format: Format, meta: &Meta) -> Result<String, String> {
    match format {
        Format::Markdown => Ok(markdown(content, meta)),
        Format::Json => json_of(content, meta),
        Format::Csv => csv_of(content, meta),
        Format::GraphMl => {
            let graph = match content {
                Content::Graph(graph) => Some(graph.clone()),
                Content::Table { graph, .. } => graph.clone(),
                Content::Flows(flows) => Some(Graph::of_flows(flows)),
                Content::Conversation(_) | Content::Findings(_) | Content::Comparison(_) => None,
            };
            let mut graph = graph.ok_or("this result has no graph")?;
            graph.cut |= content.count().1;
            Ok(graphml::graphml(&graph, meta))
        }
    }
}

fn markdown(content: &Content, meta: &Meta) -> String {
    let line = |text: &str| crate::agent::markdown::inline(text);
    let query = redact_secrets(&meta.query);
    let mut out = format!(
        "_{}, {}, exported {} by chennai {}_\n\n",
        line(&meta.project),
        line(&query),
        meta.time.format("%Y-%m-%d %H:%M:%S %:z"),
        env!("CARGO_PKG_VERSION"),
    );
    match content {
        Content::Conversation(turns) => {
            let entries: Vec<AgentEntry> = turns
                .iter()
                .flat_map(|t| {
                    let answer = redact_secrets(&visible(&t.answer));
                    let question = AgentEntry::UserQuery(redact_secrets(&visible(&t.question)));
                    [Some(question), (!answer.is_empty()).then_some(AgentEntry::Text(answer))]
                })
                .flatten()
                .collect();
            out.push_str(&transcript_markdown(&entries));
        }
        Content::Table { table, graph, .. } => {
            out.push_str(&table_markdown(table));
            // The relations of a table of them are its rows.
            if let Some(graph) = graph.as_ref().filter(|g| !g.edges.is_empty()) {
                out.push('\n');
                out.push_str(&table_markdown(&relations(graph)));
            }
        }
        Content::Flows(flows) => out.push_str(&flows_markdown(flows, &meta.aside)),
        Content::Comparison(diff) => out.push_str(&redact_secrets(&diff.render_markdown())),
        Content::Findings(report) => {
            let filtered = meta.filtered;
            let findings = findings_markdown(&report.findings, filtered, &report.left_out);
            out.push_str(&redact_secrets(&findings));
        }
        Content::Graph(graph) => {
            out.push_str(&table_markdown(&nodes(graph)));
            out.push('\n');
            out.push_str(&table_markdown(&relations(graph)));
        }
    }
    if let Some((shown, all)) = meta.filtered
        && !matches!(content, Content::Findings(_))
    {
        out.push_str(&format!("\n_A filter was set: {shown} of {all} are here._\n"));
    }
    if let Some(words) = missing(content, meta) {
        out.push_str(&format!("\n_{words}_\n"));
    }
    out
}

fn table_of(title: &str, columns: &[&str], rows: Vec<Vec<String>>) -> ResultTable {
    let total = rows.len() as i64;
    ResultTable {
        title: title.into(),
        columns: columns.iter().map(|c| c.to_string()).collect(),
        rows: rows.into_iter().map(|r| r.into_iter().map(|v| Cell { v, k: String::new() }).collect()).collect(),
        total,
        offset: 0,
    }
}

fn line_number(line: u32) -> String {
    if line == 0 { String::new() } else { line.to_string() }
}

/// The nodes of a graph as a table.
fn nodes(graph: &Graph) -> ResultTable {
    let rows = graph.nodes.iter().map(|n| vec![n.label.clone(), n.kind.clone(), n.file.clone(), line_number(n.line)]);
    table_of(&graph.title, &["Name", "Kind", "File", "Line"], rows.collect())
}

/// The edges of a graph as a table, with the names of their ends.
fn relations(graph: &Graph) -> ResultTable {
    let labels: std::collections::HashMap<&str, &str> =
        graph.nodes.iter().map(|n| (n.id.as_str(), n.label.as_str())).collect();
    let label = |id: &str| labels.get(id).copied().unwrap_or(id).to_string();
    let rows = graph.edges.iter().map(|e| vec![label(&e.from), e.kind.clone(), label(&e.to)]);
    table_of("Relations", &["From", "Relation", "To"], rows.collect())
}

fn csv_of(content: &Content, meta: &Meta) -> Result<String, String> {
    let table = match content {
        Content::Table { table, .. } => table.clone(),
        Content::Graph(graph) if graph.edges.is_empty() => nodes(graph),
        Content::Graph(graph) => relations(graph),
        _ => return Err("this result has no CSV form".into()),
    };
    let mut out = csv(&table.columns, &table.rows);
    if let Some(words) = missing(content, meta) {
        out.push_str(&csv(&[words], []));
    }
    Ok(out)
}

fn graph_json(graph: &Graph) -> (Value, Value) {
    let nodes = graph.nodes.iter().map(|n| {
        let more: serde_json::Map<String, Value> = n.more.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        json!({"id": n.id, "label": n.label, "kind": n.kind, "file": n.file, "line": n.line, "properties": more})
    });
    let edges = graph.edges.iter().map(|e| json!({"from": e.from, "to": e.to, "kind": e.kind}));
    (nodes.collect(), edges.collect())
}

fn json_of(content: &Content, meta: &Meta) -> Result<String, String> {
    let (total, cut) = content.count();
    let mut out = json!({
        "schema": SCHEMA,
        "kind": content.kind(),
        "query": redact_secrets(&meta.query),
        "project": meta.project,
        "exported": meta.time.to_rfc3339(),
        "chennai": env!("CARGO_PKG_VERSION"),
        "total": total,
        "cut": cut,
    });
    if let Some((shown, all)) = meta.filtered {
        out["filtered"] = json!({"shown": shown, "of": all});
    }
    match content {
        Content::Conversation(turns) => {
            let clean = |text: &str| redact_secrets(&visible(text));
            let turns = turns.iter().map(|t| json!({"question": clean(&t.question), "answer": clean(&t.answer)}));
            out["turns"] = turns.collect();
        }
        Content::Table { table, result, graph } => {
            out["title"] = json!(table.title);
            out["columns"] = json!(table.columns);
            out["rows"] = table.rows.iter().map(|r| r.iter().map(|c| c.v.as_str()).collect::<Vec<_>>()).collect();
            if let Some(result) = result {
                out["result"] = result.clone();
            }
            if let Some(graph) = graph {
                (out["nodes"], out["edges"]) = graph_json(graph);
            }
        }
        Content::Flows(flows) => {
            out["title"] = json!(flows.title);
            out["flows"] = json!(flows.flows);
            for (at, words) in &meta.aside.here {
                out["flows"][*at]["setAside"] = json!(words);
            }
            if meta.aside != Aside::default() {
                out["setAside"] = json!({"here": meta.aside.here.len(), "leftOut": meta.aside.left_out});
            }
        }
        Content::Findings(report) => {
            let mut findings = json!(report.findings);
            redact_value(&mut findings);
            out["findings"] = findings;
            out["leftOut"] = report.left_out.iter().map(|n| redact_secrets(n)).collect();
        }
        Content::Comparison(diff) => {
            let mut diff = json!(diff);
            redact_value(&mut diff);
            out["comparison"] = diff;
        }
        Content::Graph(graph) => {
            out["title"] = json!(graph.title);
            (out["nodes"], out["edges"]) = graph_json(graph);
        }
    }
    serde_json::to_string_pretty(&out).map(|text| text + "\n").map_err(|e| e.to_string())
}

/// The most bytes of each part of a proposed file name.
const NAME_PART: usize = 60;

/// `text` with only letters, digits, `-` and `_`, which every system takes in a name.
fn name_part(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let c = if c.is_alphanumeric() || c == '_' { c } else { '-' };
        if c == '-' && (out.is_empty() || out.ends_with('-')) {
            continue;
        }
        if out.len() + c.len_utf8() > NAME_PART {
            break;
        }
        out.push(c);
    }
    out.trim_end_matches('-').to_string()
}

/// The name that a save dialog proposes: the project, the query and the time.
pub fn file_name(meta: &Meta, format: Format) -> String {
    let time = meta.time.format("%Y%m%d-%H%M%S").to_string();
    let query = redact_secrets(&meta.query);
    let parts = [name_part(&meta.project), name_part(&query), time];
    let parts: Vec<String> = parts.into_iter().filter(|p| !p.is_empty()).collect();
    format!("{}.{}", parts.join("-"), format.extension())
}

/// Write `text` to a temporary file beside `path` and rename it there, so that `path` never has a
/// part of it.
pub fn write_file(path: &Path, text: &str) -> Result<(), String> {
    write_as(path, text, true).map(|_| ())
}

/// As [`write_file`] does, but never over a file: while one has the name, a number is added to it.
/// Gives the file that was written.
pub fn write_new_file(path: &Path, text: &str) -> Result<PathBuf, String> {
    write_as(path, text, false)
}

fn write_as(path: &Path, text: &str, replace: bool) -> Result<PathBuf, String> {
    let folder = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let write = || -> std::io::Result<PathBuf> {
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            // As other new files are, less what the user's umask takes away.
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o666));
        }
        let mut file = builder.prefix(".chennai-export-").tempfile_in(folder)?;
        file.write_all(text.as_bytes())?;
        file.as_file().sync_all()?;
        if replace {
            file.persist(path).map_err(|e| e.error)?;
            return Ok(path.to_path_buf());
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let (stem, extension) = name.rsplit_once('.').unwrap_or((&name, "txt"));
        let mut to = path.to_path_buf();
        for number in 2.. {
            match file.persist_noclobber(&to) {
                Ok(_) => break,
                Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => file = e.file,
                Err(e) => return Err(e.error),
            }
            to = folder.join(format!("{stem}-{number}.{extension}"));
        }
        Ok(to)
    };
    write().map_err(|e| format!("{}: {e}", path.display()))
}
