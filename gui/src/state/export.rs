//! Saving what a section shows to a file: which formats fit it, the save dialog, and the writing,
//! which may ask the engine for more than is on screen.

use super::explore::{Data, Outcome, TableShown};
use super::{Section, State};
use chennai::app::App;
use chennai::engine::{Engine, EngineError};
use chennai::export::{self, Content, Format, Meta, Report, Tool, ToolAnswer};
use chennai::graph::Graph;
use chennai::model::{FlowSet, ResultTable};
use rune::{FileDialogOptions, Tx};
use serde_json::Value;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// The kinds of rows of the structured queries that are nodes of the code graph.
const NODE_KINDS: [&str; 12] = [
    "files", "methods", "externalMethods", "internalMethods", "calls", "namedCalls", "namespaces", "annotations",
    "imports", "literals", "configFiles", "tags",
];

/// What the title of the table of an evaluated expression starts with, before the expression.
const EVALUATED: &str = "REPL: ";

/// What can be saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Conversation,
    /// The result of Explore that is shown.
    Result,
    /// The call tree of the method that is chosen in it.
    CallTree,
    Findings,
    /// The chosen finding.
    Finding,
}

/// One entry of the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offer {
    pub source: Source,
    /// Only what the filter of the section lets through.
    pub filtered: bool,
    pub format: Format,
}

/// Entries of the menu that are about the same thing.
pub struct Group {
    pub title: String,
    pub offers: Vec<Offer>,
}

/// A file that is to be written, with everything that it needs from the window.
#[derive(Clone)]
pub struct Job {
    meta: Meta,
    format: Format,
    what: What,
    engine: Option<Arc<Mutex<Engine>>>,
}

#[derive(Clone)]
enum What {
    Ready(Content),
    Table {
        table: Arc<ResultTable>,
        /// The rows that are written, in their order.
        rows: Arc<Vec<usize>>,
        /// The expression that was evaluated to make the table.
        expr: Option<String>,
        /// What the structured query that made it asked for.
        query: Option<(String, Option<String>)>,
    },
    Tool(Tool),
}

enum Made {
    File(PathBuf),
    /// The engine no longer has the result, and it has to be evaluated again for it.
    Again,
}

#[derive(Default)]
pub struct ExportState {
    /// Whether the menu of the formats is open.
    pub menu: bool,
    /// A file whose expression has to be evaluated again, which is asked about.
    pub again: Option<(Job, PathBuf)>,
    /// The file that was saved last.
    pub last: Option<PathBuf>,
}

fn group(title: impl Into<String>, source: Source, filtered: bool, formats: &[Format]) -> Group {
    let offers = formats.iter().map(|format| Offer { source, filtered, format: *format }).collect();
    Group { title: title.into(), offers }
}

use Format::{Csv, GraphMl, Json, Markdown};

const ALL: [Format; 4] = [Markdown, Json, Csv, GraphMl];

fn count(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// Whether the rows of a table are nodes that the engine can be asked about.
fn are_nodes(app: &App, shown: &TableShown) -> bool {
    let evaluated = shown.table.title.starts_with(EVALUATED) && shown.table.columns.iter().any(|c| c == "_label");
    app.engine.is_some() && (evaluated || shown.kind.as_deref().is_some_and(|k| NODE_KINDS.contains(&k)))
}

fn table_groups(app: &App, outcome: &Outcome, shown: &TableShown) -> Vec<Group> {
    if shown.prose() {
        if shown.table.columns[0] != "Answer" {
            return Vec::new();
        }
        let formats: &[Format] = match export::tool_of(&outcome.asked).filter(|_| app.engine.is_some()) {
            Some(Tool::Relations(_)) => &ALL,
            Some(Tool::Flows(_)) => &[Markdown, Json, GraphMl],
            Some(Tool::Table(cmd, args)) => match (cmd, args["name"].as_str()) {
                ("algo", Some("dominators" | "shortest-path")) | ("query", _) => &ALL,
                _ => &[Markdown, Json, Csv],
            },
            None => &[Markdown, Json],
        };
        return vec![group("The answer", Source::Result, false, formats)];
    }
    let related = Graph::of_table(&shown.table).is_some();
    let graph = related || are_nodes(app, shown);
    let formats: &[Format] = if graph { &ALL } else { &ALL[..3] };
    let rows = shown.table.rows.len();
    let listed = shown.order.len();
    let mut groups = vec![group(format!("All {}", count(rows, "row")), Source::Result, false, formats)];
    if !shown.filter.text.trim().is_empty() && listed != rows {
        // The nodes of a query cannot be told apart by its rows, those of an expression can.
        let graph = related || (graph && shown.table.title.starts_with(EVALUATED));
        let formats = if graph { formats } else { &ALL[..3] };
        groups.push(group(format!("The {} listed", count(listed, "row")), Source::Result, true, formats));
    }
    if shown.detail.as_ref().is_some_and(|d| d.call_tree.len() > 1) {
        groups.push(group("Call tree of the chosen method", Source::CallTree, false, &ALL));
    }
    groups
}

/// The file in which an export starts, when none was chosen before.
fn downloads() -> Option<PathBuf> {
    let home = std::env::home_dir()?;
    Some(home.join("Downloads")).filter(|p| p.is_dir()).or(Some(home))
}

/// Why the engine did not answer, without saying that the engine said it.
fn said(error: EngineError) -> String {
    match error {
        EngineError::Remote(why) => why,
        other => other.to_string(),
    }
}

impl Job {
    /// The text of the file, or nothing when the expression would have to be evaluated again and
    /// `rerun` does not allow it.
    fn text(&self, rerun: bool) -> Result<Option<String>, String> {
        let engine = &self.engine;
        let mut ask = |cmd: &str, args: Value| {
            let engine = engine.as_ref().ok_or("the engine is not running")?;
            let mut engine = engine.lock().map_err(|_| "the engine stopped")?;
            engine.request::<Value>(cmd, args).map_err(said)
        };
        let mut meta = self.meta.clone();
        let content = match &self.what {
            What::Ready(content) => content.clone(),
            What::Tool(tool) => match tool.run(&mut ask, &meta.query)? {
                ToolAnswer::Graph(graph) => Content::Graph(graph),
                ToolAnswer::Flows(flows) => Content::Flows(flows),
                ToolAnswer::Table(table) => {
                    let graph = Graph::of_table(&table);
                    Content::Table { table, result: None, graph }
                }
            },
            What::Table { table, rows, expr, query } => {
                let all = table.rows.len();
                let filtered = rows.len() != all;
                let selected = ResultTable {
                    title: table.title.clone(),
                    columns: table.columns.clone(),
                    rows: rows.iter().filter_map(|i| table.rows.get(*i).cloned()).collect(),
                    // Rows that the filter left out are not missing from the result.
                    total: table.total - (all - rows.len()) as i64,
                    offset: 0,
                };
                if filtered {
                    meta.filtered = Some((rows.len(), all));
                }
                let mut graph = Graph::of_table(&selected);
                let needs_graph = self.format == GraphMl && graph.is_none();
                let whole = match expr {
                    Some(expr) if self.format == Json || (needs_graph && filtered) => {
                        match export::whole_result(&mut ask, expr, rerun)? {
                            Some(whole) => Some(whole),
                            None => return Ok(None),
                        }
                    }
                    _ => None,
                };
                // The elements of the whole result are the rows of the table, in their order.
                let result = whole.map(|whole| match whole {
                    Value::Array(items) if items.len() == all && filtered => {
                        Value::Array(rows.iter().filter_map(|i| items.get(*i).cloned()).collect())
                    }
                    whole => whole,
                });
                if needs_graph {
                    let title = &selected.title;
                    graph = match (expr, query) {
                        (Some(expr), _) => {
                            let Some(mut graph) = export::graph_of_result(&mut ask, title, expr, rerun)? else {
                                return Ok(None);
                            };
                            if let Some(Value::Array(chosen)) = result.as_ref().filter(|_| filtered) {
                                let ids: HashSet<String> = chosen.iter().map(|n| n["id"].to_string()).collect();
                                graph.nodes.retain(|n| ids.contains(&n.id));
                                graph.edges.retain(|e| ids.contains(&e.from) && ids.contains(&e.to));
                            }
                            Some(graph)
                        }
                        (None, Some((kind, pattern))) => {
                            Some(export::graph_of_query(&mut ask, title, kind, pattern.as_deref())?)
                        }
                        (None, None) => None,
                    };
                }
                let result = result.filter(|_| self.format == Json);
                Content::Table { table: selected, result, graph }
            }
        };
        export::render(&content, self.format, &meta).map(Some)
    }

    fn file_name(&self) -> String {
        export::file_name(&self.meta, self.format)
    }
}

impl State {
    /// What the section on screen has to save, as the menu lists it.
    pub fn export_offers(&self) -> Vec<Group> {
        let Some(app) = self.app().filter(|_| self.ready()) else { return Vec::new() };
        match self.section {
            Section::Agent if app.agent_enabled && self.agent.transcript.has_question() => {
                vec![group("The conversation", Source::Conversation, false, &[Markdown, Json])]
            }
            Section::Explore => match self.explore.shown_result() {
                Some(outcome) => match &outcome.data {
                    Data::Table(shown) => table_groups(app, outcome, shown),
                    Data::Flows(shown) if !shown.set.flows.is_empty() => {
                        let (all, listed) = (shown.set.flows.len(), shown.listed.len());
                        let formats = [Markdown, Json, GraphMl];
                        let mut groups = vec![group(format!("All {}", count(all, "flow")), Source::Result, false, &formats)];
                        if listed != all {
                            let title = format!("The {} listed", count(listed, "flow"));
                            groups.push(group(title, Source::Result, true, &formats));
                        }
                        groups
                    }
                    Data::Flows(_) => Vec::new(),
                },
                None => Vec::new(),
            },
            Section::Findings if !app.findings.all.is_empty() => {
                let findings = &app.findings;
                let (all, listed) = (findings.all.len(), findings.visible.len());
                let formats = [Markdown, Json];
                let mut groups = vec![group(format!("All {}", count(all, "finding")), Source::Findings, false, &formats)];
                if !findings.filter.is_empty() || !findings.severities.is_empty() {
                    let title = format!("The {} listed", count(listed, "finding"));
                    groups.push(group(title, Source::Findings, true, &formats));
                }
                if app.selected_finding().is_some() {
                    groups.push(group("The chosen finding", Source::Finding, false, &formats));
                }
                groups
            }
            _ => Vec::new(),
        }
    }

    /// Open the menu of the formats, or say that there is nothing to save.
    pub fn open_export(&mut self, tx: &mut Tx) {
        match self.export_offers().is_empty() {
            true => self.toast("There is nothing here to export", tx),
            false => self.export.menu = true,
        }
    }

    fn job(&self, offer: Offer) -> Option<Job> {
        let app = self.app()?;
        let mut meta = Meta {
            project: self.session()?.name().to_string(),
            query: String::new(),
            time: export::now(),
            filtered: None,
        };
        let what = match offer.source {
            Source::Conversation => {
                meta.query = "conversation".into();
                What::Ready(Content::Conversation(self.agent.transcript.turns()))
            }
            Source::Findings | Source::Finding => {
                meta.query = "findings".into();
                let findings = &app.findings;
                let chosen = app.selected_finding();
                let listed = match offer.source {
                    Source::Finding => chosen.into_iter().cloned().collect(),
                    _ if offer.filtered => {
                        meta.filtered = Some((findings.visible.len(), findings.all.len()));
                        findings.visible.iter().filter_map(|i| findings.all.get(*i).cloned()).collect()
                    }
                    _ => findings.all.clone(),
                };
                // One finding says nothing about what the scan did not cover.
                let one = offer.source == Source::Finding;
                if let Some(chosen) = chosen.filter(|_| one) {
                    meta.query = format!("finding {}", chosen.id);
                }
                What::Ready(Content::Findings(Report {
                    total: if one { 1 } else { findings.all.len() },
                    findings: listed,
                    complete: one || findings.complete,
                    left_out: if one { Vec::new() } else { findings.left_out.clone() },
                }))
            }
            Source::CallTree => {
                let shown = self.explore.table()?;
                let tree = &shown.detail.as_ref()?.call_tree;
                meta.query = format!("call tree of {}", tree.first()?.label);
                What::Ready(Content::Graph(Graph::of_call_tree(&meta.query, tree)))
            }
            Source::Result => {
                let outcome = self.explore.shown_result()?;
                meta.query = outcome.asked.clone();
                match &outcome.data {
                    Data::Flows(shown) => {
                        let mut set = FlowSet::clone(&shown.set);
                        if offer.filtered {
                            let all = set.flows.len();
                            let listed: Vec<_> = shown.listed.iter().filter_map(|i| set.flows.get(*i).cloned()).collect();
                            set.total -= (all - listed.len()) as i64;
                            meta.filtered = Some((listed.len(), all));
                            set.flows = listed;
                        }
                        What::Ready(Content::Flows(set))
                    }
                    Data::Table(shown) => {
                        let tool = export::tool_of(&outcome.asked).filter(|_| app.engine.is_some());
                        match tool.filter(|_| shown.prose()) {
                            Some(tool) => What::Tool(tool),
                            None => {
                                // A filter leaves rows out of the order, and a sort does not.
                                let filtering = !shown.filter.text.trim().is_empty();
                                let rows = match offer.filtered || !filtering {
                                    true => shown.order.clone(),
                                    false => Arc::new((0..shown.table.rows.len()).collect()),
                                };
                                let query = shown.kind.clone().filter(|_| app.engine.is_some()).map(|kind| {
                                    (kind, chennai::commands::parse(&outcome.asked).and_then(|q| q.pattern))
                                });
                                let expr = shown.table.title.strip_prefix(EVALUATED).map(String::from);
                                What::Table { table: shown.table.clone(), rows, expr, query }
                            }
                        }
                    }
                }
            }
        };
        Some(Job { meta, format: offer.format, what, engine: app.engine.clone() })
    }

    /// Ask where to save `offer`, and save it there.
    pub fn export(&mut self, offer: Offer, tx: &mut Tx) {
        self.export.menu = false;
        let Some(job) = self.job(offer) else {
            self.toast("There is nothing here to export", tx);
            return;
        };
        let folder = self.settings.export_folder.clone().filter(|f| f.is_dir()).or_else(downloads);
        let options = FileDialogOptions {
            title: "Export".into(),
            directory: folder,
            file_name: Some(job.file_name()),
            ..Default::default()
        }
        .filter(offer.format.label(), &[offer.format.extension()]);
        tx.save_file(options, move |s: &mut State, answer, tx| match answer {
            Ok(Some(path)) => {
                s.settings.export_folder = path.parent().map(PathBuf::from);
                s.save_settings();
                s.say_unsaved(tx);
                s.write_export(job, path, false);
            }
            Ok(None) => {}
            Err(why) => s.toast(format!("The export was not saved: {why}"), tx),
        });
    }

    /// Make the text and write it, on a thread.
    pub fn write_export(&mut self, job: Job, path: PathBuf, rerun: bool) {
        self.jobs.run(
            move || {
                let made = match job.text(rerun) {
                    Ok(Some(text)) => export::write_file(&path, &text).map(|()| Made::File(path.clone())),
                    Ok(None) => Ok(Made::Again),
                    Err(why) => Err(why),
                };
                (made, job, path)
            },
            |s, (made, job, path), tx| match made {
                Ok(Made::File(file)) => {
                    let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
                    s.export.last = Some(file);
                    s.toast_file(format!("Exported {name}"), tx);
                }
                Ok(Made::Again) => s.export.again = Some((job, path)),
                Err(why) => s.toast(format!("The export was not saved: {why}"), tx),
            },
        );
    }

    /// Evaluate the expression again, after the user has said to, and save.
    pub fn export_again(&mut self) {
        if let Some((job, path)) = self.export.again.take() {
            self.write_export(job, path, true);
        }
    }

    /// Show the folder of the file that was saved last in the file manager.
    pub fn show_export(&mut self, tx: &mut Tx) {
        let Some(folder) = self.export.last.as_ref().and_then(|f| f.parent()) else {
            self.toast("Nothing was exported yet", tx);
            return;
        };
        if let Err(why) = (self.opener)(folder) {
            self.toast(why, tx);
        }
    }
}
