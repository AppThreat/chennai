//! The views that every analysis has: summary, data flows, calls, endpoints, packages,
//! cryptography and what the analyzer itself reports.
//!
//! For an atom they are queries to the engine. For the other analyzers they are tables and flows
//! built from the report that is already loaded. When a report cannot have a view, the view says
//! so in words, because an empty table would read as "there is none".

use crate::shared::programs::RealPath;
use crate::agent::markdown::visible;
use crate::blint::BlintCtx;
use crate::bom::uses::Use;
use crate::model::{Cell, Flow, FlowSet, FlowStep, ResultTable};
use crate::shared::backend::Backend;
use crate::shared::flow_proof::{Flows, list, text};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The most rows of a table. The title says when there are more.
const MAX_ROWS: usize = 5000;
/// The most characters of a cell.
const MAX_CELL: usize = 400;
/// The width that explanations are broken at, so that they fit a narrow terminal.
const EXPLANATION_WIDTH: usize = 70;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Summary,
    Flows,
    Calls,
    Endpoints,
    Packages,
    Crypto,
    Signals,
}

impl View {
    /// In the order in which `v` goes through them.
    pub const ALL: [View; 7] = [
        View::Summary,
        View::Flows,
        View::Calls,
        View::Endpoints,
        View::Packages,
        View::Crypto,
        View::Signals,
    ];

    pub fn title(self) -> &'static str {
        match self {
            View::Summary => "Summary",
            View::Flows => "Data flows",
            View::Calls => "Call graph",
            View::Endpoints => "Endpoints",
            View::Packages => "Packages in use",
            View::Crypto => "Cryptography",
            View::Signals => "Reported by the analyzer",
        }
    }

    /// The word that opens the view from the REPL.
    pub fn command(self) -> &'static str {
        match self {
            View::Summary => "summary",
            View::Flows => "dataflows",
            View::Calls => "callgraph",
            View::Endpoints => "endpoints",
            View::Packages => "packages",
            View::Crypto => "cryptos",
            View::Signals => "signals",
        }
    }

    pub fn what(self) -> &'static str {
        match self {
            View::Summary => "What was analyzed, with counts",
            View::Flows => "Paths that a value takes from where it enters to where it is used",
            View::Calls => "Which function calls which, and where",
            View::Endpoints => "Routes and other places where requests come in",
            View::Packages => "Which packages the code uses, and where first",
            View::Crypto => "Algorithms and cryptographic libraries in the code",
            View::Signals => "What the analyzer itself marks as risky, before any rule of chennai",
        }
    }

    pub fn by_command(command: &str) -> Option<View> {
        let command = command.trim().to_ascii_lowercase();
        View::ALL.into_iter().find(|v| v.command() == command)
    }

    /// What a query to an atom is for this view. Data flows, cryptography and packages are not
    /// asked for with a query, and the summary has its own panel.
    pub fn atom_query(self) -> Option<(&'static str, Value)> {
        match self {
            View::Calls => {
                let calls = format!(
                    "atom.call.nameNot(\"<operator>.*\").take({MAX_ROWS}).map(c => Map(\
                     \"Caller\" -> c.method.fullName, \
                     \"Calls\" -> (if (c.methodFullName.startsWith(\"<unknown\")) c.name else c.methodFullName), \
                     \"File\" -> c.location.filename, \
                     \"Line\" -> c.lineNumber.map(_.toString).getOrElse(\"\"))).toJson"
                );
                Some(("eval", serde_json::json!({ "expr": calls })))
            }
            View::Endpoints => Some((
                "query",
                serde_json::json!({
                    "kind": "tags", "pattern": "framework-route|route-path|http-method", "limit": MAX_ROWS,
                }),
            )),
            View::Signals => Some(("query", serde_json::json!({ "kind": "tagNames", "limit": 1000 }))),
            _ => None,
        }
    }
}

/// What a view shows.
#[derive(Debug, Clone)]
pub enum Shown {
    Table(ResultTable),
    Flows(FlowSet),
    /// There is nothing to show, and why.
    Nothing(&'static str, String),
}

/// `text` as one line without control characters, at most [`MAX_CELL`] characters long.
pub fn one_line(text: &str) -> String {
    let flat = text.replace(['\r', '\n', '\t'], " ");
    let clean = visible(&flat).replace('\n', " ");
    if clean.chars().count() <= MAX_CELL {
        return clean;
    }
    clean.chars().take(MAX_CELL - 1).chain(['…']).collect()
}

/// Break `text` into lines of at most `width` characters, between words where that is possible.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut length = 0;
    for word in one_line_words(text) {
        let mut word = word.as_str();
        loop {
            let size = word.chars().count();
            let gap = usize::from(length > 0);
            if length + gap + size <= width {
                if gap == 1 {
                    line.push(' ');
                }
                line.push_str(word);
                length += gap + size;
                break;
            }
            if length > 0 {
                lines.push(std::mem::take(&mut line));
                length = 0;
                continue;
            }
            let cut = word.char_indices().nth(width).map_or(word.len(), |(at, _)| at);
            lines.push(word[..cut].to_string());
            word = &word[cut..];
        }
    }
    if length > 0 {
        lines.push(line);
    }
    lines
}

fn one_line_words(text: &str) -> Vec<String> {
    visible(&text.replace('\r', " ")).split_whitespace().map(String::from).collect()
}

fn cell(kind: &str, value: impl AsRef<str>) -> Cell {
    Cell { v: one_line(value.as_ref()), k: kind.into() }
}

fn number(value: i64) -> Cell {
    cell("num", if value > 0 { value.to_string() } else { String::new() })
}

/// A table of `rows`, without the columns that no row fills.
fn table(title: &str, columns: &[&str], rows: impl IntoIterator<Item = Vec<Cell>>) -> ResultTable {
    let mut shown = Vec::new();
    let mut total = 0;
    for row in rows {
        total += 1;
        if shown.len() < MAX_ROWS {
            shown.push(row);
        }
    }
    let filled: Vec<bool> = (0..columns.len())
        .map(|i| shown.iter().any(|row| row.get(i).is_some_and(|c: &Cell| !c.v.trim().is_empty())))
        .collect();
    let mut keep = filled.iter().cycle();
    for row in &mut shown {
        row.retain(|_| *keep.next().unwrap_or(&true));
    }
    let columns = columns.iter().zip(&filled).filter(|(_, f)| **f).map(|(c, _)| c.to_string()).collect();
    let title = match total > MAX_ROWS {
        true => format!("{title}, the first {MAX_ROWS} of {total}"),
        false => title.to_string(),
    };
    ResultTable { title, columns, rows: shown, total: total as i64, offset: 0 }
}

/// A table, or `why` when it has no rows.
fn table_or(view: View, columns: &[&str], rows: impl IntoIterator<Item = Vec<Cell>>, why: &str) -> Shown {
    let table = table(view.title(), columns, rows);
    match table.rows.is_empty() {
        true => Shown::Nothing(view.title(), why.into()),
        false => Shown::Table(table),
    }
}

/// An explanation in the place of a result.
pub fn explanation(title: &str, why: &str) -> ResultTable {
    lines(title, "Nothing to show", wrap(why, EXPLANATION_WIDTH))
}

/// The lines of a tool's answer.
pub fn text_table(title: &str, content: &str) -> ResultTable {
    lines(title, "Answer", content.lines().map(String::from))
}

fn lines(title: &str, column: &str, lines: impl IntoIterator<Item = String>) -> ResultTable {
    table(title, &[column], lines.into_iter().map(|line| vec![cell("", line)]))
}

/// Remove control characters from a table of the engine.
pub fn clean_table(table: &mut ResultTable) {
    for cell in table.rows.iter_mut().flatten() {
        // Most cells are plain and short, and stay as they are without a copy.
        if cell.v.len() > MAX_CELL || !cell.v.bytes().all(|b| matches!(b, b' '..=b'~')) {
            cell.v = one_line(&cell.v);
        }
    }
}

/// Remove control characters from the flows of the engine.
pub fn clean_flows(flows: &mut FlowSet) {
    for flow in &mut flows.flows {
        flow.source = one_line(&flow.source);
        flow.sink = one_line(&flow.sink);
        for step in &mut flow.steps {
            for field in [&mut step.code, &mut step.method, &mut step.file, &mut step.symbol] {
                *field = one_line(field);
            }
        }
    }
}

/// A view of a loaded report.
pub fn of_backend(backend: &dyn Backend, view: View, source_root: Option<&str>) -> Shown {
    if view != View::Flows {
        return backend.view(view);
    }
    let name = backend.backend_name();
    let why = match backend.flows() {
        Some(flows) if !flows.paths.is_empty() => return Shown::Flows(flow_set(flows, source_root)),
        Some(flows) => format!(
            "{name} lists no path from an input to a dangerous call. It saw {} input(s) and {} such call(s) \
             that belong to a path.",
            flows.sources.len(),
            flows.sinks.len()
        ),
        None if name == "blint" => {
            "blint reads binaries and does not follow values through them, so there are no data flows. \
             The call graph, the packages and what blint itself reports are there."
                .into()
        }
        None => format!("The {name} report has no data-flow section. It was probably made without one."),
    };
    Shown::Nothing(View::Flows.title(), why)
}

fn flow_set(flows: Flows, source_root: Option<&str>) -> FlowSet {
    // Some reports name files by their full path, and a temporary folder can have two of them.
    let root = source_root.unwrap_or("");
    let canonical = std::path::Path::new(root).real_path().unwrap_or_default();
    let canonical = canonical.to_string_lossy();
    let file = |step: &crate::agent::proof::FlowStep| one_line(&relative(&step.file, &[root, &canonical]));
    // The kind of input or call is the shorter name, and where it is follows as a tag.
    let end = |step: Option<&crate::agent::proof::FlowStep>, kind: &str| {
        let Some(step) = step else { return (one_line(kind), Vec::new()) };
        let line = step.line.map(|l| format!(":{l}")).unwrap_or_default();
        let name = [kind, &step.code, &step.method].into_iter().find(|n| !n.trim().is_empty()).unwrap_or("");
        (one_line(name), vec![format!("{}{line}", file(step))])
    };
    let shown: Vec<Flow> = flows
        .paths
        .iter()
        .zip(&flows.ends)
        .enumerate()
        .map(|(i, (path, ends))| {
            let last = path.steps.len().saturating_sub(1);
            let steps = path.steps.iter().enumerate().map(|(n, step)| FlowStep {
                kind: match n {
                    0 => "source",
                    n if n == last => "sink",
                    _ => "propagation",
                }
                .into(),
                code: one_line(&step.code),
                method: one_line(&step.method),
                file: file(step),
                line: step.line.map_or(0, i64::from),
                ..Default::default()
            });
            let (source, source_tags) = end(path.steps.first(), &ends.source);
            let (sink, sink_tags) = end(path.steps.last(), &ends.sink);
            Flow {
                id: i as i64,
                source,
                sink,
                source_tags,
                sink_tags,
                length: path.steps.len() as i64,
                steps: steps.collect(),
                ..Default::default()
            }
        })
        .collect();
    let total = shown.len() as i64;
    FlowSet { title: View::Flows.title().into(), total, shown: total, limit: total, flows: shown, ..Default::default() }
}

/// Which packages are used, gathered from single uses.
#[derive(Default)]
struct Packages(BTreeMap<String, Package>);

#[derive(Default)]
struct Package {
    kind: String,
    uses: usize,
    place: (String, i64),
}

impl Packages {
    fn add(&mut self, name: &str, kind: &str, uses: usize, file: &str, line: i64) {
        if name.trim().is_empty() {
            return;
        }
        let package = self.0.entry(name.to_string()).or_default();
        package.uses += uses;
        if package.kind.is_empty() {
            package.kind = kind.into();
        }
        if package.place.0.is_empty() {
            package.place = (file.into(), line);
        }
    }

    fn shown(self, why: &str) -> Shown {
        let mut all: Vec<(String, Package)> = self.0.into_iter().collect();
        // The packages of others come first, because the standard library is in every project.
        all.sort_by_key(|(name, p)| (p.kind == STANDARD, std::cmp::Reverse(p.uses), name.clone()));
        let rows = all.into_iter().map(|(name, p)| {
            vec![
                cell("name", name),
                cell("", p.kind),
                number(p.uses as i64),
                cell("path", p.place.0),
                number(p.place.1),
            ]
        });
        table_or(View::Packages, &["Package", "Kind", "Uses", "First used in", "Line"], rows, why)
    }
}

const STANDARD: &str = "standard library";
const NO_PACKAGES: &str = "The report lists no package that the code uses.";
const NO_CALLS: &str = "The report has no calls between functions.";
const NO_ENDPOINTS: &str = "The analyzer found no HTTP routes or other endpoints. It knows common frameworks only, \
                            so routes of others are not listed.";
const NO_CRYPTO: &str = "The analyzer found no use of cryptography.";
const NO_SIGNALS: &str = "The analyzer itself reports nothing as risky.";
const CALLS: &[&str] = &["Caller", "Calls", "File", "Line"];
const ENDPOINTS: &[&str] = &["Method", "Path", "Handler", "Access", "File", "Line"];
const RECORDS: &[&str] = &["Kind", "Severity", "Name", "Description", "File", "Line"];

/// The packages an atom's code uses.
pub fn package_uses(uses: &[Use]) -> Shown {
    let mut packages = Packages::default();
    for item in uses {
        let kind = if item.builtin { STANDARD } else { "third party" };
        let name = item.purl.as_deref().filter(|p| !p.is_empty()).unwrap_or(&item.module);
        packages.add(name, kind, 1, &item.file, item.line);
    }
    packages.shown("atom found no use of a package.")
}

/// The endpoints of an atom. Its tags say which function is a route, and with which path and
/// method, in rows of a tag, its value, the kind of node, its name, the file and the line.
pub fn atom_endpoints(tags: &ResultTable) -> Shown {
    #[derive(Default)]
    struct Route<'a> {
        methods: BTreeSet<&'a str>,
        paths: BTreeSet<&'a str>,
    }
    let mut routes: BTreeMap<(&str, i64, &str), Route> = BTreeMap::new();
    for row in &tags.rows {
        let [tag, value, _, symbol, file, line] = row.as_slice() else { continue };
        let at = (file.v.as_str(), line.v.parse().unwrap_or(0), symbol.v.as_str());
        let route = routes.entry(at).or_default();
        match tag.v.as_str() {
            "http-method" => route.methods.insert(&value.v),
            "route-path" => route.paths.insert(&value.v),
            _ => false,
        };
    }
    // The text in an annotation is tagged too, but only the function has the path.
    if routes.values().any(|r| !r.paths.is_empty()) {
        routes.retain(|_, r| !r.paths.is_empty());
    }
    let words = |set: BTreeSet<&str>| set.into_iter().collect::<Vec<_>>().join(", ");
    let rows = routes.into_iter().map(|((file, line, handler), route)| {
        let mut row = vec![cell("", words(route.methods)), cell("code", words(route.paths)), cell("name", handler), cell("", "")];
        row.extend(place_cells((file.into(), line)));
        row
    });
    table_or(View::Endpoints, ENDPOINTS, rows, NO_ENDPOINTS)
}

fn summary(rows: Vec<(&str, Value)>) -> Shown {
    let rows = rows.into_iter().filter(|(_, v)| !v.is_null() && v.as_str() != Some("")).map(|(what, value)| {
        let value = value.as_str().map_or_else(|| value.to_string(), String::from);
        vec![cell("name", what), cell("num", value)]
    });
    table_or(View::Summary, &["What", "Value"], rows, "The report has no summary.")
}

fn count(value: &Value) -> Value {
    list(value).len().into()
}

/// The first of `keys` that has a text or a number.
fn first<'a>(value: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter().map(|k| text(&value[*k])).find(|t| !t.is_empty()).unwrap_or("")
}

/// The file and line of a record in any of the reports, relative to one of `roots`.
fn place(record: &Value, roots: &[&str]) -> (String, i64) {
    let position = if record["position"].is_object() { &record["position"] } else { &record["range"]["start"] };
    let file = match first(position, &["filename"]) {
        "" => first(record, &["file_path", "filePath", "Path", "FileName", "filename"]),
        file => file,
    };
    let line = [&position["line"], &record["line"], &record["LineNumber"]];
    let line = line.into_iter().find_map(Value::as_i64).unwrap_or(0);
    (relative(file, roots), line)
}

fn relative(file: &str, roots: &[&str]) -> String {
    let below = |root: &&str| {
        let rest = file.strip_prefix(root.trim_end_matches('/'))?;
        rest.strip_prefix('/').filter(|_| !root.is_empty())
    };
    roots.iter().find_map(below).unwrap_or(file).to_string()
}

fn place_cells((file, line): (String, i64)) -> [Cell; 2] {
    [cell("path", file), number(line)]
}

/// Records of any kind, such as the findings about cryptography, as rows of [`RECORDS`].
fn records<'a>(kind: &str, section: &'a Value, roots: &[&'a str]) -> Vec<Vec<Cell>> {
    let names = [
        "name", "algorithm", "asset", "symbol", "Symbol", "Name", "path", "ruleId", "code", "title", "Kind", "id",
    ];
    let words = ["summary", "Summary", "message", "description", "Description", "family", "kind", "Cwe", "Purl"];
    list(section)
        .iter()
        .map(|record| {
            let category = first(record, &["category", "Category"]);
            let kind = if category.is_empty() { kind } else { category };
            let mut row = vec![
                cell("", kind),
                cell("", first(record, &["severity", "Severity"])),
                cell("name", first(record, &names)),
                cell("", first(record, &words)),
            ];
            row.extend(place_cells(place(record, roots)));
            row
        })
        .collect()
}

/// All sections of `crypto`, which rusi, golem and kosi write alike.
fn crypto(crypto: &Value, roots: &[&str]) -> Shown {
    let rows = crypto.as_object().into_iter().flatten().flat_map(|(kind, section)| records(kind, section, roots));
    table_or(View::Crypto, RECORDS, rows, NO_CRYPTO)
}

pub fn rusi(report: &Value, view: View) -> Shown {
    let graph = &report["call_graph"];
    match view {
        View::Summary => summary(vec![
            ("Analyzer", format!("rusi {}", text(&report["tool"]["version"])).into()),
            ("Files", report["stats"]["file_count"].clone()),
            ("Packages", report["stats"]["package_count"].clone()),
            ("Imports", report["stats"]["import_count"].clone()),
            ("Declarations", report["stats"]["declaration_count"].clone()),
            ("Uses", report["stats"]["usage_count"].clone()),
            ("Calls", count(&graph["edges"])),
            ("Endpoints", count(&report["api_endpoints"])),
            ("Data flows", count(&report["data_flow"]["slices"])),
            ("Security signals", count(&report["security_signals"])),
            ("Cryptography findings", count(&report["crypto"]["findings"])),
        ]),
        View::Calls => {
            let nodes: HashMap<&str, &Value> =
                list(&graph["nodes"]).iter().map(|n| (text(&n["id"]), n)).collect();
            let name = |id: &Value| nodes.get(text(id)).map_or("", |n| first(n, &["qualified_name", "name"]));
            let rows = list(&graph["edges"]).iter().map(|edge| {
                let called = match name(&edge["target_id"]) {
                    "" => first(edge, &["callee_text", "method"]),
                    name => name,
                };
                let file = nodes.get(text(&edge["source_id"])).map_or(String::new(), |n| place(n, &[]).0);
                call(name(&edge["source_id"]), called, (file, edge["line"].as_i64().unwrap_or(0)))
            });
            table_or(view, CALLS, rows, NO_CALLS)
        }
        View::Endpoints => {
            let rows = list(&report["api_endpoints"]).iter().map(|e| endpoint(e, "method", "path", "handler", "", &[]));
            table_or(view, ENDPOINTS, rows, NO_ENDPOINTS)
        }
        View::Packages => {
            let own: HashSet<String> =
                list(&report["modules"]).iter().map(|m| text(&m["name"]).replace('-', "_")).collect();
            let mut packages = Packages::default();
            for import in list(&report["imports"]) {
                let name = text(&import["path"]).split("::").next().unwrap_or("").trim();
                if !own.contains(name) && !matches!(name, "crate" | "self" | "super") {
                    let kind = if matches!(name, "std" | "core" | "alloc") { STANDARD } else { "crate" };
                    let (file, line) = place(import, &[]);
                    packages.add(name, kind, 1, &file, line);
                }
            }
            packages.shown(NO_PACKAGES)
        }
        View::Crypto => crypto(&report["crypto"], &[]),
        View::Signals => {
            table_or(view, RECORDS, records("signal", &report["security_signals"], &[]), NO_SIGNALS)
        }
        View::Flows => Shown::Nothing(view.title(), String::new()),
    }
}

pub fn golem(report: &Value, source_root: &str, view: View) -> Shown {
    let mut roots: Vec<&str> = list(&report["rootModules"]).iter().map(|m| text(&m["dir"])).collect();
    roots.push(source_root);
    let graph = &report["callGraph"];
    let nodes = || list(&graph["nodes"]).iter();
    match view {
        View::Summary => {
            let own: HashSet<&str> = own_functions(nodes());
            summary(vec![
                ("Analyzer", format!("golem {}", text(&report["tool"]["version"])).into()),
                ("Module", first(&report["rootModules"][0], &["path"]).into()),
                ("Files", count(&report["files"])),
                ("Imports", count(&report["imports"])),
                ("Declarations", count(&report["declarations"])),
                ("Functions of the project", own.len().into()),
                ("Functions with the packages it uses", count(&graph["nodes"])),
                ("Endpoints", count(&report["apiEndpoints"])),
                ("Data flows", count(&report["dataFlow"]["slices"])),
                ("Security signals", count(&report["securitySignals"])),
                ("Cryptography findings", count(&report["crypto"]["findings"])),
            ])
        }
        View::Calls => {
            // The graph has the standard library in it, so only calls from the project are shown.
            let own = own_functions(nodes());
            let rows = list(&graph["edges"]).iter().filter(|e| own.contains(text(&e["sourceId"]))).map(|e| {
                let caller = first(e, &["sourceName", "sourceId"]);
                // All callers are in the project, so the path of its module says nothing.
                let caller = caller.rsplit('/').next().unwrap_or(caller);
                call(caller, first(e, &["targetName", "targetId"]), place(e, &roots))
            });
            table_or(view, CALLS, rows, NO_CALLS)
        }
        View::Endpoints => {
            let rows = list(&report["apiEndpoints"]).iter().map(|e| {
                let mut row = endpoint(e, "method", "path", "handler", "", &roots);
                if row[0].v.is_empty() {
                    row[0] = cell("", text(&e["kind"]).trim_start_matches("http-"));
                }
                row
            });
            table_or(view, ENDPOINTS, rows, NO_ENDPOINTS)
        }
        View::Packages => {
            let mut packages = Packages::default();
            let kind = |v: &Value| if v["standard"] == true { STANDARD } else { "third party" };
            for import in list(&report["imports"]).iter().filter(|i| i["local"] != true) {
                let (file, line) = place(import, &roots);
                packages.add(text(&import["path"]), kind(import), 0, &file, line);
            }
            for usage in list(&report["usages"]).iter().filter(|u| u["local"] != true) {
                let (file, line) = place(usage, &roots);
                packages.add(text(&usage["packagePath"]), kind(usage), 1, &file, line);
            }
            packages.shown(NO_PACKAGES)
        }
        View::Crypto => crypto(&report["crypto"], &roots),
        View::Signals => {
            table_or(view, RECORDS, records("signal", &report["securitySignals"], &roots), NO_SIGNALS)
        }
        View::Flows => Shown::Nothing(view.title(), String::new()),
    }
}

fn own_functions<'a>(nodes: impl Iterator<Item = &'a Value>) -> HashSet<&'a str> {
    nodes.filter(|n| n["local"] == true).map(|n| text(&n["id"])).collect()
}

pub fn kosi(report: &Value, view: View) -> Shown {
    let graph = &report["callGraph"];
    match view {
        View::Summary => summary(vec![
            ("Analyzer", format!("kosi {}", text(&report["tool"]["version"])).into()),
            ("Files", count(&report["files"])),
            ("Modules", count(&report["modules"])),
            ("Imports", count(&report["imports"])),
            ("Declarations", count(&report["declarations"])),
            ("Uses", count(&report["usages"])),
            ("Calls", count(&graph["edges"])),
            ("Endpoints", count(&report["apiEndpoints"])),
            ("Data flows", count(&report["dataFlow"]["slices"])),
            ("Security signals", count(&report["securitySignals"])),
            ("Cryptography findings", count(&report["crypto"]["findings"])),
            ("Incomplete because", report["stats"]["degraded"].clone()),
        ]),
        View::Calls => {
            let nodes: HashMap<&str, &Value> =
                list(&graph["nodes"]).iter().map(|n| (text(&n["id"]), n)).collect();
            let name = |id: &Value| nodes.get(text(id)).map_or("", |n| first(n, &["canonicalName", "name"]));
            let rows = list(&graph["edges"]).iter().map(|edge| {
                let called = match name(&edge["targetId"]) {
                    "" => first(edge, &["calleeText", "method"]),
                    name => name,
                };
                let file = nodes.get(text(&edge["sourceId"])).map_or(String::new(), |n| place(n, &[]).0);
                call(name(&edge["sourceId"]), called, (file, edge["line"].as_i64().unwrap_or(0)))
            });
            table_or(view, CALLS, rows, NO_CALLS)
        }
        View::Endpoints => {
            let rows = list(&report["apiEndpoints"]).iter().map(|e| {
                let access = joined(&e["authentication"]);
                let mut row = endpoint(e, "", "pathTemplate", "handlerSymbol", &access, &[]);
                row[0] = cell("", joined(&e["httpMethod"]));
                row
            });
            table_or(view, ENDPOINTS, rows, NO_ENDPOINTS)
        }
        View::Packages => {
            let mut packages = Packages::default();
            for import in list(&report["imports"]) {
                let name = text(&import["name"]);
                // An import names a class or a function, and its package is what comes before.
                let package = match import["star"] == true {
                    true => name,
                    false => name.rsplit_once('.').map_or(name, |(package, _)| package),
                };
                let standard = ["java.", "javax.", "kotlin."].iter().any(|p| name.starts_with(p));
                let (file, line) = place(import, &[]);
                packages.add(package, if standard { STANDARD } else { "imported" }, 1, &file, line);
            }
            packages.shown(NO_PACKAGES)
        }
        View::Crypto => crypto(&report["crypto"], &[]),
        View::Signals => {
            table_or(view, RECORDS, records("signal", &report["securitySignals"], &[]), NO_SIGNALS)
        }
        View::Flows => Shown::Nothing(view.title(), String::new()),
    }
}

/// The reports of dosai: the data flows, and when they were made the methods and cryptography.
pub fn dosai(flows: &Value, methods: Option<&Value>, crypto: Option<&Value>, view: View) -> Shown {
    let none = Value::Null;
    let methods = methods.unwrap_or(&none);
    let graph = &methods["CallGraph"];
    match view {
        View::Summary => summary(vec![
            ("Analyzer", format!("dosai {}", text(&flows["Metadata"]["AnalyzerVersion"])).into()),
            ("Files", flows["Statistics"]["FilesAnalyzed"].clone()),
            ("Methods", count(&methods["Methods"])),
            ("Calls", count(&graph["Edges"])),
            ("Endpoints", count(&flows["EntryPoints"])),
            ("Data flows", count(&flows["Slices"])),
            ("Packages that input reaches", count(&flows["PackageReachability"])),
            ("Weakness candidates", count(&flows["WeaknessCandidates"])),
        ]),
        View::Calls => {
            let rows = list(&graph["Edges"]).iter().map(|edge| {
                let mut at = place(edge, &[]);
                if at.1 == 0 {
                    at.1 = edge["CallLocation"]["LineNumber"].as_i64().unwrap_or(0);
                }
                // An id is the full name with the types of its arguments and its result.
                let caller = text(&edge["SourceId"]).split('(').next().unwrap_or("");
                let caller = if caller.is_empty() { text(&edge["SourceName"]) } else { caller };
                let called = first(edge, &["TargetName", "CalledMethodName", "TargetId"]);
                call(caller, called.split('(').next().unwrap_or(""), at)
            });
            let why = match methods.is_null() {
                true => "The methods report of dosai is not there, and only it has the calls.",
                false => NO_CALLS,
            };
            table_or(view, CALLS, rows, why)
        }
        View::Endpoints => {
            let listed = match list(&methods["ApiEndpoints"]) {
                [] => list(&flows["EntryPoints"]),
                listed => listed,
            };
            let rows = listed.iter().map(|e| {
                let policies = joined(&e["AuthorizationPolicies"]);
                let access = if e["AllowAnonymous"] == true { "anonymous" } else { &policies };
                let handler = format!("{}.{}", text(&e["ClassName"]), text(&e["MethodName"]));
                let mut row = endpoint(e, "HttpMethod", "Route", "", access, &[]);
                row[2] = cell("name", handler.trim_matches('.'));
                // In an endpoint `Path` is that of the URL.
                row[4] = cell("path", first(e, &["FilePath", "FileName"]));
                if !row[1].v.starts_with('/') {
                    row[1] = cell("code", format!("/{}", row[1].v));
                }
                row
            });
            table_or(view, ENDPOINTS, rows, NO_ENDPOINTS)
        }
        View::Packages => {
            let mut packages = Packages::default();
            for used in list(&methods["Dependencies"]) {
                let (file, line) = place(used, &[]);
                packages.add(first(used, &["Purl", "Name"]), "referenced", 0, &file, line);
            }
            for used in list(&methods["MethodCalls"]).iter().filter(|c| c["IsInternal"] != true) {
                let (file, line) = place(used, &[]);
                packages.add(text(&used["Purl"]), "called", 1, &file, line);
            }
            for used in list(&flows["PackageReachability"]) {
                let (file, line) = place(&used["SourceLocations"][0], &[]);
                packages.add(text(&used["Purl"]), "reached by input", 0, &file, line);
            }
            packages.shown(NO_PACKAGES)
        }
        View::Crypto => match crypto {
            None => Shown::Nothing(view.title(), "The cryptography report of dosai is not there.".into()),
            Some(crypto) => {
                let kinds = ["Assets", "Operations", "Materials", "Protocols", "Findings"];
                let rows = kinds.iter().flat_map(|kind| records(kind, &crypto[*kind], &[]));
                table_or(view, RECORDS, rows, NO_CRYPTO)
            }
        },
        View::Signals => {
            let rows = list(&flows["WeaknessCandidates"]).iter().map(|c| {
                // `ToolsController.cs:22:9`
                let mut parts = text(&c["SinkLocation"]).split(':');
                let file = parts.next().unwrap_or("").to_string();
                let line = parts.next().and_then(|l| l.parse().ok()).unwrap_or(0);
                let mut row = vec![
                    cell("", text(&c["Cwe"])),
                    cell("", text(&c["Severity"])),
                    cell("name", text(&c["Kind"])),
                    cell("", text(&c["Summary"])),
                ];
                row.extend(place_cells((file, line)));
                row
            });
            table_or(view, RECORDS, rows, NO_SIGNALS)
        }
        View::Flows => Shown::Nothing(view.title(), String::new()),
    }
}

pub fn blint(ctx: &BlintCtx, view: View) -> Shown {
    let reports = &ctx.reports;
    let metadata = &reports.metadata.report;
    let none = Value::Null;
    let findings = reports.findings.as_ref().map_or(&none, |r| &r.report["findings"]);
    let reviews = reports.reviews.as_ref().map_or(&none, |r| &r.report["reviews"]);
    // Some formats list these apart, and others mark them among all symbols.
    let symbols = |section: &str, mark: &str| -> Vec<&Value> {
        let all = ["dynamic_symbols", "symtab_symbols"].into_iter().flat_map(|k| list(&metadata[k]));
        match list(&metadata[section]) {
            [] => all.filter(|s| s[mark] == true).collect(),
            listed => listed.iter().collect(),
        }
    };
    let components = reports.sbom.as_ref().map_or(&none, |r| &r.report["components"]);
    match view {
        View::Summary => {
            let mut rows = vec![
                ("File", first(metadata, &["name", "file_path"]).into()),
                ("Format", first(metadata, &["binary_type", "exe_type"]).into()),
                ("Processor", first(metadata, &["cpu_type", "machine_type"]).into()),
                ("Functions", count(&metadata["functions"])),
                ("Imports", symbols("imports", "is_imported").len().into()),
                ("Exports", symbols("exports", "is_exported").len().into()),
                ("Components", count(components)),
                ("Hardening findings", count(findings)),
                ("Capabilities", count(reviews)),
            ];
            let properties = metadata["security_properties"].as_object();
            rows.extend(properties.into_iter().flatten().map(|(k, v)| {
                (k.as_str(), v.as_bool().map_or_else(|| v.clone(), |on| if on { "yes" } else { "no" }.into()))
            }));
            summary(rows)
        }
        View::Calls => {
            // The calls of each function include those into libraries, which the graph leaves out.
            let functions = metadata["disassembled_functions"].as_object().into_iter().flat_map(|f| f.values());
            let mut rows: Vec<_> = functions
                .flat_map(|f| {
                    list(&f["direct_calls"]).iter().map(|c| call(text(&f["name"]), text(c), Default::default()))
                })
                .collect();
            let own = rows.is_empty().then_some(&metadata["callgraph"]);
            for graph in own.into_iter().chain(reports.extra_callgraphs.iter().map(|(_, g)| g)) {
                // An id is a number or a text.
                let names: HashMap<String, &str> =
                    list(&graph["nodes"]).iter().map(|n| (n["id"].to_string(), text(&n["name"]))).collect();
                let name = |id: &Value| names.get(&id.to_string()).map_or(text(id).to_string(), |n| n.to_string());
                rows.extend(list(&graph["edges"]).iter().map(|e| {
                    call(&name(&e["src"]), &name(&e["dst"]), Default::default())
                }));
            }
            let why = "The blint report has no calls. They need blint's disassembler, which is an extra of blint.";
            table_or(view, CALLS, rows, why)
        }
        View::Endpoints => {
            let rows: Vec<Vec<Cell>> = symbols("exports", "is_exported")
                .into_iter()
                .map(|e| match e.as_str() {
                    Some(name) => vec![cell("name", name), cell("num", "")],
                    None => vec![cell("name", text(&e["name"])), cell("num", text(&e["address"]))],
                })
                .collect();
            let why = "A binary has no HTTP routes that blint could read, and this one exports no functions.";
            if rows.is_empty() {
                return Shown::Nothing(view.title(), why.into());
            }
            let title = "Exported functions (blint reads no HTTP routes from binaries)";
            Shown::Table(table(title, &["Function", "Address"], rows))
        }
        View::Packages => {
            let mut packages = Packages::default();
            for c in list(components) {
                packages.add(first(c, &["purl", "name"]), first(c, &["type"]), 0, "", 0);
            }
            for library in list(&metadata["libraries"]).iter().chain(list(&metadata["dynamic_entries"])) {
                let needed = library["tag"].is_null() || library["tag"] == "NEEDED";
                if needed {
                    packages.add(text(&library["name"]), "linked library", 0, "", 0);
                }
            }
            packages.shown("blint found no components in the binary, and it links no libraries by name.")
        }
        View::Crypto => {
            let about = |r: &&Value| text(&r["id"]).contains("CRYPTO") || text(&r["title"]).to_lowercase().contains("crypt");
            let rows = list(reviews).iter().filter(about).map(review);
            table_or(view, RECORDS, rows, "blint found no functions for cryptography in the binary.")
        }
        View::Signals => {
            let findings = list(findings).iter().map(|f| {
                vec![
                    cell("", "hardening"),
                    cell("", text(&f["severity"])),
                    cell("name", first(f, &["title", "id"])),
                    cell("", text(&f["description"])),
                    cell("path", file_name(text(&f["filename"]))),
                    number(0),
                ]
            });
            let rows: Vec<_> = findings.chain(list(reviews).iter().map(review)).collect();
            table_or(view, RECORDS, rows, "blint reports nothing about this binary.")
        }
        View::Flows => Shown::Nothing(view.title(), String::new()),
    }
}

/// A full path without its folders. The path of a library inside an app stays as it is.
fn file_name(path: &str) -> &str {
    if path.starts_with('/') { path.rsplit('/').next().unwrap_or(path) } else { path }
}

/// A capability that blint sees in a binary, as a row of [`RECORDS`].
fn review(review: &Value) -> Vec<Cell> {
    vec![
        cell("", "capability"),
        cell("", ""),
        cell("name", first(review, &["title", "id"])),
        cell("", first(review, &["description", "summary"])),
        cell("path", file_name(text(&review["filename"]))),
        number(0),
    ]
}

fn call(caller: &str, called: &str, at: (String, i64)) -> Vec<Cell> {
    let mut row = vec![cell("name", caller), cell("code", called)];
    row.extend(place_cells(at));
    row
}

fn endpoint(e: &Value, method: &str, path: &str, handler: &str, access: &str, roots: &[&str]) -> Vec<Cell> {
    let mut row = vec![
        cell("", text(&e[method])),
        cell("code", text(&e[path])),
        cell("name", text(&e[handler])),
        cell("", access),
    ];
    row.extend(place_cells(place(e, roots)));
    row
}

fn joined(values: &Value) -> String {
    list(values).iter().map(text).collect::<Vec<_>>().join(", ")
}

/// `json` with the characters that a terminal acts on, or that are not seen, as `\u` and their
/// number, which is the same document.
pub fn escaped_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let mut units = [0; 2];
    for c in json.chars() {
        let hidden = c == '\u{7f}' || !c.is_ascii() && (c.is_control() || visible(c.encode_utf8(&mut [0; 4])) != c.to_string());
        match hidden {
            true => c.encode_utf16(&mut units).iter().for_each(|u| out.push_str(&format!("\\u{u:04x}"))),
            false => out.push(c),
        }
    }
    out
}

#[cfg(test)]
pub mod tests;
