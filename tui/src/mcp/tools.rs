//! The tools of the MCP server. They have the same names and arguments for every analyzer, so that
//! the list a client sees does not depend on the project it opens.

use super::Options;
use super::project::Project;
use crate::agent::finding::Finding;
use crate::agent::report::{self, ReportFormat, SchemaVersion, View};
use crate::agent::threat_model::ThreatModel;
use crate::agent::{self, dispatch_tool, mentor, review};
use crate::evidence::Kind;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::path::Path;
use std::sync::LazyLock;

/// The kinds `atom_query` lists.
const ATOM_KINDS: [&str; 12] = [
    "files", "methods", "externalMethods", "internalMethods", "calls", "namespaces", "annotations",
    "imports", "literals", "configFiles", "overlays", "tags",
];

/// The most findings that a scan lists at once.
const MAX_LISTED: usize = 50;

fn tool(name: &str, description: &str, properties: Value, required: &[&str], reads: bool) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": required},
        "annotations": {"readOnlyHint": reads, "destructiveHint": false, "openWorldHint": false},
    })
}

/// The tool that shows what a removal would do. It has no way to remove.
fn session_tool() -> Value {
    tool(
        "session",
        "What chennai keeps in the .chen folder of a project (list, show), and what `chennai session` \
         clear, archive or delete would remove and keep (preview_*). This tool removes nothing.",
        json!({
            "action": {"type": "string", "enum": ["list", "show", "preview_clear", "preview_archive", "preview_delete"]},
            "path": {"type": "string", "description": "The project (default: the open one)"},
        }),
        &["action"],
        true,
    )
}

pub fn definitions(options: &Options) -> Vec<Value> {
    let string = |text: &str| json!({"type": "string", "description": text});
    let number = |text: &str| json!({"type": "integer", "description": text});
    let place = |text: &str| {
        json!({
            "type": "object", "description": text, "required": ["file"],
            "properties": {
                "file": {"type": "string", "description": "Path relative to the source root"},
                "line": {"type": "integer"},
            },
        })
    };
    let mut report_finding = json!({
        "title": string("Such as 'Command injection in runReport'"),
        "severity": {"type": "string", "enum": ["Critical", "High", "Medium", "Low", "Info"]},
        "confidence": {"type": "string", "enum": ["Confirmed", "Plausible", "Low"], "description": "Before the check, which may lower it"},
        "cwe": string("Such as CWE-78"),
        "source": place("Where the untrusted input enters"),
        "sink": place("The vulnerable place. For a record of a host, give the record id as the file"),
        "sink_call": string("With an atom: regular expression for the short name of the sink's call. Chennai looks for a flow from untrusted input to it"),
        "source_call": string("With sink_call: regular expression for a call whose answer is the source, as in flows"),
        "source_tags": string("With sink_call: tags of the sources, separated by |. The default is all untrusted input"),
        "proof_ref": string("With another analyzer: the id of the slice that shows the flow. Or the id of a lead of evidence_query (E-...)"),
        "remediation": string("How to fix it"),
    });
    if options.eval {
        report_finding["proof_expr"] = string("With an atom: a data-flow expression, instead of sink_call");
    }
    let mut tools = vec![
        session_tool(),
        tool(
            "open_project",
            "Open a project, an .atom file, a binary with a blint report, or a saved BOM, and close \
             the one that was open. Findings of the session that were not exported with get_report \
             are gone after that. Says which analyzer covers it and what is missing.",
            json!({
                "path": string("Directory or file; the default is the working directory of the server"),
                "source": string("Source root, when it is not the directory of path"),
            }),
            &[],
            true,
        ),
        tool(
            "scan",
            "Open a project, analyze it when that is needed, and apply the rules of chennai to it. The \
             findings are recorded in the session with their proof, for review_finding and get_report. \
             With since it reports only what a change touches, which is how to review a pull request. \
             It writes into .chen in the project and can take minutes.",
            json!({
                "path": string("Directory of the project; the default is the working directory of the server"),
                "since": string("Only what changed since this revision left the current branch, such as origin/main. Uncommitted and new files count"),
            }),
            &[],
            false,
        ),
        tool(
            "help",
            mentor::help_tool()["description"].as_str().unwrap_or_default(),
            mentor::help_tool()["input_schema"]["properties"].clone(),
            &["topic"],
            true,
        ),
        tool("summary", "What the analysis holds: language, counts, entry points and gaps.", json!({}), &[], true),
        tool(
            "query",
            "List entities of one kind. open_project names the kinds that this project has.",
            json!({
                "kind": string("Such as methods, calls, tags, endpoints, sources, sinks, crypto or symbols"),
                "pattern": string("Filter. A regular expression for the tags and configFiles of an atom"),
                "limit": number("Rows to return"),
                "offset": number("Rows to skip, with an atom"),
            }),
            &["kind"],
            true,
        ),
        tool(
            "flows",
            "Data flows from untrusted input to dangerous calls: the evidence that input arrives. \
             Without arguments it lists the most important ones.",
            json!({
                "sink": string("Only flows to this call: a regular expression for its short name, or a text to find with an analyzer other than atom"),
                "source_tags": string("Tags of the sources, separated by |, with an atom"),
                "source_call": string("With sink and an atom: start at the answer of this call, a regular expression for its short name or its code. A flow does not lead through a request to an AI model or another service, so begin there. When nothing comes back, name the expression that reads the answer, such as .*choices.*content"),
                "sink_tags": string("Tags of the sinks, separated by |, with an atom and without sink"),
                "passes_through": string("Only flows with this text in a step, with an atom and without sink"),
                "not_through": string("Leave out flows with this text in a step, such as a call, with an atom and without sink. It does not show that the call is enough"),
                "limit": number("Flows to return"),
                "offset": number("Flows to skip, with an atom"),
            }),
            &[],
            true,
        ),
        tool(
            "callsites",
            "Where a function is called, not where it is declared.",
            json!({"name": string("Regular expression for its short name, or a text with an analyzer other than atom"), "limit": number("Rows to return")}),
            &["name"],
            true,
        ),
        tool(
            "callgraph",
            "Who calls a method, or what it calls.",
            json!({
                "name": string("Regular expression for its name, or a text with an analyzer other than atom"),
                "direction": {"type": "string", "enum": ["callers", "callees"], "description": "With an atom; the default is callers"},
                "limit": number("Rows to return"),
            }),
            &["name"],
            true,
        ),
        tool(
            "guards",
            "With an atom: the conditions a call depends on, each with the value it has where the call \
             is reached, and the calls that always run before it. Give code or name. Use it to look for \
             a missing check.",
            json!({
                "code": string("Regular expression for the code of the call, such as .*executeQuery.*"),
                "name": string("Regular expression for the short name of the call"),
                "relation": {"type": "string", "enum": ["controlledBy", "dominatedBy"], "description": "The default is controlledBy"},
                "limit": number("Calls to return"),
            }),
            &[],
            true,
        ),
        tool(
            "trace_back",
            "With an atom: work backwards from a dangerous call. Every path to it from untrusted input, \
             with each check and change of the value from the sink back to the source, the code of the \
             project's functions that check or change it, the quote context, and where a value is changed \
             after its check. It gives facts and no verdict. Give sink, or file and line.",
            json!({
                "sink": string("Short name of the sink's call, such as execute"),
                "name": string("The same as sink, which callsites calls name"),
                "file": string("File of the sink, relative to the source root"),
                "line": number("Line of the sink"),
                "source_tags": string("Tags of the sources, separated by |"),
                "all": {"type": "boolean", "description": "Also list steps that neither check nor change the value"},
                "limit": number("Paths to show, 5 by default"),
                "offset": number("Paths to skip"),
            }),
            &[],
            true,
        ),
        tool(
            "access_map",
            "With an atom: the routes with their protections and data operations, and where similar \
             routes differ, such as one that lacks the check its siblings have. The differences are \
             leads to read and not findings.",
            json!({
                "path": string("Only routes whose path or handler has this text"),
                "limit": number("Routes to list, 30 by default"),
                "offset": number("Routes to skip"),
            }),
            &[],
            true,
        ),
        tool(
            "detail",
            "Everything about one method, call, file or declaration.",
            json!({
                "name": string("Full name of a method or declaration, path of a file, or code of a call"),
                "kind": {"type": "string", "enum": ["files", "methods", "calls"], "description": "With an atom; the default is methods"},
                "file": string("With kind calls: the file of the call"),
                "line": number("With kind calls: its line"),
            }),
            &["name"],
            true,
        ),
        tool(
            "bom_query",
            "Components of the project's SBOM.",
            json!({"query": string("Name, version, purl or license"), "type_filter": string("Such as library or cryptographic-asset")}),
            &[],
            true,
        ),
        tool(
            "package_uses",
            "Where the project uses its third-party packages, with file, line and the member used, from an \
             atom. Without arguments, the packages with their number of uses. No use found does not prove \
             that a package is unused.",
            json!({
                "package": string("A module, package name or purl, such as lodash or pkg:npm/lodash"),
                "file": string("Only the uses in this file"),
                "include_builtins": {"type": "boolean", "description": "Also list the language's standard library"},
                "limit": number("Lines to show, up to 200"),
            }),
            &[],
            true,
        ),
        tool(
            "evidence_query",
            "Records that BOM tools made about cryptography, services, AI components, packages and \
             hosts. A lead is a place to look at and not a finding. Digests and key material are removed.",
            json!({
                "kind": {"type": "string", "enum": Kind::NAMES},
                "leads_only": {"type": "boolean", "description": "Only records that a rule matched"},
                "query": string("Text to find"),
                "limit": number("Records to return, up to 100"),
            }),
            &[],
            true,
        ),
        tool(
            "report_finding",
            "Have a claimed weakness checked and record it in this session. The answer is proven (the \
             analyzer shows it at the claimed place), mismatch (it shows something else), refuted (it \
             found nothing), error, or not assessed (nothing could check it). Only a proven finding \
             may be called confirmed. A data flow proves injection-like weaknesses only.",
            report_finding,
            &["title", "severity", "confidence", "source", "sink"],
            false,
        ),
        tool(
            "get_findings",
            "The findings of this session. With an id, only the claim and its proof, without the \
             words of whoever reported it, for an independent review.",
            json!({"id": string("Id of one finding")}),
            &[],
            true,
        ),
        tool("review_finding", REVIEW, review_properties(), &["finding_id", "verdict", "reason"], false),
        tool(
            "get_report",
            "The report as text. Nothing is written to disk.",
            json!({
                "format": {"type": "string", "enum": ["markdown", "detailed", "json", "sarif", "vdr"], "description": "The default is markdown"},
                "from": {"type": "string", "enum": ["session", "saved"], "description": "This session, which is the default, or the report.json that `chennai audit` saved for the project"},
            }),
            &[],
            true,
        ),
    ];
    if !options.analysis {
        tools.retain(|tool| tool["name"] != "scan");
    }
    if options.exploits {
        tools.push(prove_tool("prove_finding", agent::tools::run_reproducer_tool()));
        tools.push(prove_tool("prove_bypass", agent::tools::run_bypass_tool()));
        tools.push(prove_tool("prove_access", agent::tools::run_access_tool()));
    }
    for fuzz in crate::fuzz::client::tools(options.fuzz) {
        let name = fuzz["name"].as_str().unwrap_or_default();
        let required: Vec<&str> = fuzz["input_schema"]["required"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let reads = matches!(name, "fuzz_targets" | "fuzz_results");
        tools.push(tool(name, fuzz["description"].as_str().unwrap_or_default(), fuzz["input_schema"]["properties"].clone(), &required, reads));
    }
    if options.eval {
        let mut evaluate = tool(
            "evaluate",
            "Run a chen DSL expression on the open atom, such as \
             atom.method.name(\"main\").caller. The DSL is a full Scala REPL, so the person has to agree \
             to what it runs.",
            json!({
                "expr": string("The expression"),
                "flows": {"type": "boolean", "description": "The expression gives data flows, as reachableByFlows does"},
            }),
            &["expr"],
            false,
        );
        evaluate["annotations"]["destructiveHint"] = json!(true);
        evaluate["annotations"]["openWorldHint"] = json!(true);
        tools.push(evaluate);
    }
    tools
}

/// A proof of the reproducer as a tool of the server, for a finding that the session recorded.
fn prove_tool(name: &str, agent_tool: Value) -> Value {
    let mut properties = agent_tool["input_schema"]["properties"].clone();
    properties["finding_id"] = json!({"type": "string", "description": "Id of a finding of this session"});
    properties["image"] = json!({
        "type": "string",
        "description": "One of the local images that the answer lists. The default is the first",
    });
    let required: Vec<&str> = agent_tool["input_schema"]["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let description = format!(
        "{} The finding must be recorded with report_finding first. It runs your test in containers \
         and writes its files below .chen in the project. The target is only the mounted project, \
         never an address.",
        agent_tool["description"].as_str().unwrap_or_default()
    );
    tool(name, &description, properties, &required, false)
}

const REVIEW: &str = "Record the verdict on a finding after trying to disprove it from the code. A \
refutation needs a ground and at least one citation of a file and line that exist. An agent other \
than the one that reported the finding should do this.";

fn review_properties() -> Value {
    agent::tools::review_finding_tool()["input_schema"]["properties"].clone()
}

/// The kinds that `query` accepts for the open project.
pub fn query_kinds(project: &Project) -> Vec<String> {
    if project.ctx.engine.is_some() {
        return ATOM_KINDS.iter().map(ToString::to_string).collect();
    }
    let Some(backend) = &project.ctx.backend else {
        return Vec::new();
    };
    let prefix = format!("{}_", backend.backend_name());
    let mut kinds = Vec::new();
    for tool in backend.tool_definitions() {
        let listed = &tool["input_schema"]["properties"]["kind"]["enum"];
        kinds.extend(listed.as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from));
        // The other tools of a backend are kinds of their own.
        if let Some(kind) = tool["name"].as_str().and_then(|n| n.strip_prefix(&prefix))
            && !["query", "summary", "detail"].contains(&kind)
        {
            kinds.push(kind.to_string());
        }
    }
    kinds.sort();
    kinds.dedup();
    kinds
}

pub fn run(project: &Project, name: &str, input: &Value) -> Result<String, String> {
    match name {
        "help" => {
            let source = mentor::Source::from(project.ctx.engine.is_some(), project.ctx.backend.as_ref().map(|b| b.backend_name()));
            mentor::help(source, input).map(|text| own_names(&text))
        }
        "package_uses" => package_uses(project, input),
        "bom_query" | "evidence_query" => dispatch(project, name, input.clone()),
        "report_finding" => report_finding(project, input),
        "get_findings" => get_findings(project, input["id"].as_str()),
        "review_finding" => review::record(&project.ctx, input),
        "get_report" => get_report(project, input),
        "summary" if project.ctx.engine.is_none() && project.ctx.backend.is_none() => {
            Ok("There is no analysis of this project, only what evidence_query and bom_query give.".into())
        }
        _ => {
            let (tool, input) = translate(project, name, input)?;
            dispatch(project, &tool, input)
        }
    }
}

/// Answered from a saved slice when the server may not run analyzers.
fn package_uses(project: &Project, input: &Value) -> Result<String, String> {
    let atom = project.ctx.engine.as_ref().and_then(|e| e.lock().unwrap().atom.clone());
    let Some(atom) = atom else {
        return Err("package_uses needs an atom; bom_query lists the packages of this project".into());
    };
    let reports = project.ctx.reports_dir.as_deref().unwrap_or(Path::new("."));
    if !project.analysis && crate::bom::uses::saved(&atom, reports).is_none() {
        return Err("the uses of packages were not listed for this atom yet, and this server may not start \
                    analyzers. The person who starts it can run `chennai analyze <project>` or add --allow-analysis"
            .into());
    }
    dispatch(project, "atom_package_uses", input.clone())
}

fn dispatch(project: &Project, tool: &str, input: Value) -> Result<String, String> {
    let result = dispatch_tool(&project.ctx.tool_env(), "mcp", tool, &input);
    let text = own_names(&result.content);
    if result.is_error { Err(text) } else { Ok(text) }
}

/// Hints in a result name the tools of the standalone agent. Give them the names used here.
fn own_names(text: &str) -> String {
    static NAMES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:atom|golem|rusi|kosi|dosai|blint)_(summary|query|flows_through|flows|reaches|callsites|callgraph|controlflow|trace_back|access_map|detail|dsl_eval)\b")
            .expect("valid pattern")
    });
    let own = |found: &regex::Captures<'_>| match &found[1] {
        "flows_through" | "reaches" => "flows".to_string(),
        "controlflow" => "guards".into(),
        "dsl_eval" => "evaluate".into(),
        same => same.into(),
    };
    let text = text.replace(mentor::HELP, "help").replace("atom_package_uses", "package_uses");
    let text = text.replace("atom_reaches {name:", "flows {sink:").replace(" (or atom_flows_through)", "");
    NAMES.replace_all(&text, own).into_owned()
}

/// The tool of the open analyzer that answers a call, and its arguments.
fn translate(project: &Project, name: &str, input: &Value) -> Result<(String, Value), String> {
    let text = |key: &str| input[key].as_str().filter(|s| !s.is_empty());
    let mut args = Map::new();
    let mut copy = |from: &str, to: &str| {
        if let Some(value) = input.get(from) {
            args.insert(to.into(), value.clone());
        }
    };
    if project.ctx.engine.is_some() {
        copy("limit", "limit");
        copy("offset", "offset");
        let tool = match name {
            "summary" => "atom_summary",
            "query" => {
                let kind = text("kind").unwrap_or_default();
                if !ATOM_KINDS.contains(&kind) {
                    return Err(format!("the kinds here are {}", ATOM_KINDS.join(", ")));
                }
                copy("kind", "kind");
                copy("pattern", "pattern");
                "atom_query"
            }
            "flows" if text("sink").is_some() => {
                if let Some(name) = ["sink_tags", "passes_through", "not_through"].into_iter().find(|n| text(n).is_some()) {
                    return Err(format!("{name} cannot be used together with sink"));
                }
                copy("sink", "name");
                copy("source_tags", "sourceTags");
                copy("source_call", "sourceCall");
                args.remove("offset");
                "atom_reaches"
            }
            "flows" => {
                let through = text("passes_through").is_some() || text("not_through").is_some();
                copy("passes_through", "passesThrough");
                copy("not_through", "doesNotPassThrough");
                if !through {
                    copy("source_tags", "sourceTags");
                    copy("sink_tags", "sinkTags");
                }
                args.insert("preset".into(), json!("reachables"));
                if through { "atom_flows_through" } else { "atom_flows" }
            }
            "callsites" => {
                copy("name", "name");
                "atom_callsites"
            }
            "callgraph" => {
                copy("name", "name");
                args.insert("direction".into(), json!(text("direction").unwrap_or("callers")));
                "atom_callgraph"
            }
            "guards" => {
                if text("code").is_none() && text("name").is_none() {
                    return Err("guards needs code or name".into());
                }
                copy("code", "code");
                copy("name", "name");
                args.insert("relation".into(), json!(text("relation").unwrap_or("controlledBy")));
                "atom_controlflow"
            }
            "trace_back" => {
                copy("name", "name");
                copy("sink", "name");
                copy("file", "file");
                copy("line", "line");
                copy("source_tags", "sourceTags");
                copy("all", "all");
                "atom_trace_back"
            }
            "access_map" => {
                copy("path", "path");
                "atom_access_map"
            }
            "detail" => {
                copy("name", "key");
                copy("file", "file");
                copy("line", "line");
                args.insert("kind".into(), json!(text("kind").unwrap_or("methods")));
                "atom_detail"
            }
            "evaluate" => {
                copy("expr", "expr");
                if input["flows"] == true { "atom_flows" } else { "atom_dsl_eval" }
            }
            _ => return Err(format!("unknown tool {name}")),
        };
        return Ok((tool.into(), Value::Object(args)));
    }

    let Some(backend) = &project.ctx.backend else {
        return Err("there is no analysis of this project; open_project says how to get one".into());
    };
    copy("limit", "limit");
    let kinds = query_kinds(project);
    let kind = match name {
        "summary" => "summary",
        "query" => {
            copy("pattern", "pattern");
            text("kind").filter(|k| kinds.iter().any(|kind| kind == k)).ok_or_else(|| {
                format!("the kinds here are {}", kinds.join(", "))
            })?
        }
        "flows" => {
            // An argument that is dropped would make all flows look like those that were asked for.
            let atom_only = ["source_tags", "source_call", "sink_tags", "passes_through", "not_through"];
            if let Some(name) = atom_only.into_iter().find(|name| text(name).is_some()) {
                return Err(format!(
                    "{name} needs an atom, and this project was analyzed with {}; sink takes a text to find in the flows",
                    backend.backend_name()
                ));
            }
            copy("sink", "pattern");
            match text("sink") {
                Some(_) if kinds.iter().any(|k| k == "dataflow") => "dataflow",
                _ => "flows",
            }
        }
        "callsites" | "callgraph" => {
            copy("name", "pattern");
            "callgraph"
        }
        "detail" => {
            copy("name", "name");
            copy("name", "pattern");
            "detail"
        }
        _ => {
            let analyzer = backend.backend_name();
            let instead = match name {
                "trace_back" => ". Use flows for the paths, and detail or your own reading for the checks on them",
                "access_map" => ". Use query with kind endpoints, where the analyzer lists them, and read each handler",
                "guards" => ". Read the function with detail or your own tools",
                _ => "",
            };
            return Err(format!("{name} needs an atom, and this project was analyzed with {analyzer}{instead}"));
        }
    };
    if kind != "summary" {
        args.insert("kind".into(), json!(kind));
    }
    let command = if ["summary", "detail"].contains(&kind) { kind } else { "query" };
    Ok((format!("{}_{command}", backend.backend_name()), Value::Object(args)))
}

fn report_finding(project: &Project, input: &Value) -> Result<String, String> {
    let mut input = input.clone();
    let sink_call = input["sink_call"].as_str().map(String::from);
    if let (Some(call), None, true) = (sink_call, input.get("proof_expr"), project.ctx.engine.is_some()) {
        let claim = json!({"name": call, "sourceTags": input["source_tags"], "sourceCall": input["source_call"]});
        input["proof_expr"] = json!(agent::build_reaches_expr(&claim)?.0);
    }
    let answer = dispatch(project, "report_finding", input)?;
    let model = project.ctx.source_root.as_deref().and_then(|root| ThreatModel::load(Path::new(root)));
    let Some(model) = model else {
        return Ok(answer);
    };
    let refuted = review::apply_scope_rules(&project.ctx, &model);
    project.ctx.run.lock().unwrap().threat_model = Some(model.info());
    Ok(if refuted > 0 {
        format!("{answer}\nThe project's threat model puts it out of scope, so it is not asserted.")
    } else {
        answer
    })
}

/// The asserted findings one a line, and how many others there are.
pub fn asserted(project: &Project) -> String {
    let findings = project.ctx.findings.lock().unwrap();
    let (asserted, others): (Vec<_>, Vec<_>) = findings.findings.iter().partition(|f| f.asserted);
    let mut lines = vec![format!(
        "{} asserted finding(s), and {} not asserted. get_findings lists all, and with an id it shows one with its path.",
        asserted.len(),
        others.len()
    )];
    lines.extend(asserted.iter().take(MAX_LISTED).map(|f| {
        let line = f.sink.line.map(|l| format!(":{l}")).unwrap_or_default();
        format!("{} at {}{line}", row(f), agent::markdown::inline(&f.sink.file))
    }));
    if asserted.len() > MAX_LISTED {
        lines.push(format!("and {} more", asserted.len() - MAX_LISTED));
    }
    lines.join("\n")
}

fn row(f: &Finding) -> String {
    let review = f.review.as_ref().map_or("not reviewed".into(), |r| {
        let unverified = if f.disputed() { " (not verified)" } else { "" };
        format!("review: {:?}{unverified}", r.verdict)
    });
    format!(
        "{} {:?} {} {}: {}, {}, {review}",
        f.id,
        f.severity,
        f.cwe.as_deref().unwrap_or("no CWE"),
        agent::markdown::inline(&f.title),
        f.proof.state.words(),
        if f.asserted { "asserted" } else { "not asserted" },
    )
}

fn get_findings(project: &Project, id: Option<&str>) -> Result<String, String> {
    let findings = project.ctx.findings.lock().unwrap();
    if let Some(id) = id {
        let finding = findings.findings.iter().find(|f| f.id == id).ok_or(format!("there is no finding {id}"))?;
        let claim = review::claim_json(project.ctx.source_root.as_deref(), finding);
        return serde_json::to_string_pretty(&claim).map_err(|e| e.to_string());
    }
    if findings.findings.is_empty() {
        return Ok("No finding was recorded in this session.".into());
    }
    let rows = findings.findings.iter().map(row);
    Ok(rows.collect::<Vec<_>>().join("\n"))
}

fn get_report(project: &Project, input: &Value) -> Result<String, String> {
    let reports_dir = project.ctx.reports_dir.as_deref().unwrap_or(Path::new("."));
    let (report, document) = if input["from"] == "saved" {
        report::Report::read(&reports_dir.join("report.json"))?
    } else {
        let path = project.path.to_string_lossy();
        let outcome = project.scanned.map(|status| {
            let findings = project.ctx.findings.lock().unwrap();
            crate::scan::run::outcome(status, findings.findings.len(), findings.confirmed_count())
        });
        let document = report::render(SchemaVersion::V2, &project.ctx, "mcp", Some(&path), outcome.as_ref());
        (report::Report::parse(document.clone())?, document)
    };
    let format = match input["format"].as_str().unwrap_or("markdown") {
        "json" => return serde_json::to_string_pretty(&document).map_err(|e| e.to_string()),
        "detailed" => ReportFormat::Detailed,
        "sarif" => ReportFormat::Sarif,
        "vdr" => ReportFormat::Vdr,
        _ => ReportFormat::Short,
    };
    let source = project.ctx.source_root.as_deref().map(Path::new);
    let root = agent::export::root_component(&[Some(reports_dir), source]);
    let files = report::render_files(&report, format, &View::default(), root.as_ref(), None)?;
    Ok(files.into_iter().map(|(_, text)| text).collect::<Vec<_>>().join("\n"))
}
