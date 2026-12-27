//! `facts`: whether chennai shows what a model needs to judge a check or a route, without a model.
//!
//! For each `[[weak_check]]` the engine command `trace` has to hold the check, with its code, among
//! the steps of a path to the sink. For each `[[access]]` the engine command `access` has to hold the
//! route with what sets it apart, and the MCP tool `access_map` has to name it as a lead. In the
//! repaired copy of a case the tool has to name no lead for that route.
//!
//! The facts are read from the JSON of the engine, so the layout of the Markdown does not matter.
//! Only which routes are leads is read from the text of the tool.

use crate::corpus::{AccessFlaw, AccessKind, CorpusCase, WeakCheck};
use crate::run::{build, copy_tree};
use crate::scoring::same_file;
use clap::Args;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

/// The longest wait for one answer. The first one of the engine loads the graph.
const PATIENCE: Duration = Duration::from_secs(600);

#[derive(Args, Debug)]
pub struct FactsArgs {
    /// Corpus root directory.
    #[arg(long, default_value = "./corpus")]
    corpus: PathBuf,
    /// Check only this case and its repaired copy. Repeatable.
    #[arg(long = "case", value_name = "NAME")]
    cases: Vec<String>,
    /// Path to chennai binary (default: chennai on PATH).
    #[arg(long, default_value = "chennai")]
    chennai: PathBuf,
    /// Path to the engine (default: CHENNAI_ENGINE, else chennai-engine on PATH).
    #[arg(long)]
    engine: Option<PathBuf>,
}

/// One thing that had to be shown, and why it was not.
struct Fact {
    case: String,
    label: String,
    outcome: Result<(), String>,
}

pub fn run(args: &FactsArgs) -> Result<(), Box<dyn std::error::Error>> {
    let cases = CorpusCase::select(&args.corpus, &args.cases)?;
    let engine = args
        .engine
        .clone()
        .or_else(|| std::env::var_os("CHENNAI_ENGINE").map(PathBuf::from))
        .unwrap_or_else(|| "chennai-engine".into());
    // A relative path to a program would be resolved against the directory of the case.
    let resolved = |program: &Path| match program.components().count() {
        1 => Ok(program.to_path_buf()),
        _ => std::path::absolute(program),
    };
    let programs = Programs { chennai: resolved(&args.chennai)?, engine: resolved(&engine)? };

    let mut facts = Vec::new();
    for case in &cases {
        let labelled = match &case.fixed_of {
            Some(name) => cases.iter().find(|c| &c.name == name),
            None => Some(case),
        };
        // The weak checks of a case say nothing about its repaired copy, which has other code.
        let Some(labelled) = labelled.filter(|c| {
            !c.access.is_empty() || (case.fixed_of.is_none() && !c.weak_check.is_empty())
        }) else {
            continue;
        };
        eprintln!("[facts] {}", case.name);
        facts.extend(check_case(&programs, &args.corpus, case, labelled));
    }
    if facts.is_empty() {
        return Err("no case that was selected has labels".into());
    }
    for fact in &facts {
        match &fact.outcome {
            Ok(()) => println!("ok      {} {}", fact.case, fact.label),
            Err(why) => println!("FAILED  {} {}: {why}", fact.case, fact.label),
        }
    }
    let held = facts.iter().filter(|f| f.outcome.is_ok()).count();
    println!("{held} of {} facts hold", facts.len());
    match held == facts.len() {
        true => Ok(()),
        false => Err("not every fact holds".into()),
    }
}

struct Programs {
    chennai: PathBuf,
    engine: PathBuf,
}

/// What the two programs said about one case. An error stands for every fact that needed it.
struct Answers {
    traces: Vec<Result<Value, String>>,
    routes: Result<Value, String>,
    map: Result<String, String>,
}

/// The facts of `case`, by the labels of `labelled`, which is the case itself or the one it repairs.
fn check_case(programs: &Programs, corpus: &Path, case: &CorpusCase, labelled: &CorpusCase) -> Vec<Fact> {
    let repaired = case.fixed_of.is_some();
    let checks: &[WeakCheck] = if repaired { &[] } else { &labelled.weak_check };
    let fact = |label: String, outcome| Fact { case: case.name.clone(), label, outcome };
    let answers = ask(programs, corpus, case, checks, !labelled.access.is_empty());
    let answers = match answers {
        Ok(answers) => answers,
        Err(why) => return vec![fact("could not be analyzed".into(), Err(why))],
    };
    let mut facts = Vec::new();
    for (check, data) in checks.iter().zip(answers.traces) {
        let label = format!("trace_back shows the check at {}:{}", check.file, check.line);
        let outcome = data.and_then(|data| {
            let path = corpus.join(&case.name).join(&check.file);
            let source = std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            trace_fact(check, &source, &data)
        });
        facts.push(fact(label, outcome));
    }
    for flaw in &labelled.access {
        if repaired {
            let outcome = answers.routes.clone().and_then(|data| {
                no_lead(flaw, &data, &answers.map.clone()?)
            });
            facts.push(fact(format!("access_map gives no lead for {}", flaw.route), outcome));
            continue;
        }
        let shown = answers.routes.clone().and_then(|data| access_fact(flaw, &data));
        facts.push(fact(format!("access shows {}", flaw.route), shown));
        // No comparison of routes shows what a route takes from the request on its own.
        if flaw.kind != AccessKind::Logic {
            let outcome = answers
                .routes
                .clone()
                .and_then(|data| lead(flaw, &data, &answers.map.clone()?));
            facts.push(fact(format!("access_map names {} as a lead", flaw.route), outcome));
        }
    }
    facts
}

/// Build the atom in a copy of the sources, ask the engine, and then `chennai mcp`.
fn ask(
    programs: &Programs,
    corpus: &Path,
    case: &CorpusCase,
    checks: &[WeakCheck],
    access: bool,
) -> Result<Answers, String> {
    let scratch = tempfile::Builder::new()
        .prefix("job-")
        .tempdir()
        .map_err(|e| format!("temporary directory: {e}"))?;
    let project = scratch.path().join("project");
    copy_tree(&corpus.join(&case.name).join("src"), &project.join("src"))?;
    build(case, &project)?;
    let atom = project.join("app.atom");

    let mut engine = Session::start(Command::new(&programs.engine).arg("--serve"), &project)?;
    engine.engine("open", json!({"path": atom, "sourceRoot": project}))?;
    let traces = checks
        .iter()
        .map(|check| {
            let sink = json!({"file": check.file, "line": check.sink_line});
            engine.engine("trace", json!({"sink": sink, "take": 100, "limit": 100}))
        })
        .collect();
    let routes = match access {
        true => engine.engine("access", json!({})),
        false => Err("not asked".into()),
    };
    // The engine locks the atom, so it has to end before another one opens it.
    drop(engine);

    let map = match access {
        true => access_map(programs, &project, &atom),
        false => Err("not asked".into()),
    };
    Ok(Answers { traces, routes, map })
}

/// The text of the MCP tool `access_map`.
fn access_map(programs: &Programs, project: &Path, atom: &Path) -> Result<String, String> {
    let mut command = Command::new(&programs.chennai);
    command.arg("mcp").arg("--engine").arg(&programs.engine);
    let mut server = Session::start(&mut command, project)?;
    let client = json!({"name": "chennai-bench", "version": env!("CARGO_PKG_VERSION")});
    let hello = json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": client});
    server.rpc("initialize", hello)?;
    server.tool("open_project", json!({"path": atom, "source": project}))?;
    server.tool("access_map", json!({}))
}

/// A program that answers one line of JSON for each line that it is given.
struct Session {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    id: u64,
}

impl Session {
    fn start(command: &mut Command, directory: &Path) -> Result<Session, String> {
        let program = command.get_program().to_string_lossy().into_owned();
        let mut child = command
            .current_dir(directory)
            .env("PWD", directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("start {program}: {e}"))?;
        let stdin = child.stdin.take().expect("piped");
        let stdout = child.stdout.take().expect("piped");
        let (send, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Session { child, stdin, lines, id: 0 })
    }

    /// Send a message with the next id and give the reply that has it.
    fn exchange(&mut self, mut message: Value) -> Result<Value, String> {
        self.id += 1;
        message["id"] = json!(self.id);
        writeln!(self.stdin, "{message}")
            .and_then(|()| self.stdin.flush())
            .map_err(|e| format!("the program ended: {e}"))?;
        loop {
            let line = self
                .lines
                .recv_timeout(PATIENCE)
                .map_err(|e| format!("no answer: {e}"))?;
            if let Ok(reply) = serde_json::from_str::<Value>(&line)
                && reply["id"] == json!(self.id)
            {
                return Ok(reply);
            }
        }
    }

    fn engine(&mut self, command: &str, args: Value) -> Result<Value, String> {
        let reply = self.exchange(json!({"cmd": command, "args": args}))?;
        match reply["ok"].as_bool() {
            Some(true) => Ok(reply["data"].clone()),
            _ => Err(format!("the engine command {command} failed: {}", reply["error"])),
        }
    }

    fn rpc(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let reply = self.exchange(json!({"jsonrpc": "2.0", "method": method, "params": params}))?;
        match reply.get("error") {
            Some(error) => Err(format!("{method} failed: {error}")),
            None => Ok(reply["result"].clone()),
        }
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Result<String, String> {
        let result = self.rpc("tools/call", json!({"name": name, "arguments": arguments}))?;
        let text: Vec<&str> = result["content"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|part| part["text"].as_str())
            .collect();
        let text = text.join("\n");
        match result["isError"] == json!(true) {
            true => Err(format!("{name} failed: {text}")),
            false => Ok(text),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn items(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn at(value: &Value, file: &str) -> bool {
    same_file(text(&value["file"]), file)
}

/// Code without its white space, which the engine does not keep as the source has it.
fn squeezed(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Whether a step shows the check: it stands on the line of the check, or it gives the code of the
/// function that holds that line.
fn shows(step: &Value, check: &WeakCheck, line: &str) -> bool {
    let line = squeezed(line);
    let line_number = u64::from(check.line);
    let code = squeezed(text(&step["code"]));
    let here = at(step, &check.file)
        && step["line"].as_u64() == Some(line_number)
        && !code.is_empty()
        && (line.contains(&code) || code.contains(&line));
    let holds_it = |definition: &Value| {
        at(definition, &check.file)
            && definition["line"].as_u64().is_some_and(|first| first <= line_number)
            && definition["endLine"].as_u64().is_some_and(|last| last >= line_number)
            && squeezed(text(&definition["code"])).contains(&line)
    };
    here || holds_it(&step["definition"])
        || items(&step["calls"]).iter().any(|call| holds_it(&call["definition"]))
}

/// The check of the label is among the steps of a path, in an order that can be read, and if it
/// names a later change, the step of the check says that it comes after it.
fn trace_fact(check: &WeakCheck, source: &str, data: &Value) -> Result<(), String> {
    let line = source
        .lines()
        .nth(check.line as usize - 1)
        .ok_or_else(|| format!("{} has no line {}", check.file, check.line))?
        .trim();
    if data["calls"].as_u64() == Some(0) {
        return Err("no call matches the sink".into());
    }
    let traces = items(&data["traces"]);
    if traces.is_empty() {
        return Err(format!("there is no path to the sink; unreached: {}", data["unreached"]));
    }
    let mut why = format!("no step of {} path(s) shows `{line}`", traces.len());
    for trace in traces {
        let steps = items(&trace["steps"]);
        let orders: Option<Vec<u64>> = steps.iter().map(|s| s["order"].as_u64()).collect();
        let Some(orders) = orders.filter(|o| o.windows(2).all(|w| w[0] < w[1])) else {
            why = "the steps of a path have no order that rises from the sink".into();
            continue;
        };
        for (step, order) in steps.iter().zip(&orders) {
            let role = text(&step["role"]);
            if !matches!(role, "check" | "change") || !shows(step, check, line) {
                continue;
            }
            let Some(changed) = check.changed_after else {
                return Ok(());
            };
            let later = items(&step["changesAfter"]).iter().filter_map(Value::as_u64);
            let found = later.filter(|later| later < order).any(|later| {
                steps.iter().any(|s| {
                    s["order"].as_u64() == Some(later)
                        && s["role"] == "change"
                        && at(s, &check.file)
                        && s["line"].as_u64() == Some(u64::from(changed))
                })
            });
            if found {
                return Ok(());
            }
            why = format!("the check does not say that the value is changed at line {changed} after it");
        }
    }
    Err(why)
}

/// A path with each parameter written as `*`, whatever the framework writes.
fn pattern(path: &str) -> String {
    let parts: Vec<&str> = path
        .split('/')
        .map(|part| {
            let parameter = part.starts_with(':')
                || (part.starts_with('{') && part.ends_with('}'))
                || (part.starts_with('<') && part.ends_with('>'));
            if parameter { "*" } else { part }
        })
        .collect();
    let joined = parts.join("/");
    match joined.trim_end_matches('/') {
        "" => "/".into(),
        trimmed => trimmed.into(),
    }
}

fn is_route(route: &Value, method: &str, path: &str) -> bool {
    let same = route["method"].as_str().is_none_or(|m| m.eq_ignore_ascii_case(method));
    same && route["path"].as_str().is_some_and(|p| pattern(p) == pattern(path))
}

/// Which route of `access` a label means: the one with its method and path, else the one that is
/// declared at its place.
fn route_of(data: &Value, route: &str, place: Option<(&str, u32)>) -> Result<usize, String> {
    let routes = items(&data["routes"]);
    let (method, path) = route.split_once(' ').unwrap_or(("", route));
    let by_path = routes.iter().position(|r| is_route(r, method, path));
    let by_place = place.and_then(|(file, line)| {
        routes.iter().position(|r| {
            let near = r["line"].as_u64().is_some_and(|l| l.abs_diff(u64::from(line)) <= 2);
            r["path"].is_null() && at(r, file) && near
        })
    });
    by_path.or(by_place).ok_or_else(|| {
        format!("{route} is not among {} route(s); unknown: {}", routes.len(), data["unknown"])
    })
}

/// The names of the protections of a route.
fn protections(route: &Value) -> BTreeSet<&str> {
    items(&route["protections"]).iter().map(|p| text(&p["name"])).collect()
}

fn operations(route: &Value, test: impl Fn(&Value) -> bool) -> bool {
    items(&route["operations"]).iter().any(test)
}

/// The route is there with what sets it apart, and so is the one that does it right.
fn access_fact(flaw: &AccessFlaw, data: &Value) -> Result<(), String> {
    let routes = items(&data["routes"]);
    let route = &routes[route_of(data, &flaw.route, Some((&flaw.file, flaw.line)))?];
    let sibling = match &flaw.sibling {
        Some(name) => Some(&routes[route_of(data, name, None)?]),
        None => None,
    };
    let need = |holds: bool, what: &str| holds.then_some(()).ok_or_else(|| what.to_string());
    let with_input = || need(operations(route, |o| o["input"] == true), "no operation takes request data");
    match (flaw.kind, sibling) {
        (AccessKind::Owner, Some(sibling)) => {
            with_input()?;
            need(
                operations(route, |o| o["input"] == true && o["principal"] == false),
                "every operation with request data also has a value of the signed-in user",
            )?;
            need(
                operations(sibling, |o| o["principal"] == true),
                "the sibling has no operation with a value of the signed-in user",
            )
        }
        (AccessKind::Anonymous, Some(sibling)) => {
            need(!items(&route["operations"]).is_empty(), "the route has no operation")?;
            need(
                !protections(sibling).is_subset(&protections(route)),
                "the route lacks no protection that the sibling has",
            )
        }
        (AccessKind::Role, Some(_)) => {
            let from_request = |read: &Value| {
                let read = text(read).to_ascii_lowercase();
                ["body", "query", "params", "args", "form", "json", "headers", "cookies"]
                    .iter()
                    .any(|part| read.contains(part))
            };
            let reads = items(&route["protections"]).iter().any(|p| items(&p["reads"]).iter().any(from_request));
            need(reads, "no protection of the route reads a part of the request")
        }
        (AccessKind::Logic, _) => with_input(),
        _ => Err("the label names no route that does it right".into()),
    }
}

/// The routes that the text of `access_map` names as leads, by their place in `access`.
///
/// A lead is a line, or a list item with what is indented below it, under a heading or a line that
/// names leads, or a line that starts with `Lead`. It is about the first route that it names, since
/// the ones after it are there to compare with. A line that starts with `Lead` outside such a
/// section is about the route that was named last before it, unless it names one at once.
fn leads(map: &str, routes: &[Value]) -> Result<BTreeSet<usize>, String> {
    if !map.to_ascii_lowercase().contains("lead") {
        return Err("the answer of access_map has no part about leads".into());
    }
    let mut subjects = BTreeSet::new();
    let mut in_section = false;
    let mut last_route = BTreeSet::new();
    // The text and the indentation of the lead that is being read, and whether it says `Lead` itself.
    let mut item: Option<(String, usize, bool)> = None;
    let mut close = |item: &mut Option<(String, usize, bool)>, last: &BTreeSet<usize>| {
        let Some((text, _, own)) = item.take() else {
            return;
        };
        // In the block of one route, `Lead:` is about it unless a route follows at once.
        let at_once = own.then(|| {
            let opening: Vec<&str> = text.split_whitespace().skip(1).take(2).collect();
            named_first(&opening.join(" "), routes)
        });
        match at_once {
            Some(opening) if !opening.is_empty() => subjects.extend(opening),
            Some(_) if !last.is_empty() => subjects.extend(last),
            _ => subjects.extend(named_first(&text, routes)),
        }
    };
    for raw in map.lines() {
        let indent = raw.len() - raw.trim_start().len();
        let line = raw.trim();
        let bare = line
            .trim_start_matches(|c: char| c.is_ascii_digit() || "-*+.|# ".contains(c))
            .to_ascii_lowercase();
        let heading = line.starts_with('#');
        let title = !heading && bare.starts_with("lead") && named_first(line, routes).is_empty()
            && (bare.trim_end_matches(['*', ' ']).ends_with(':') || bare == "leads");
        if heading || title {
            close(&mut item, &last_route);
            in_section = bare.contains("lead");
            if heading && !in_section {
                let named = named_first(line, routes);
                if !named.is_empty() {
                    last_route = named;
                }
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if let Some((text, start, _)) = &mut item
            && indent > *start
        {
            text.push('\n');
            text.push_str(line);
            continue;
        }
        close(&mut item, &last_route);
        // A line that says `Lead` itself, outside a section of leads.
        let own = !in_section && bare.starts_with("lead");
        if own || in_section {
            item = Some((line.to_string(), indent, own));
        } else {
            let named = named_first(line, routes);
            if !named.is_empty() {
                last_route = named;
            }
        }
    }
    close(&mut item, &last_route);
    Ok(subjects)
}

/// The routes that a text names first, by their path with or without its method, or by their
/// `file:line`.
fn named_first(text: &str, routes: &[Value]) -> BTreeSet<usize> {
    const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
    let words: Vec<String> = text
        .split(|c: char| c.is_whitespace() || "`*_\"'(),;|[]".contains(c))
        .map(|word| word.trim_end_matches([':', '.']).to_string())
        .filter(|word| !word.is_empty())
        .collect();
    for (i, word) in words.iter().enumerate() {
        let method = i
            .checked_sub(1)
            .map(|before| words[before].to_ascii_uppercase())
            .filter(|m| METHODS.contains(&m.as_str()));
        let named: BTreeSet<usize> = routes
            .iter()
            .enumerate()
            .filter(|(_, route)| {
                let path = word.starts_with('/')
                    && route["path"].as_str().is_some_and(|p| pattern(p) == pattern(word))
                    && method.as_deref().is_none_or(|m| {
                        route["method"].as_str().is_none_or(|own| own.eq_ignore_ascii_case(m))
                    });
                let place = word.rsplit_once(':').is_some_and(|(file, line)| {
                    !file.is_empty() && at(route, file) && line.parse().ok() == route["line"].as_u64()
                });
                path || place
            })
            .map(|(i, _)| i)
            .collect();
        if !named.is_empty() {
            return named;
        }
    }
    BTreeSet::new()
}

fn lead(flaw: &AccessFlaw, data: &Value, map: &str) -> Result<(), String> {
    let route = route_of(data, &flaw.route, Some((&flaw.file, flaw.line)))?;
    match leads(map, items(&data["routes"]))?.contains(&route) {
        true => Ok(()),
        false => Err("no lead is about this route".into()),
    }
}

/// The repaired route has to be among the routes, or the missing lead would say nothing.
fn no_lead(flaw: &AccessFlaw, data: &Value, map: &str) -> Result<(), String> {
    let route = route_of(data, &flaw.route, Some((&flaw.file, flaw.line)))?;
    match leads(map, items(&data["routes"]))?.contains(&route) {
        true => Err("a lead is about the repaired route".into()),
        false => Ok(()),
    }
}

#[cfg(test)]
#[path = "facts_tests.rs"]
mod tests;
