//! Whether the ground of a refutation holds, decided by code and not by the model that gave it.
//!
//! The refuter names a ground and cites a place. That the place exists says nothing about the ground,
//! so each one is put to the engine here. The answer is `verified` only when the engine shows the
//! ground. Whatever is missing, cut short or ambiguous leaves it `unverified`, with the reason in
//! words, and the finding stays.

use super::cwe::cwe_family;
use super::finding::{Finding, Location};
use super::markdown::code_span;
use super::prove::before::handler_names;
use super::record::{GroundCheck, RefutationGround, Review};
use super::routes::{self, Access, Protection, Route};
use super::AgentCtx;
use crate::engine::Engine;
use crate::scan::{self, files};

use regex::Regex;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};

/// The most paths to one call that are read. When there are more, nothing is verified.
const MAX_PATHS: usize = 1000;
/// The most calls of one name that are looked at.
const MAX_CALLS: usize = 1000;
/// The most values of one call that the engine lists.
const MAX_VALUES: usize = 40;
/// Where input enters, beside what the finding names.
const SOURCES: [&str; 3] = ["framework-input", "framework-route", "cli-source"];

/// Why a ground is not verified, or what shows it.
type Shown = Result<String, String>;

/// Put the ground of a refutation to the engine. `others` are the other claims, for duplicates.
pub fn check(ctx: &AgentCtx, finding: &Finding, others: &[Finding], review: &Review) -> GroundCheck {
    let checker = Checker {
        engine: ctx.engine.as_ref(),
        backend: ctx.backend.as_ref().map(|b| b.backend_name()),
        root: ctx.source_root.as_deref(),
        reports: ctx.reports_dir.as_deref(),
        finding,
    };
    let shown = match review.ground {
        Some(RefutationGround::Sanitized) => checker.sanitized(),
        Some(RefutationGround::Authorized) => checker.authorized(),
        Some(RefutationGround::DeadCode) => checker.dead_code(),
        Some(RefutationGround::TestCode) => checker.test_code(),
        Some(RefutationGround::Duplicate) => match duplicated(finding, others, &review.citations) {
            Some(other) => Ok(format!("{} is the same kind of claim at the cited place", other.id)),
            None => Err("no other claim that stands is of this kind at the cited place".into()),
        },
        Some(RefutationGround::TrustedInput) => Err("only a rule of the threat model can say that an input is trusted, \
             and none covers this one"
            .into()),
        Some(RefutationGround::OutOfScope) => {
            Err("only a rule of the threat model can put code out of scope, and none covers this place".into())
        }
        None => Err("the refutation names no ground".into()),
    };
    match shown {
        Ok(reason) => GroundCheck::verified(reason),
        Err(reason) => GroundCheck::unverified(reason),
    }
}

/// The claim of the same kind whose sink is cited.
pub fn duplicated<'a>(finding: &Finding, others: &'a [Finding], citations: &[Location]) -> Option<&'a Finding> {
    let family = |f: &Finding| f.cwe.as_deref().map(cwe_family);
    others.iter().find(|other| {
        !other.refuted()
            && other.id != finding.id
            && family(other) == family(finding)
            && citations.iter().any(|c| c.file == other.sink.file && c.line == other.sink.line)
    })
}

struct Checker<'a> {
    engine: Option<&'a Arc<Mutex<Engine>>>,
    backend: Option<&'a str>,
    root: Option<&'a str>,
    reports: Option<&'a Path>,
    finding: &'a Finding,
}

/// A place in the code as the engine names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    file: String,
    line: u32,
}

impl Place {
    fn of(value: &Value) -> Option<Place> {
        let line = value["line"].as_u64().and_then(|l| u32::try_from(l).ok()).filter(|l| *l > 0)?;
        Some(Place { file: value["file"].as_str()?.to_string(), line })
    }

    fn words(&self) -> String {
        code_span(&format!("{}:{}", self.file, self.line))
    }

    /// Whether the claim names this place. Claims are accepted a line or two off.
    fn is_near(&self, claimed: &Location) -> bool {
        same_file(&self.file, &claimed.file) && claimed.line.is_some_and(|l| l.abs_diff(self.line) <= 2)
    }

    fn is(&self, value: &Value) -> bool {
        Place::of(value).is_some_and(|other| other.line == self.line && same_file(&other.file, &self.file))
    }
}

/// Whether two names are of one file, when an analyzer leaves out the first folders.
fn same_file(a: &str, b: &str) -> bool {
    let (a, b) = (a.replace('\\', "/"), b.replace('\\', "/"));
    let ends = |long: &str, short: &str| !short.is_empty() && long.strip_suffix(short).is_some_and(|rest| rest.ends_with('/'));
    a == b || ends(&a, &b) || ends(&b, &a)
}

fn list<'v>(value: &'v Value, key: &str) -> &'v [Value] {
    value[key].as_array().map(Vec::as_slice).unwrap_or_default()
}

fn text<'v>(value: &'v Value, key: &str) -> &'v str {
    value[key].as_str().unwrap_or_default()
}

/// What the engine found on the way to one call.
struct Trace {
    /// The names of the calls at the place that input reaches.
    names: BTreeSet<String>,
    /// The functions that the calls are in.
    methods: BTreeSet<String>,
    /// Where the input enters: the file and the function.
    entries: BTreeSet<(String, String)>,
    reaches_claim: bool,
    paths: usize,
}

impl Checker<'_> {
    fn ask(&self, what: &str, cmd: &str, args: Value) -> Result<Value, String> {
        let Some(engine) = self.engine else {
            let other = self.backend.map(|b| format!(", and the analysis of {b} does not tell")).unwrap_or_default();
            return Err(format!("{what} could not be checked: this project has no atom{other}"));
        };
        let answer = engine.lock().unwrap().request::<Value>(cmd, args);
        answer.map_err(|e| format!("{what} could not be checked: the engine failed: {e}"))
    }

    /// The calls that the finding is about. A step of a proof is where the analyzer saw the call, and
    /// goes before the claimed line, which can be a line or two off.
    fn sinks(&self) -> Result<Vec<Place>, String> {
        let end = self.finding.proof.witness.as_ref().and_then(|w| w.steps.last());
        let end = end.and_then(|s| Some(Place { file: s.file.clone(), line: s.line? }));
        let claimed = self.finding.sink.line.map(|line| Place { file: self.finding.sink.file.clone(), line });
        let first = end.filter(|e| e.is_near(&self.finding.sink)).or(claimed);
        let mut all = vec![first.ok_or("the finding names no line, so there is no code to check")?];
        for other in &self.finding.other_sinks {
            let line = other.line.ok_or("a further place of the finding has no line, so it cannot be checked")?;
            all.push(Place { file: other.file.clone(), line });
        }
        Ok(all)
    }

    /// All paths to the call at `sink`, by the engine's `trace`.
    fn trace(&self, what: &str, sink: &Place) -> Result<Trace, String> {
        let mut tags: BTreeSet<&str> = SOURCES.into();
        tags.extend(self.finding.source.tag.as_deref());
        let args = json!({
            "sink": {"file": sink.file, "line": sink.line}, "sourceTags": tags,
            "take": MAX_PATHS, "limit": MAX_PATHS, "all": true,
        });
        let data = self.ask(what, "trace", args)?;
        let traces = list(&data, "traces");
        if data["capped"] != false || data["total"].as_u64() != Some(traces.len() as u64) {
            return Err(format!("{what} could not be checked: there are more paths to {} than were read", sink.words()));
        }
        let mut found = Trace {
            names: BTreeSet::new(),
            methods: BTreeSet::new(),
            entries: BTreeSet::new(),
            reaches_claim: false,
            paths: traces.len(),
        };
        for trace in traces {
            let source = &trace["source"];
            found.names.insert(text(&trace["sink"], "name").to_string());
            found.methods.insert(text(&trace["sink"], "method").to_string());
            found.entries.insert((text(source, "file").to_string(), text(source, "method").to_string()));
            found.reaches_claim |= std::iter::once(source)
                .chain(list(trace, "steps"))
                .filter_map(Place::of)
                .any(|p| p.is_near(&self.finding.source));
        }
        Ok(found)
    }

    // -------------------------------------------------------------- sanitized

    fn sanitized(&self) -> Shown {
        let what = "whether the value is made safe";
        let family = self.finding.cwe.as_deref().map(cwe_family).unwrap_or_default();
        let address = matches!(family.as_str(), "ssrf" | "open-redirect");
        let known = ["command-injection", "sql-injection", "path-traversal", "code-injection", "ldap-injection", "xss", "CWE-643"];
        if !address && !known.contains(&family.as_str()) {
            return Err("no check in the code shows by itself that this kind of weakness is stopped".into());
        }
        let mut why = BTreeSet::new();
        let mut reaches_claim = false;
        for sink in self.sinks()? {
            let trace = self.trace(what, &sink)?;
            if trace.paths == 0 {
                return Err(format!("the engine finds no path to {}, so it cannot tell what stands on it", sink.words()));
            }
            reaches_claim |= trace.reaches_claim;
            self.values_are_known(what, &sink, &trace, &family, address, &mut why)?;
        }
        if !reaches_claim {
            return Err("the engine finds no path from the claimed source, so its checks were not seen".into());
        }
        Ok(why.into_iter().collect::<Vec<_>>().join("; "))
    }

    /// Whether every value that the call takes is one of a known set. A trace names the checks on a
    /// path, and one check on it says nothing about a second value beside it, so this asks for what
    /// guards each value.
    fn values_are_known(
        &self,
        what: &str,
        sink: &Place,
        trace: &Trace,
        family: &str,
        address: bool,
        why: &mut BTreeSet<String>,
    ) -> Result<(), String> {
        let mut tags: BTreeSet<&str> = SOURCES.into();
        tags.extend(self.finding.source.tag.as_deref());
        let args = json!({
            "preset": "sinks", "sinkTags": "*", "sinkNames": trace.names, "guards": true,
            "sourceTags": tags.into_iter().collect::<Vec<_>>().join("|"), "take": MAX_PATHS, "limit": MAX_PATHS,
        });
        let data = self.ask(what, "flows", args)?;
        let flows = list(&data, "flows");
        if data["capped"] != false || data["total"].as_u64() != Some(flows.len() as u64) {
            return Err(format!("{what} could not be checked: there are more paths to calls like {} than were read", sink.words()));
        }
        let mut seen = 0;
        for flow in flows.iter().filter(|f| list(f, "steps").last().is_some_and(|end| sink.is(end))) {
            seen += 1;
            if family == "sql-injection" && scan::is_bound_value(flow) {
                why.insert(format!("the value is bound as a parameter at {}", sink.words()));
                continue;
            }
            let Some(values) = flow["facts"]["origin"].as_array().filter(|v| v.len() < MAX_VALUES) else {
                return Err(format!("the engine cannot tell every value that reaches {}", sink.words()));
            };
            if values.is_empty() {
                why.insert(format!("the program makes every value at {} itself, or turns it into a number", sink.words()));
            }
            for value in values {
                let guards = value.as_array().map(Vec::as_slice).unwrap_or_default();
                let proof = guards.iter().find(|g| g["proves"].is_string() && (address || g["address"] == false));
                let Some(proof) = proof else {
                    let seen = guards.iter().find(|g| g["kind"] == "condition");
                    let seen = seen.map(|g| format!("; {} does not show that", code_span(text(g, "code")))).unwrap_or_default();
                    return Err(format!("a value reaches {} that no check limits to known values{seen}", sink.words()));
                };
                let place = Place::of(proof).map(|p| format!(" at {}", p.words())).unwrap_or_default();
                why.insert(format!("{} is {}{place}", code_span(text(proof, "code")), text(proof, "proves")));
            }
        }
        if seen == 0 {
            return Err(format!("the engine does not list the values that reach {}", sink.words()));
        }
        Ok(())
    }

    // -------------------------------------------------------------- authorized

    fn authorized(&self) -> Shown {
        let what = "who can reach the code";
        let digits = self.finding.cwe.as_deref().unwrap_or_default().trim_start_matches(|c: char| !c.is_ascii_digit());
        match cwe_family(self.finding.cwe.as_deref().unwrap_or_default()).as_str() {
            "xss" | "open-redirect" | "CWE-352" | "CWE-1021" => {
                return Err("this weakness is used against someone who is signed in, so an access check does not stop it".into());
            }
            "authorization" if digits != "862" => {
                return Err("the claim is that the access check is wrong, so that there is one does not settle it".into());
            }
            _ => {}
        }
        let data = self.ask(what, "access", json!({}))?;
        let all: Vec<Route> = serde_json::from_value(data["routes"].clone())
            .map_err(|e| format!("{what} could not be checked: the routes of the engine could not be read: {e}"))?;
        let global: Vec<Protection> = serde_json::from_value(data["global"].clone()).unwrap_or_default();
        if data["total"].as_u64() != Some(all.len() as u64) {
            return Err(format!("{what} could not be checked: the engine does not list all routes"));
        }
        let unknown: Vec<&str> = list(&data, "unknown").iter().filter_map(Value::as_str).collect();
        let mut used = BTreeSet::new();
        let mut reaches_claim = false;
        for sink in self.sinks()? {
            let trace = self.trace(what, &sink)?;
            reaches_claim |= trace.reaches_claim;
            let mut reached: BTreeSet<usize> = BTreeSet::new();
            for (file, method) in &trace.entries {
                let own: Vec<usize> = (0..all.len()).filter(|&i| handles(&all[i], file, method)).collect();
                if own.is_empty() {
                    return Err(format!("no route was found for {} in {}, where the input enters", code_span(method), code_span(file)));
                }
                reached.extend(own);
            }
            // The calls of a handler that no input reaches are listed with its route.
            reached.extend((0..all.len()).filter(|&i| {
                all[i].operations.iter().any(|o| {
                    o.line == Some(i64::from(sink.line)) && o.file.as_deref().is_some_and(|f| same_file(f, &sink.file))
                })
            }));
            if reached.is_empty() {
                return Err(format!("the engine finds no route that reaches {}", sink.words()));
            }
            for i in reached {
                let route = &all[i];
                let names: Vec<String> = handler_names(&route.handler).collect();
                if let Some(open) = unknown.iter().find(|u| names.iter().any(|n| has_word(u, n))) {
                    return Err(format!("not every way to {} could be resolved: {open}", routes::title(route)));
                }
                used.insert(self.guarded(what, route, &global, &sink, &trace)?);
            }
        }
        // Without a path, the claim is about the handler itself.
        if !reaches_claim && !self.sinks()?.iter().any(|s| s.is_near(&self.finding.source)) {
            return Err("the engine finds no path from the claimed source, so its route is not known".into());
        }
        Ok(used.into_iter().collect::<Vec<_>>().join("; "))
    }

    /// The check that keeps callers without a right from the sink of a route.
    fn guarded(&self, what: &str, route: &Route, global: &[Protection], sink: &Place, trace: &Trace) -> Shown {
        let title = routes::title(route);
        let all = || route.protections.iter().chain(global);
        for p in all().filter(|p| routes::limits_to_a_role(p)) {
            if p.how.as_deref() == Some("body") && !self.decides(what, p, sink, trace)? {
                continue;
            }
            if p.how.as_deref() == Some("annotation") && !self.is_registered(route, p) {
                continue;
            }
            let place = routes::at(p.file.as_deref().unwrap_or("an unknown file"), p.line);
            return Ok(format!("{title} runs {} first ({place}), which refuses callers without the right", code_span(&p.name)));
        }
        if let Some(p) = all().find(|p| routes::access_of(p) == Access::Yes) {
            return Err(format!(
                "{title} has {}, and nothing shows that it asks what the caller may do before the code runs",
                code_span(&p.name)
            ));
        }
        Err(format!("the engine finds no access check for {title}"))
    }

    /// Whether the function that a route runs is the one with this annotation. Python applies decorators
    /// from the function upwards, so one that stands above the decorator of the route wraps a function
    /// that the route does not run.
    fn is_registered(&self, route: &Route, p: &Protection) -> bool {
        static REGISTERS: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^\s*@.*\.(?:route|api_route|websocket|get|post|put|patch|delete|head|options)\s*\(").unwrap()
        });
        let Some(file) = p.file.as_deref().filter(|f| f.ends_with(".py")) else { return true };
        let line = |l: Option<i64>| l.and_then(|l| usize::try_from(l).ok()).filter(|l| *l > 0);
        let (Some(from), Some(to), Some(root)) = (line(p.line), line(route.line), self.root) else { return false };
        // A route that is set up elsewhere, such as in a list of addresses, runs the whole function.
        let Ok(text) = files::text(Path::new(root), file) else { return false };
        !same_file(file, &route.file) || !text.lines().take(to).skip(from).any(|l| REGISTERS.is_match(l))
    }

    /// Whether a condition in the body of a handler decides if the sink is reached, by `guards`.
    fn decides(&self, what: &str, p: &Protection, sink: &Place, trace: &Trace) -> Result<bool, String> {
        for name in &trace.names {
            let args = json!({"name": regex::escape(name), "limit": MAX_CALLS});
            let data = self.ask(what, "guards", args)?;
            let decided = list(&data, "calls").iter().filter(|c| sink.is(&c["call"])).any(|c| {
                list(c, "conditions").iter().any(|condition| {
                    condition["holds"].is_boolean()
                        && condition["line"].as_i64() == p.line
                        && p.file.as_deref().is_some_and(|f| same_file(f, text(condition, "file")))
                })
            });
            if decided {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // -------------------------------------------------------------- dead code

    fn dead_code(&self) -> Shown {
        let what = "whether anything calls the code";
        let mut dead = BTreeSet::new();
        for sink in self.sinks()? {
            let name = self.function_at(what, &sink)?;
            self.has_no_entry(what, &sink)?;
            if let Some(place) = self.callers(what, &name)?.first() {
                return Err(format!("{} is called at {}", code_span(&name), place.words()));
            }
            let data = self.ask(what, "access", json!({}))?;
            let all: Vec<Route> = serde_json::from_value(data["routes"].clone())
                .map_err(|e| format!("{what} could not be checked: the routes of the engine could not be read: {e}"))?;
            if data["total"].as_u64() != Some(all.len() as u64) {
                return Err(format!("{what} could not be checked: the engine does not list all routes"));
            }
            if let Some(route) = all.iter().find(|r| handler_names(&r.handler).any(|n| n == name)) {
                return Err(format!("{} handles the route {}", code_span(&name), routes::title(route)));
            }
            self.is_named_once(&name, &sink)?;
            dead.insert(format!(
                "{} is private, no call and no route leads to it, and no other line of the project names it",
                code_span(&name)
            ));
        }
        Ok(dead.into_iter().collect::<Vec<_>>().join("; "))
    }

    /// The name of the function that the call at `sink` is in.
    fn function_at(&self, what: &str, sink: &Place) -> Shown {
        let args = json!({"sink": {"file": sink.file, "line": sink.line}, "take": 1, "limit": 1});
        let data = self.ask(what, "trace", args)?;
        let mut names: BTreeSet<String> =
            list(&data, "traces").iter().map(|t| text(&t["sink"], "method").to_string()).collect();
        // A call that no path reaches is only listed with its code.
        let unreached = if names.is_empty() { list(&data, "unreached") } else { &[] };
        for call in unreached {
            let head = text(call, "code").split('(').next().unwrap_or_default();
            let name = head.rsplit(|c: char| !is_name(c)).next().unwrap_or_default();
            let found = self.ask(what, "guards", json!({"name": regex::escape(name), "limit": MAX_CALLS}))?;
            let own = list(&found, "calls").iter().map(|c| &c["call"]).filter(|c| sink.is(c));
            names.extend(own.map(|c| text(c, "method").to_string()));
        }
        let mut names = names.into_iter();
        match (names.next(), names.next()) {
            (Some(name), None) if !name.is_empty() && name.chars().all(is_name) => Ok(name),
            _ => Err(format!("{} is not in one function with a name, so its callers cannot be looked up", sink.words())),
        }
    }

    fn has_no_entry(&self, what: &str, sink: &Place) -> Result<(), String> {
        let place = format!("{}:{}", sink.file, sink.line);
        let data = self.ask(what, "query", json!({"kind": "entries", "pattern": place, "limit": 1}))?;
        match list(&data, "rows").first() {
            Some(row) => Err(format!(
                "{} is reached from the entry point {}",
                sink.words(),
                code_span(row[1]["v"].as_str().unwrap_or_default())
            )),
            None => Ok(()),
        }
    }

    /// Where a function with this name is called.
    fn callers(&self, what: &str, name: &str) -> Result<Vec<Place>, String> {
        let args = json!({"kind": "namedCalls", "pattern": regex::escape(name), "limit": MAX_CALLS});
        let data = self.ask(what, "query", args)?;
        let rows = list(&data, "rows");
        if data["total"].as_u64() != Some(rows.len() as u64) {
            return Err(format!("{what} could not be checked: there are more calls of {} than were read", code_span(name)));
        }
        let place = |row: &Value| Place {
            file: row[2]["v"].as_str().unwrap_or_default().to_string(),
            line: row[3]["v"].as_str().and_then(|l| l.parse().ok()).unwrap_or(0),
        };
        Ok(rows.iter().map(place).collect())
    }

    /// Whether the only line of the project that names a function is where it is defined, as one that
    /// nothing outside its file or package can use. The graph misses calls by a name in a text, in a
    /// configuration file or in code that the analyzer does not read.
    fn is_named_once(&self, name: &str, sink: &Place) -> Result<(), String> {
        let root = self.root.map(Path::new).ok_or("there is no source root to search for the name")?;
        let own = crate::shared::places::reports(root);
        let all = files::files(root, self.reports.unwrap_or(&own)).ok_or("the project has too many files to search for the name")?;
        let mut definition = None;
        for file in all.keys() {
            let text = match files::text(root, file) {
                Ok(text) => text,
                Err(_) if !files::is_source(file) => continue,
                Err(_) => return Err(format!("{} could not be searched for the name", code_span(file))),
            };
            // What is no text, such as an atom, only repeats the names of the code.
            if text.contains('\0') {
                continue;
            }
            for (at, line) in text.lines().enumerate().filter(|(_, l)| has_word(l, name)) {
                let place = Place { file: file.clone(), line: u32::try_from(at + 1).unwrap_or(u32::MAX) };
                let defines = same_file(file, &sink.file) && place.line <= sink.line && defines_private(file, line, name);
                if !defines || definition.is_some() {
                    return Err(format!("{} is named at {}", code_span(name), place.words()));
                }
                definition = Some((text.clone(), at));
            }
        }
        let (text, at) = definition.ok_or_else(|| format!("the definition of {} was not found", code_span(name)))?;
        let lines: Vec<&str> = text.lines().collect();
        let above = lines[..at].iter().rev().take_while(|l| !l.trim().is_empty()).take(20);
        if above.map(|l| l.trim_start()).any(|l| l.starts_with(['@', '[']) || l.starts_with("#[")) {
            return Err(format!("something is set on {}, which can register it", code_span(name)));
        }
        Ok(())
    }

    // -------------------------------------------------------------- test code

    fn test_code(&self) -> Shown {
        let what = "whether only tests run the code";
        let mut roots = BTreeSet::new();
        for sink in self.sinks()? {
            let file = sink.file.replace('\\', "/");
            if let Some(tool) = built_only_for_tests(self.root, &file) {
                roots.insert(format!("{tool} builds {} only for tests", code_span(&file)));
                continue;
            }
            if !(is_in_tests(&file) || scan::is_example(&file)) {
                return Err(format!("{} is not in a folder of tests or examples", code_span(&file)));
            }
            let outside = |f: &str| !scan::is_test(f) && !scan::is_example(f);
            let data = self.ask(what, "access", json!({}))?;
            let all: Vec<Route> = serde_json::from_value(data["routes"].clone())
                .map_err(|e| format!("{what} could not be checked: the routes of the engine could not be read: {e}"))?;
            if data["total"].as_u64() != Some(all.len() as u64) {
                return Err(format!("{what} could not be checked: the engine does not list all routes"));
            }
            let served = |r: &&Route| outside(&r.file) && r.handler_files.iter().any(|f| same_file(f, &file));
            if let Some(route) = all.iter().find(served) {
                return Err(format!("{} registers it as the route {}", routes::place(route), routes::title(route)));
            }
            let name = self.function_at(what, &sink)?;
            if let Some(place) = self.callers(what, &name)?.iter().find(|p| outside(&p.file)) {
                return Err(format!("{} is called at {}, which is no test", code_span(&name), place.words()));
            }
            roots.insert(format!("{} is in a folder of tests or examples, and nothing outside of them calls it", code_span(&file)));
        }
        Ok(roots.into_iter().collect::<Vec<_>>().join("; "))
    }
}

/// Whether a route runs this function of this file.
fn handles(route: &Route, file: &str, method: &str) -> bool {
    !route.handler_is_protection
        && route.handler_files.iter().any(|f| same_file(f, file))
        && handler_names(&route.handler).any(|n| n == method)
}

fn is_name(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

fn has_word(line: &str, word: &str) -> bool {
    !word.is_empty()
        && line
            .match_indices(word)
            .any(|(at, _)| !line[..at].ends_with(is_name) && !line[at + word.len()..].starts_with(is_name))
}

/// Functions that a language or its libraries call by their name.
const CALLED_BY_NAME: &[&str] =
    &["main", "init", "readObject", "writeObject", "readResolve", "writeReplace", "readObjectNoData", "finalize"];

/// Whether `line` defines `name` so that nothing outside of its file, class or package can call it.
/// Anything else can be the interface of a library.
fn defines_private(file: &str, line: &str, name: &str) -> bool {
    if CALLED_BY_NAME.contains(&name) {
        return false;
    }
    let before = line.find(name).map_or("", |at| &line[..at]);
    let words: Vec<&str> = before.split_whitespace().collect();
    let called = line[before.len() + name.len()..].trim_start().starts_with(['(', '<']);
    match file.rsplit('.').next().unwrap_or_default() {
        // A method can be looked up by a name that the program puts together.
        "py" => called && name.starts_with('_') && !name.starts_with("__") && matches!(before, "def " | "async def "),
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" => called && matches!(before, "function " | "async function "),
        "go" => called && before == "func " && name.starts_with(|c: char| c.is_lowercase() || c == '_'),
        "java" | "scala" | "php" => called && words.contains(&"private"),
        "c" | "cc" | "cpp" | "cxx" => called && words.first() == Some(&"static") && !line.contains("__attribute__"),
        _ => false,
    }
}

/// Whether a file is in a folder of tests. Below a folder of routes, a folder can be named after what
/// it serves, so there the name of the file has to say it too.
fn is_in_tests(file: &str) -> bool {
    let (folders, name) = file.rsplit_once('/').unwrap_or(("", file));
    let serves = |d: &str| matches!(d, "api" | "app" | "pages" | "routes" | "controllers" | "handlers" | "views");
    let named = scan::is_test(name);
    let in_folder = scan::is_test(&format!("{folders}/x"));
    in_folder && (named || !folders.split('/').any(serves))
}

/// The build tool that leaves a file out of what is shipped, so that no analysis is needed.
fn built_only_for_tests(root: Option<&str>, file: &str) -> Option<&'static str> {
    if file.ends_with("_test.go") {
        return Some("Go");
    }
    let root = Path::new(root?);
    let has = |folder: &str, manifests: &[&str]| manifests.iter().any(|m| root.join(folder).join(m).is_file());
    let below = |marker: &str| {
        let at = if file.starts_with(marker) { Some(0) } else { file.find(&format!("/{marker}")).map(|at| at + 1) };
        at.map(|at| file[..at].trim_end_matches('/'))
    };
    if let Some(module) = below("src/test/")
        && has(module, &["pom.xml", "build.gradle", "build.gradle.kts"])
    {
        return Some("the build of the module");
    }
    let module = below("tests/").filter(|_| file.ends_with(".rs"))?;
    has(module, &["Cargo.toml"]).then_some("Cargo")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_only_for_tests_when_its_build_tool_or_its_folder_says_so() {
        let dir = tempfile::tempdir().unwrap();
        for file in ["crate/Cargo.toml", "shop/pom.xml"] {
            std::fs::create_dir_all(dir.path().join(file).parent().unwrap()).unwrap();
            std::fs::write(dir.path().join(file), "").unwrap();
        }
        let root = dir.path().to_str();
        for file in ["a/run_test.go", "crate/tests/it.rs", "shop/src/test/java/A.java"] {
            assert!(built_only_for_tests(root, file).is_some(), "{file}");
        }
        for file in ["crate/src/tests/it.rs", "tests/it.rs", "src/test/java/A.java", "crate/tests/it.py", "a/latest.go"] {
            assert!(built_only_for_tests(root, file).is_none(), "{file}");
        }
        for file in ["tests/a.py", "src/__tests__/a.js", "app/tests/test_a.py", "app/api/tests/a.spec.ts"] {
            assert!(is_in_tests(file), "{file}");
        }
        // A folder of routes can serve tests, and a file outside of a folder can be about a test.
        for file in ["app/api/tests/route.ts", "src/test_connection.py", "src/latest/a.py"] {
            assert!(!is_in_tests(file), "{file}");
        }
    }

    #[test]
    fn only_what_nothing_outside_can_call_is_private() {
        for (file, line, name) in [
            ("a.py", "def _old(x):", "_old"),
            ("a.js", "function old(x) {", "old"),
            ("a.go", "func old(x int) {", "old"),
            ("A.java", "    private static void old(String x) {", "old"),
            ("a.c", "static int old(char *x) {", "old"),
        ] {
            assert!(defines_private(file, line, name), "{line}");
        }
        for (file, line, name) in [
            ("a.py", "def old(x):", "old"),
            ("a.py", "    def _old(self):", "_old"),
            ("a.py", "def __getattr__(name):", "__getattr__"),
            ("a.js", "export function old(x) {", "old"),
            ("a.js", "module.exports = function old(x) {", "old"),
            ("a.go", "func Old(x int) {", "Old"),
            ("a.go", "func (s *S) old(x int) {", "old"),
            ("a.go", "func init() {", "init"),
            ("A.java", "    public void old(String x) {", "old"),
            ("A.java", "    private void readObject(ObjectInputStream in) {", "readObject"),
            ("a.c", "int old(char *x) {", "old"),
            ("a.c", "static __attribute__((constructor)) void old(void) {", "old"),
            ("a.rb", "def old(x)", "old"),
        ] {
            assert!(!defines_private(file, line, name), "{line}");
        }
    }

    #[test]
    fn a_file_is_the_same_only_by_whole_folders() {
        assert!(same_file("src/a.py", "a.py") && same_file("a\\b.py", "a/b.py"));
        assert!(!same_file("data.py", "a.py") && !same_file("a.py", ""));
        assert!(has_word("x = _old(1)", "_old") && !has_word("x = _older(1)", "_old") && !has_word("my_old", "_old"));
    }
}

#[cfg(all(test, unix))]
mod engine_tests {
    use super::*;
    use crate::agent::finding::{Confidence, Severity};
    use crate::agent::proof::ProofState;
    use crate::agent::record::{CheckState, Verdict};
    use crate::agent::review::tests::{Reply, ctx, finding_at, get};
    use crate::agent::trace::tests::engine_with;

    /// The program that the answers of the engine are about. They have the shape and the facts that
    /// the engine gives for an atom of this file.
    const APP: &str = r#"import subprocess
from flask import request

@app.route("/ping")
@needs
def ping():
    host = request.args.get("host")
    if host not in ALLOWED:
        abort(400)
    subprocess.call("ping " + host, shell=True)

def _old():
    host = request.args.get("host")
    subprocess.call("ping " + host, shell=True)
"#;
    const SINK: u32 = 10;

    fn trace(file: &str, line: u32, source: u32, method: &str) -> Value {
        json!({"calls": 1, "total": 1, "shown": 1, "nextOffset": null, "capped": false, "unreached": [], "traces": [{
            "sink": {"code": "subprocess.call(\"ping \" + host, shell = True)", "file": file, "line": line,
                "method": method, "name": "call", "tags": ["shell-exec"], "argument": 1, "argumentName": null},
            "source": {"code": "request.args", "file": file, "line": source, "method": method},
            "steps": []}]})
    }

    /// A flow with a list of guards for each value of the call.
    fn flows(origin: Value) -> Value {
        json!({"total": 1, "capped": false, "flows": [{"sinkArgument": 1, "sinkTags": ["shell-exec"],
            "steps": [{"file": "app.py", "line": 7}, {"file": "app.py", "line": SINK, "symbol": "call"}],
            "facts": {"origin": origin}}]})
    }

    fn guard(code: &str, line: u32, proves: Value) -> Value {
        json!({"kind": "condition", "file": "app.py", "line": line, "code": code, "proves": proves, "address": false})
    }

    fn allowed() -> Value {
        guard("host not in ALLOWED", 8, json!("a look into a fixed list"))
    }

    fn route(protections: Value) -> Value {
        json!({"total": 1, "global": [], "unknown": [], "routes": [{"method": "GET", "path": "/ping", "handler": "ping",
            "handler_files": ["app.py"], "file": "app.py", "line": 6, "protections": protections, "operations": [],
            "handler_is_protection": false}]})
    }

    fn protection(code: &str) -> Value {
        json!({"name": "needs", "how": "annotation", "code": "@needs", "file": "app.py", "line": 5, "refuses": true,
            "identity": true, "library": null, "reads": [], "definition": {"name": "needs", "code": code}})
    }

    fn no_rows() -> Value {
        json!({"rows": [], "total": 0})
    }

    fn row(cells: &[&str]) -> Value {
        json!({"rows": [cells.iter().map(|c| json!({"v": c})).collect::<Vec<_>>()], "total": 1})
    }

    struct Case {
        dir: tempfile::TempDir,
        file: &'static str,
        lines: (u32, u32),
        cwe: &'static str,
        answers: Vec<(&'static str, Value)>,
    }

    impl Case {
        fn new(answers: &[(&'static str, Value)]) -> Case {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("app.py"), APP).unwrap();
            Case { dir, file: "app.py", lines: (7, SINK), cwe: "CWE-78", answers: answers.to_vec() }
        }

        fn at(mut self, file: &'static str, lines: (u32, u32)) -> Case {
            (self.file, self.lines) = (file, lines);
            self
        }

        fn write(self, file: &str, text: &str) -> Case {
            let path = self.dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
            self
        }

        /// The finding as it is after a refuter gave this ground, through the whole stage.
        fn refuted(&self, ground: &'static str) -> Finding {
            let engines = tempfile::tempdir().unwrap();
            let file = self.file;
            let (mut ctx, _) = ctx(
                Some(self.dir.path()),
                Box::new(move |seen| {
                    Reply::Call(
                        "review_finding",
                        json!({"finding_id": seen.finding_id(), "verdict": "refuted", "ground": ground,
                               "reason": "read the code", "citations": [{"file": file, "line": 1}]}),
                    )
                }),
            );
            let engine = Engine::spawn(&engine_with(engines.path(), &self.answers), None, &[]).unwrap();
            ctx.engine = Some(Arc::new(Mutex::new(engine)));
            let id = finding_at(&ctx, self.file, self.lines, self.cwe, ProofState::Proven, "framework-input");
            super::super::review::run(&ctx, None, None, 4, 1);
            get(&ctx, &id)
        }

        #[track_caller]
        fn verified(&self, ground: &'static str, why: &str) {
            let f = self.refuted(ground);
            let check = f.review.as_ref().unwrap().check.clone().unwrap();
            assert_eq!(check.state, CheckState::Verified, "{}", check.reason);
            assert!(check.reason.contains(why), "{}", check.reason);
            assert!(f.refuted() && !f.disputed() && !f.asserted && f.confidence == Confidence::Low);
        }

        #[track_caller]
        fn unverified(&self, ground: &'static str, why: &str) {
            let f = self.refuted(ground);
            let review = f.review.as_ref().unwrap();
            assert_eq!(review.verdict, Verdict::Refuted, "{}", review.reason);
            let check = review.check.clone().unwrap();
            assert_eq!(check.state, CheckState::Unverified, "{}", check.reason);
            assert!(check.reason.contains(why), "{}", check.reason);
            assert!(f.disputed() && !f.refuted() && f.asserted);
            assert_eq!((f.confidence, f.severity), (Confidence::Confirmed, Severity::High));
        }
    }

    #[test]
    fn sanitized_needs_a_check_that_limits_every_value() {
        let case = |origin: Value| Case::new(&[("trace", trace("app.py", SINK, 7, "ping")), ("flows", flows(origin))]);
        case(json!([[allowed()]])).verified("sanitized", "`host not in ALLOWED` is a look into a fixed list at `app.py:8`");
        // The program makes every value itself.
        case(json!([])).verified("sanitized", "the program makes every value");

        case(json!([[guard("len(host) > 200", 8, Value::Null)]])).unverified("sanitized", "`len(host) > 200` does not show");
        // One checked value says nothing about another beside it.
        case(json!([[allowed()], [guard("clean(more)", 9, Value::Null)]])).unverified("sanitized", "no check limits");
        case(Value::Null).unverified("sanitized", "cannot tell every value");
        // What is known of an address does not make a command safe.
        let mut address = allowed();
        address["address"] = json!(true);
        case(json!([[address]])).unverified("sanitized", "no check limits");

        let mut other = case(json!([[allowed()]]));
        other.cwe = "CWE-862";
        other.unverified("sanitized", "this kind of weakness");
    }

    #[test]
    fn sanitized_is_not_verified_by_an_answer_with_gaps() {
        let safe = || flows(json!([[allowed()]]));
        let paths = |change: &dyn Fn(&mut Value)| {
            let mut trace = trace("app.py", SINK, 7, "ping");
            change(&mut trace);
            Case::new(&[("trace", trace), ("flows", safe())])
        };
        paths(&|t| t["capped"] = json!(true)).unverified("sanitized", "more paths");
        paths(&|t| t["total"] = json!(2)).unverified("sanitized", "more paths");
        paths(&|t| (t["traces"], t["total"]) = (json!([]), json!(0))).unverified("sanitized", "finds no path");
        // Another path ends at the call, and not the claimed one.
        paths(&|t| t["traces"][0]["source"]["line"] = json!(1)).unverified("sanitized", "claimed source");
        let mut more = safe();
        more["capped"] = json!(true);
        Case::new(&[("trace", trace("app.py", SINK, 7, "ping")), ("flows", more)]).unverified("sanitized", "more paths");
        // The answer of the engine is no JSON.
        Case::new(&[]).unverified("sanitized", "the engine failed");
    }

    #[test]
    fn a_bound_value_is_sanitized_and_the_text_of_a_statement_is_not() {
        let case = |argument: i64| {
            let mut data = flows(Value::Null);
            data["flows"][0]["sinkTags"] = json!(["sql"]);
            data["flows"][0]["sinkArgument"] = json!(argument);
            data["flows"][0]["steps"][1]["symbol"] = json!("execute");
            let mut case = Case::new(&[("trace", trace("app.py", SINK, 7, "ping")), ("flows", data)]);
            case.cwe = "CWE-89";
            case
        };
        case(2).verified("sanitized", "bound as a parameter");
        case(1).unverified("sanitized", "cannot tell every value");
    }

    const ROLE: &str = "def needs(f):\n    def inner():\n        if session.get(\"role\") != \"admin\":\n            abort(403)\n";
    const LOGIN: &str = "def needs(f):\n    def inner():\n        if \"user\" not in session:\n            abort(401)\n";

    #[test]
    fn authorized_needs_a_check_of_the_right_on_the_route() {
        let case = |protections: Value| Case::new(&[("trace", trace("app.py", SINK, 7, "ping")), ("access", route(protections))]);
        case(json!([protection(ROLE)])).verified("authorized", "`GET /ping` runs `needs` first");

        case(json!([])).unverified("authorized", "finds no access check for `GET /ping`");
        case(json!([protection(LOGIN)])).unverified("authorized", "nothing shows that it asks what the caller may do");
        // A comment and a name are no check.
        let named = LOGIN.replace("if", "# return if role == 'admin'\n        if").replace("needs", "admin_role");
        let mut named = protection(&named);
        (named["name"], named["definition"]["name"]) = (json!("admin_role"), json!("admin_role"));
        case(json!([named])).unverified("authorized", "nothing shows");

        // Above the decorator of the route, it wraps a function that the route does not run.
        let mut outside = case(json!([protection(ROLE)]));
        outside.answers[1].1["routes"][0]["protections"][0]["line"] = json!(3);
        outside.unverified("authorized", "nothing shows");
        let mut wrong = case(json!([protection(ROLE)]));
        for (cwe, why) in [("CWE-639", "access check is wrong"), ("CWE-79", "signed in")] {
            wrong.cwe = cwe;
            wrong.unverified("authorized", why);
        }
    }

    #[test]
    fn every_route_to_the_code_has_to_be_authorized() {
        let two = |second: Value| {
            let mut data = route(json!([protection(ROLE)]));
            let mut other = data["routes"][0].clone();
            (other["path"], other["protections"]) = (json!("/open"), second);
            data["routes"].as_array_mut().unwrap().push(other);
            data["total"] = json!(2);
            Case::new(&[("trace", trace("app.py", SINK, 7, "ping")), ("access", data)])
        };
        two(json!([protection(ROLE)])).verified("authorized", "`GET /open` runs");
        two(json!([])).unverified("authorized", "finds no access check for `GET /open`");

        let changed = |change: &dyn Fn(&mut Value)| {
            let mut data = route(json!([protection(ROLE)]));
            change(&mut data);
            Case::new(&[("trace", trace("app.py", SINK, 7, "ping")), ("access", data)])
        };
        changed(&|d| d["total"] = json!(1001)).unverified("authorized", "does not list all routes");
        changed(&|d| d["unknown"] = json!(["app.py:40 a second path of ping"])).unverified("authorized", "could be resolved");
        changed(&|d| d["routes"][0]["handler"] = json!("other")).unverified("authorized", "no route was found for `ping`");
    }

    #[test]
    fn a_check_in_the_handler_counts_only_when_it_decides_about_the_sink() {
        let mut check = protection("");
        for (key, value) in [("name", "session.get(\"role\") != \"admin\""), ("code", "session.get(\"role\") != \"admin\""), ("how", "body")] {
            check[key] = json!(value);
        }
        (check["line"], check["definition"]) = (json!(8), Value::Null);
        let case = |conditions: Value| {
            let guards = json!({"total": 1, "calls": [{"call": {"file": "app.py", "line": SINK}, "conditions": conditions}]});
            let answers = [("trace", trace("app.py", SINK, 7, "ping")), ("access", route(json!([check.clone()]))), ("guards", guards)];
            Case::new(&answers)
        };
        case(json!([{"file": "app.py", "line": 8, "holds": false}])).verified("authorized", "runs `session.get(\"role\")");
        // The check comes after the call.
        case(json!([])).unverified("authorized", "before the code runs");
    }

    fn unused() -> Vec<(&'static str, Value)> {
        vec![
            ("trace", trace("app.py", 14, 13, "_old")),
            ("entries", no_rows()),
            ("namedCalls", no_rows()),
            ("access", route(json!([]))),
        ]
    }

    #[test]
    fn dead_code_has_no_caller_no_route_and_no_other_mention() {
        let dead = || Case::new(&unused()).at("app.py", (13, 14));
        dead().verified("dead_code", "`_old` is private, no call and no route leads to it");
        // The name in a file that no analyzer reads can be how it is called.
        dead().write("deploy/jobs.yaml", "run: app._old\n").unverified("dead_code", "named at `deploy/jobs.yaml:1`");
        dead().write("app.py", &APP.replace("def _old", "@job\ndef _old")).at("app.py", (14, 15)).unverified("dead_code", "");

        let with = |cmd: &str, answer: Value| {
            let mut case = dead();
            case.answers.iter_mut().find(|a| a.0 == cmd).unwrap().1 = answer;
            case
        };
        with("entries", row(&["app.py:14", "app.run", "1"])).unverified("dead_code", "reached from the entry point `app.run`");
        with("namedCalls", row(&["_old", "_old()", "app.py", "40", "run"])).unverified("dead_code", "called at `app.py:40`");
        let mut routed = route(json!([]));
        routed["routes"][0]["handler"] = json!("_old");
        with("access", routed).unverified("dead_code", "handles the route");
    }

    #[test]
    fn a_function_that_others_can_call_is_not_dead() {
        let mut case = Case::new(&unused()).at("app.py", (13, 14)).write("app.py", &APP.replace("_old", "old"));
        case.answers[0].1 = trace("app.py", 14, 13, "old");
        case.unverified("dead_code", "`old` is named at `app.py:12`");
        case.answers[0].1 = trace("app.py", 14, 13, "<module>");
        case.unverified("dead_code", "not in one function with a name");
    }

    #[test]
    fn test_code_is_in_a_test_folder_and_nothing_else_runs_it() {
        let answers = || vec![("trace", trace("tests/t.py", 3, 2, "helper")), ("access", route(json!([]))), ("namedCalls", no_rows())];
        let test = || Case::new(&answers()).write("tests/t.py", "a\nb\nc\n").at("tests/t.py", (2, 3));
        test().verified("test_code", "nothing outside of them calls it");

        let mut called = test();
        called.answers[2].1 = row(&["helper", "helper()", "app.py", "9", "ping"]);
        called.unverified("test_code", "called at `app.py:9`, which is no test");
        let mut served = test();
        served.answers[1].1["routes"][0]["handler_files"] = json!(["tests/t.py"]);
        served.unverified("test_code", "registers it as the route `GET /ping`");
        Case::new(&answers()).unverified("test_code", "not in a folder of tests");
    }

    #[test]
    fn grounds_that_no_engine_knows_stay_unverified() {
        let case = Case::new(&[]);
        case.unverified("trusted_input", "only a rule of the threat model");
        case.unverified("out_of_scope", "only a rule of the threat model");
    }

    /// The answers of a real engine about the grounds of one finding, without a model.
    fn ask(root: &std::path::Path, atom: &std::path::Path, cases: &[(&'static str, u32, u32, &str, RefutationGround)]) -> Vec<GroundCheck> {
        let command = std::env::var("CHENNAI_ENGINE").expect("set CHENNAI_ENGINE");
        let mut engine = Engine::spawn(std::path::Path::new(&command), None, &[]).unwrap();
        engine.request::<Value>("open", json!({"path": atom, "sourceRoot": root})).unwrap();
        let (mut ctx, _) = ctx(Some(root), Box::new(|_| Reply::Say("")));
        ctx.engine = Some(Arc::new(Mutex::new(engine)));
        cases
            .iter()
            .map(|&(file, source, sink, cwe, ground)| {
                ctx.findings.lock().unwrap().findings.clear();
                let id = finding_at(&ctx, file, (source, sink), cwe, ProofState::Proven, "framework-input");
                let review = Review {
                    verdict: Verdict::Refuted,
                    ground: Some(ground),
                    reason: "r".into(),
                    citations: vec![],
                    check: None,
                };
                let check = check(&ctx, &get(&ctx, &id), &[], &review);
                println!("{file}:{source}-{sink} {ground:?}: {check:?}");
                check
            })
            .collect()
    }

    #[test]
    #[ignore = "needs a built engine in CHENNAI_ENGINE"]
    fn real_engine_verifies_no_false_ground_of_the_python_smoke_atom() {
        let smoke = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ci/smoke/python");
        // An atom that is open is locked, and another test uses this one.
        let dir = tempfile::tempdir().unwrap();
        let atom = dir.path().join("app.atom");
        std::fs::copy(smoke.join("app.atom"), &atom).unwrap();
        let grounds = [
            (RefutationGround::Sanitized, "no check limits"),
            (RefutationGround::Authorized, "finds no access check for"),
            (RefutationGround::DeadCode, ""),
            (RefutationGround::TestCode, "not in a folder of tests"),
        ];
        for (source, sink, cwe) in [(18, 12, "CWE-89"), (24, 25, "CWE-78")] {
            let checks = ask(&smoke, &atom, &grounds.map(|(ground, _)| ("app.py", source, sink, cwe, ground)));
            for (check, (ground, why)) in checks.iter().zip(grounds) {
                assert_eq!(check.state, CheckState::Unverified, "{ground:?}: {}", check.reason);
                assert!(check.reason.contains(why), "{ground:?}: {}", check.reason);
            }
        }
    }
}
