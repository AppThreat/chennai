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
/// The most functions that are followed from the code to the tests that run it.
const MAX_FUNCTIONS: usize = 100;
/// The most bytes that are searched for the name of a function.
const MAX_SEARCHED: u64 = 1024 * 1024 * 1024;
/// The most files and folders that are searched for it.
const MAX_ENTRIES: usize = 200_000;
/// The claims that a check of the caller is missing: authorization, authentication for a critical
/// function, and direct requests for a page.
const MISSING_ACCESS: [&str; 3] = ["862", "306", "425"];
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
    if finding.origin == Some(super::finding::Origin::Fuzz) {
        return GroundCheck::unverified("the failure was shown by running the code, so a person decides whether the reason holds");
    }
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
        Some(RefutationGround::HarnessMisuse | RefutationGround::Intended) => Err("it is a ground for fuzz results only".into()),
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

    /// The answer of `access`, and all routes in it.
    fn routes(&self, what: &str) -> Result<(Value, Vec<Route>), String> {
        let data = self.ask(what, "access", json!({}))?;
        let all: Vec<Route> = serde_json::from_value(data["routes"].clone())
            .map_err(|e| format!("{what} could not be checked: the routes of the engine could not be read: {e}"))?;
        if data["total"].as_u64() != Some(all.len() as u64) {
            return Err(format!("{what} could not be checked: the engine does not list all routes"));
        }
        Ok((data, all))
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
        let cwe = self.finding.cwe.as_deref().unwrap_or_default().trim();
        let digits = cwe.trim_start_matches(|c: char| !c.is_ascii_digit());
        if !MISSING_ACCESS.contains(&digits) {
            return Err(match cwe_family(cwe).as_str() {
                "authorization" | "authentication" => {
                    "the claim is that the access check is wrong, so that there is one does not settle it".into()
                }
                _ => "an access check does not stop this weakness: a caller who may use the route may still not do \
                      what the weakness allows"
                    .into(),
            });
        }
        let (data, all) = self.routes(what)?;
        let global: Vec<Protection> = serde_json::from_value(data["global"].clone()).unwrap_or_default();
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
            if let Some((place, _)) = self.callers(what, &name)?.first() {
                return Err(format!("{} is called at {}", code_span(&name), place.words()));
            }
            let (_, all) = self.routes(what)?;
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

    /// Where a function with this name is called, and the function that each call is in.
    fn callers(&self, what: &str, name: &str) -> Result<Vec<(Place, String)>, String> {
        let args = json!({"kind": "namedCalls", "pattern": regex::escape(name), "limit": MAX_CALLS});
        let data = self.ask(what, "query", args)?;
        let rows = list(&data, "rows");
        if data["total"].as_u64() != Some(rows.len() as u64) {
            return Err(format!("{what} could not be checked: there are more calls of {} than were read", code_span(name)));
        }
        let cell = |row: &Value, at: usize| row[at]["v"].as_str().unwrap_or_default().to_string();
        let call = |row: &Value| {
            (Place { file: cell(row, 2), line: cell(row, 3).parse().unwrap_or(0) }, cell(row, 4))
        };
        Ok(rows.iter().map(call).collect())
    }

    /// Whether the only line of the project that names a function is where it is defined, as one that
    /// nothing outside its file or package can use. The graph misses calls by a name in a text, in a
    /// configuration file or in code that the analyzer does not read.
    fn is_named_once(&self, name: &str, sink: &Place) -> Result<(), String> {
        let root = self.root.map(Path::new).ok_or("there is no source root to search for the name")?;
        let mut definition = None;
        let mut left = MAX_SEARCHED;
        for file in self.every_file(root)? {
            let unread = || format!("{} could not be searched for {}", code_span(&file), code_span(name));
            let path = root.join(&file);
            let size = path.metadata().map_err(|_| unread())?.len();
            left = left.checked_sub(size).ok_or("the project is too large to search for the name")?;
            let bytes = std::fs::read(&path).map_err(|_| unread())?;
            let text = String::from_utf8_lossy(&bytes);
            // Compiled code, or text of two bytes for each character. What was compiled from the file of
            // the function repeats its name.
            if text.contains('\0') {
                let named = has_word(&text, name) || has_word(&text.replace('\0', ""), name);
                if named && !is_compiled_from(&file, &sink.file) {
                    return Err(format!("{} is named in {}", code_span(name), code_span(&file)));
                }
                continue;
            }
            for (at, line) in text.lines().enumerate().filter(|(_, l)| has_word(l, name)) {
                let place = Place { file: file.clone(), line: u32::try_from(at + 1).unwrap_or(u32::MAX) };
                let defines = same_file(&file, &sink.file) && place.line <= sink.line && defines_private(&file, line, name);
                if !defines || definition.is_some() {
                    return Err(format!("{} is named at {}", code_span(name), place.words()));
                }
                definition = Some((text.to_string(), at));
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

    /// All files below `root`, also hidden ones and those of installed packages, which can say what to
    /// call. Only the history of git, what chennai wrote and atoms are left out.
    fn every_file(&self, root: &Path) -> Result<Vec<String>, String> {
        let shown = |path: &Path| path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/");
        let unread = |path: &Path| format!("{} could not be searched for the name", code_span(&shown(path)));
        let reports = crate::shared::places::reports(root);
        let written = [Some(root.join(".git")), Some(root.join(".chen")), Some(reports), self.reports.map(Path::to_path_buf)];
        let mut found = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        let mut seen = 0;
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).map_err(|_| unread(&dir))? {
                let entry = entry.map_err(|_| unread(&dir))?;
                seen += 1;
                if seen > MAX_ENTRIES {
                    return Err("the project has too many files to search for the name".into());
                }
                let path = entry.path();
                let kind = entry.file_type().map_err(|_| unread(&path))?;
                if written.iter().flatten().any(|w| *w == path) || path.extension().is_some_and(|e| e == "atom") {
                    continue;
                }
                if kind.is_dir() {
                    pending.push(path);
                } else if kind.is_file() {
                    found.push(shown(&path));
                } else if kind.is_symlink() && !is_installed(&shown(&path)) {
                    // What a link inside the project leads to is searched by itself, and one that leads
                    // nowhere names nothing.
                    let inside = root.canonicalize().map_err(|_| unread(root))?;
                    if path.canonicalize().is_ok_and(|to| !to.starts_with(inside)) {
                        return Err(format!("{} leads out of the project, where the name was not searched", code_span(&shown(&path))));
                    }
                }
            }
        }
        Ok(found)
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
            self.is_run_by_tests(what, &sink)?;
            roots.insert(format!("{} is in a folder of tests or examples, and nothing outside of them runs it", code_span(&file)));
        }
        Ok(roots.into_iter().collect::<Vec<_>>().join("; "))
    }

    /// Whether every way to the code begins in a test or an example. Callers are followed, since a test
    /// can stand between the program and its helper.
    fn is_run_by_tests(&self, what: &str, sink: &Place) -> Result<(), String> {
        let (_, all) = self.routes(what)?;
        let outside = |f: &str| !scan::is_test(f) && !scan::is_example(f);
        let mut pending = vec![(self.function_at(what, sink)?, sink.clone())];
        let mut seen = BTreeSet::new();
        while let Some((name, place)) = pending.pop() {
            let served = |r: &&Route| outside(&r.file) && r.handler_files.iter().any(|f| same_file(f, &place.file));
            if let Some(route) = all.iter().find(served) {
                return Err(format!("{} registers a function of {} as the route {}", routes::place(route), code_span(&place.file), routes::title(route)));
            }
            // A test runner starts a file with the name of a test, and no name leads to its callers. The
            // same holds for a constructor, which is called by the name of its class.
            if !is_called_by_its_name(&name) {
                if scan::is_test(place.file.rsplit(['/', '\\']).next().unwrap_or_default()) {
                    continue;
                }
                return Err(format!("{} is in no function whose callers can be looked up", place.words()));
            }
            if !seen.insert(name.clone()) {
                continue;
            }
            if seen.len() > MAX_FUNCTIONS {
                return Err(format!("{what} could not be checked: more than {MAX_FUNCTIONS} functions lead to it"));
            }
            for (place, caller) in self.callers(what, &name)? {
                if outside(&place.file.replace('\\', "/")) {
                    return Err(format!("{} is called at {}, which is no test", code_span(&name), place.words()));
                }
                pending.push((caller, place));
            }
        }
        Ok(())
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

/// Whether the calls of a function have its name.
fn is_called_by_its_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(is_name) && !name.starts_with("__") && !matches!(name, "constructor" | "anonymous")
}

pub(crate) fn has_word(line: &str, word: &str) -> bool {
    !word.is_empty()
        && line
            .match_indices(word)
            .any(|(at, _)| !line[..at].ends_with(is_name) && !line[at + word.len()..].starts_with(is_name))
}

/// Whether a file is in a folder of installed packages, whose links lead to the tools of the machine.
fn is_installed(file: &str) -> bool {
    file.split('/').any(|d| matches!(d, "node_modules" | "site-packages" | "venv" | ".venv"))
}

/// Whether a file is the compiled form of a source file, by its name: `a.cpython-313.pyc` of `a.py` and
/// `A$1.class` of `A.java`.
fn is_compiled_from(file: &str, source: &str) -> bool {
    let name = |f: &str| f.rsplit(['/', '\\']).next().unwrap_or_default().to_string();
    let stem = |f: &str| name(f).split(['.', '$']).next().unwrap_or_default().to_string();
    let compiled = file.rsplit_once('.').is_some_and(|(_, e)| matches!(e, "pyc" | "class" | "o" | "obj"));
    compiled && !stem(file).is_empty() && stem(file) == stem(source)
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
mod tests;
