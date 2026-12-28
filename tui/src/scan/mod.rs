//! `chennai scan`: findings from the paths an analyzer lists and a fixed set of rules, without a
//! model.
//!
//! A path becomes a finding when a [`Rule`] covers the call it ends at and nothing on the path
//! speaks against it. What speaks against it, such as a check that a rule cannot judge, is
//! written down with the place, so that nothing disappears without a word. A finding of the scan
//! says that a path exists. Nobody has reviewed it.

mod android;
pub(crate) mod calls;
mod checks;
pub mod doctor;
mod dotnet;
mod facts;
mod graph;
pub use facts::MEMORY_REPORT;
pub use files::own_files;
pub mod files;
pub mod own;
pub(crate) mod parts;
pub mod rules;
pub mod run;
pub mod saves;
pub mod watch;
pub mod source;
pub mod surface;
mod templates;
mod text;
mod unicode;
pub use text::secrets;
#[cfg(test)]
mod tests;

use crate::agent::AgentCtx;
use crate::agent::change::Change;
use crate::agent::finding::{Confidence, Finding, Location, Severity};
use crate::agent::fingerprint::relative_file;
use crate::agent::markdown::visible;
use crate::agent::record::CheckedPath;
use crate::agent::proof::{Analyzer, Claim, FlowPath, bind};
use crate::agent::scope::is_dependency;
use crate::agent::submit::flow_steps;
use crate::engine::Engine;
use crate::shared::flow_proof::Ends;
use own::RuleSet;
use rules::{Origin, Rule};
pub use rules::{Input, input};
use serde_json::{Value, json};
pub(crate) use source::Sources;
use source::Around;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The most paths to ask an atom for, per kind of call.
const MAX_PATHS: usize = 1000;
/// The most places that a sentence about left-out paths names.
const MAX_PLACES: usize = 10;

/// The first places of a list, and how many more there are.
fn first_of(places: &[String]) -> String {
    let more = places.len().saturating_sub(MAX_PLACES);
    let shown = places[..places.len() - more].join(", ");
    if more > 0 { format!("{shown} and {more} more") } else { shown }
}
/// The tags of an atom that mark untrusted input.
const SOURCE_TAGS: &str = "framework-input|framework-route|cli-source";
/// The calls to look at in a library, where any caller may pass untrusted input.
const LIBRARY_TAGS: &[&str] = &["shell-exec", "sql", "code-execution"];

/// The language that most of the source files of the project are in, of those that atom analyzes.
pub fn main_language(source: &Path) -> Option<&'static str> {
    let reports = crate::shared::places::reports(source);
    let found = files::languages(source, &reports);
    found.into_iter().map(|(_, id)| id).find(|id| crate::analysis::Analyzer::for_language(id).is_none())
}

/// A path of an analyzer, with what the rules look at.
struct Candidate {
    path: FlowPath,
    ends: Ends,
    /// Whose input the path starts from.
    input: Input,
    /// Text is put together on the way.
    builds_text: bool,
    /// What the graph says about the path. None for an analyzer without one.
    facts: Option<graph::Facts>,
    /// A guard on the value that does not leave the path out.
    doubt: Option<String>,
    /// The checks and changes by the project's own code that the analyzer marks on the path.
    checks: Vec<graph::Check>,
}

/// What a scan found.
#[derive(Default)]
pub struct Scan {
    pub findings: Vec<Finding>,
    /// Paths that are not reported and what was not looked at, in sentences.
    pub left_out: Vec<String>,
    /// Whether all paths of the analyzer were read.
    pub complete: bool,
    /// The fingerprints of findings with a path through the change that is looked at.
    pub changed_paths: BTreeSet<String>,
    /// Paths with a check that someone has to judge, reported or left out.
    pub checked: Vec<CheckedPath>,
}

/// The most entries of [`Scan::checked`].
const MAX_CHECKED: usize = 200;
/// The most checks that one of them names. `trace_back` gives all.
const MAX_CHECKS_NAMED: usize = 4;

/// What the analyzer of the open project lists.
struct Listed {
    analyzer: Analyzer,
    candidates: Vec<Candidate>,
    gaps: Vec<String>,
    /// What was not asked about, in sentences.
    notes: Vec<String>,
    /// Whether all paths were read.
    complete: bool,
}

fn listed(ctx: &AgentCtx, set: &RuleSet) -> Result<Listed, String> {
    match (&ctx.engine, &ctx.backend) {
        (Some(engine), _) => {
            let AtomPaths { candidates, gaps, notes, capped } = atom_paths(&mut engine.lock().unwrap(), set)?;
            let roots = SOURCE_TAGS.split('|').map(String::from).collect();
            let analyzer = Analyzer { name: "atom".into(), version: None, roots };
            Ok(Listed { analyzer, candidates, gaps, notes, complete: !capped })
        }
        // A binary has no source, so there are only the records of blint.
        (None, Some(backend)) if backend.backend_name() == "blint" => Ok(Listed {
            analyzer: backend.analyzer(),
            candidates: Vec::new(),
            gaps: Vec::new(),
            notes: Vec::new(),
            complete: true,
        }),
        (None, Some(backend)) => {
            let flows = backend
                .flows()
                .ok_or_else(|| format!("{} lists no data flows, which the rules need", backend.backend_name()))?;
            let candidates = flows
                .paths
                .into_iter()
                .zip(flows.ends)
                .map(|(path, ends)| Candidate {
                    input: input(&ends.source),
                    path,
                    ends,
                    builds_text: false,
                    facts: None,
                    doubt: None,
                    checks: Vec::new(),
                })
                .collect();
            let complete = flows.gaps.iter().all(|g| is_normal(g));
            Ok(Listed { analyzer: backend.analyzer(), candidates, gaps: flows.gaps, notes: Vec::new(), complete })
        }
        (None, None) => Err("there is no analysis of the code".into()),
    }
}

/// rusi notes each macro it does not expand and each file no crate uses, which is normal.
fn is_normal(gap: &str) -> bool {
    gap.contains("bodies were not analyzed") || gap.contains("not reachable from any crate root")
}

/// The most gaps of an analyzer that are named to someone who opens its analysis.
const MAX_GAPS: usize = 5;

/// Sentences on what the open analysis does not hold, for someone who opens it without a scan. A tool
/// that could not read all it needed often ends well, and an empty result then looks like a good one.
pub fn shortfalls(ctx: &AgentCtx) -> Vec<String> {
    if ctx.engine.is_some() {
        return run::missing_files(ctx);
    }
    let Some(backend) = &ctx.backend else { return Vec::new() };
    let gaps = backend.flows().map(|f| f.gaps).unwrap_or_default();
    let mut gaps: Vec<String> = gaps.into_iter().filter(|g| !is_normal(g)).collect();
    let more = gaps.len().saturating_sub(MAX_GAPS);
    gaps.truncate(MAX_GAPS);
    let name = backend.backend_name();
    let mut said: Vec<String> = gaps.iter().map(|g| format!("Incomplete, {name}: {}", visible(g))).collect();
    if more > 0 {
        said.push(format!("Incomplete, {name}: and {more} more."));
    }
    said
}

/// Apply the rules to the project that is open in `ctx`.
pub fn scan(ctx: &AgentCtx) -> Result<Scan, String> {
    let set = own::active();
    let root = ctx.source_root.as_deref();
    let Listed { analyzer, candidates, gaps, notes, complete } = listed(ctx, set)?;
    let change = ctx.run.lock().unwrap().change.clone();
    let mut result = apply(candidates, &analyzer, root, set, change.as_deref());
    let facts = facts::facts(ctx, &set.calls);
    result.findings.extend(facts.findings);
    result.left_out.extend(facts.left_out);
    result.complete = complete && !facts.incomplete;
    result.left_out.extend(notes);
    result.left_out.extend(set.notes.iter().cloned());
    if root.is_some_and(|r| std::path::Path::new(r).join(own::PROJECT_FILE).exists()) {
        result.left_out.push(format!(
            "The project has rules of its own in {}. They were used only if --rules names them.",
            own::PROJECT_FILE
        ));
    }
    let gaps: BTreeSet<String> = gaps.into_iter().collect();
    result.left_out.extend(gaps.into_iter().map(|g| format!("{}: {g}", analyzer.name)));
    Ok(result)
}

struct AtomPaths {
    candidates: Vec<Candidate>,
    gaps: Vec<String>,
    /// What was not asked about, in sentences.
    notes: Vec<String>,
    /// Whether some paths were not read.
    capped: bool,
}

/// `name (count)` for the most frequent names.
fn counted(kinds: BTreeMap<String, usize>) -> String {
    let mut kinds: Vec<(String, usize)> = kinds.into_iter().collect();
    kinds.sort_by(|a, b| (b.1, &a.0).cmp(&(a.1, &b.0)));
    let shown: Vec<String> =
        kinds.iter().take(MAX_PLACES).map(|(kind, n)| format!("{} ({n})", kind.trim())).collect();
    let more = kinds.len().saturating_sub(MAX_PLACES);
    let more = if more > 0 { format!(" and {more} other kinds") } else { String::new() };
    format!("{}{more}", shown.join(", "))
}

fn atom_paths(engine: &mut Engine, set: &RuleSet) -> Result<AtomPaths, String> {
    let tags = rules::atom_tags(&set.rules);
    let words = setting_words(set);
    let known: Value =
        engine.request("query", json!({"kind": "tagNames", "limit": 1000})).map_err(|e| e.to_string())?;
    let present: BTreeSet<&str> = known["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row[0]["v"].as_str())
        .collect();
    // Asked first, because the engine refuses it for an atom that cannot show a path.
    let probe = json!({"preset": "sinks", "sinkTags": "sql", "take": 1, "limit": 1});
    engine.request::<Value>("flows", probe).map_err(|e| e.to_string())?;
    let library = !SOURCE_TAGS.split('|').any(|t| present.contains(t));
    let (mut found, mut gaps, mut notes) = (Vec::new(), Vec::new(), Vec::new());
    let (mut skipped, mut others) = (Vec::new(), BTreeMap::new());
    // Calls that are asked about without their tag.
    let by_name: BTreeSet<&str> = tags
        .iter()
        .filter(|t| t.0 == own::ANY_TAG)
        .flat_map(|t| &t.1)
        .map(|n| n.rsplit('.').next().unwrap_or(n))
        .collect();
    for (tag, names) in &tags {
        let tag = *tag;
        let named = tag == own::ANY_TAG;
        if !named && !present.contains(tag) {
            continue;
        }
        let follow_parameters = library && (named || LIBRARY_TAGS.contains(&tag));
        if library && !follow_parameters {
            skipped.push(tag);
        }
        // A library can also call what a rule file declares as input.
        let from_sources = !library || !set.sources.is_empty();
        for parameters in [true, false] {
            if !(if parameters { follow_parameters } else { from_sources }) {
                continue;
            }
            let args = json!({
                "preset": "sinks", "sinkTags": tag, "sourceTags": SOURCE_TAGS, "publicParameters": parameters,
                "sinkNames": names, "sourceNames": set.sources,
                // Calls with these tags are asked about by their tag alone.
                "coveredTags": tags.iter().filter(|t| t.1.is_empty()).map(|t| t.0).collect::<Vec<_>>(),
                "take": MAX_PATHS, "limit": MAX_PATHS, "guards": true, "settingWords": words,
            });
            let reply: Value = engine.request("flows", args).map_err(|e| e.to_string())?;
            for (name, count) in reply["otherCalls"].as_object().into_iter().flatten() {
                if by_name.contains(&name.as_str()) {
                    continue;
                }
                others.insert(format!("{tag} {name}"), count.as_u64().unwrap_or(0) as usize);
            }
            if reply["capped"] == true {
                gaps.push(format!(
                    "there are more than {MAX_PATHS} paths to `{tag}` calls, and only that many were read"
                ));
            }
            for flow in reply["flows"].as_array().ok_or("the engine's reply has no flows")? {
                let mut candidate = candidate(flow, tag, parameters);
                let declared = |s: &str| set.sources.iter().any(|name| name == s);
                if !parameters && flow["steps"][0]["symbol"].as_str().is_some_and(declared) {
                    candidate.ends.source = own::DECLARED.into();
                    candidate.input = Input::Remote;
                }
                found.push(candidate);
            }
        }
    }
    // A model's answer is input as well, and it matters where it is run.
    if present.contains(rules::MODEL_TAG) {
        for (tag, names) in &tags {
            let tag = *tag;
            if !present.contains(tag) || !LIBRARY_TAGS.contains(&tag) {
                continue;
            }
            let args = json!({
                "preset": "sinks", "sinkTags": tag, "sourceTags": rules::MODEL_TAG, "sinkNames": names,
                "take": MAX_PATHS, "limit": MAX_PATHS, "guards": true, "settingWords": words,
            });
            let reply: Value = engine.request("flows", args).map_err(|e| e.to_string())?;
            for flow in reply["flows"].as_array().ok_or("the engine's reply has no flows")? {
                let mut from_model = candidate(flow, tag, false);
                from_model.input = Input::Model;
                from_model.ends.source = rules::MODEL_TAG.into();
                found.push(from_model);
            }
        }
    }
    if !skipped.is_empty() {
        notes.push(format!(
            "The project has no entry point that the analyzer knows, so parameters of its public methods were \
             followed to shells, SQL and code that is run only. These other kinds of calls exist and were not \
             looked at: {}.",
            skipped.join(", ")
        ));
    }
    if !others.is_empty() {
        notes.push(format!(
            "No rule covers these calls, and it was not looked at whether input reaches them: {}.",
            counted(others)
        ));
    }
    Ok(AtomPaths { candidates: found, capped: !gaps.is_empty(), gaps, notes })
}

/// The words of the settings of the rules, and of the checks that name a way of reading, which the
/// engine looks for in the calls before a sink.
fn setting_words(set: &RuleSet) -> BTreeSet<&'static str> {
    set.rules
        .iter()
        .flat_map(|r| r.settings.iter().chain(r.checks.iter().filter(|c| !c.ends_with('('))))
        .copied()
        .collect()
}

/// One flow of the engine's reply.
fn candidate(flow: &Value, tag: &str, library: bool) -> Candidate {
    let steps = flow["steps"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let symbol = |s: &Value| s["symbol"].as_str().unwrap_or("").to_string();
    let call = steps.last().map_or(String::new(), |last| match symbol(last) {
        // A constructor has the name of its class in the code only.
        name if name == "<init>" => {
            let code = last["code"].as_str().unwrap_or("");
            code.trim_start_matches("new ").split(['(', '<']).next().unwrap_or("").to_string()
        }
        // Any `exec` of Java is that of its runtime.
        name if name == "exec" && last["file"].as_str().is_some_and(|f| f.ends_with(".java") || f.ends_with(".scala")) => {
            "Runtime.exec".to_string()
        }
        // The rules know calls without a tag by their class or receiver too.
        name if tag == own::ANY_TAG && name.starts_with("<operator>") => {
            last["code"].as_str().and_then(|c| c.split_once(':')).map_or(name, |(text, _)| format!("{text}:"))
        }
        name if tag == own::ANY_TAG => {
            let class = flow["sinkName"].as_str().unwrap_or("").split(':').next().unwrap_or("");
            let code = last["code"].as_str().unwrap_or("").split('(').next().unwrap_or("");
            let mut names: Vec<&str> = [code, class].into_iter().filter(|n| n.ends_with(&name)).collect();
            names.dedup();
            if names.is_empty() { name } else { names.join(" ") }
        }
        name => name,
    });
    let tags = |v: &Value| -> Vec<String> {
        v.as_array().into_iter().flatten().filter_map(|t| t.as_str().map(String::from)).collect()
    };
    let source = if library { "parameter".to_string() } else { tags(&flow["sourceTags"]).join(" ") };
    let name = flow["sinkArgumentName"].as_str().map(String::from);
    Candidate {
        input: rules::input(&source),
        facts: serde_json::from_value(flow["facts"].clone()).ok(),
        doubt: None,
        checks: checks_of(flow),
        path: FlowPath { id: None, steps: flow_steps(flow) },
        ends: Ends {
            source,
            sink: tag.to_string(),
            call,
            argument: flow["sinkArgument"].as_i64().map(|n| (n, name)),
            goes_on: false,
        },
        builds_text: steps.iter().any(|s| {
            let name = symbol(s);
            name.starts_with("<operator>.addition")
                || name.starts_with("<operator>.formatString")
                || name.starts_with("<operator>.stringExpression")
                // atom reads Scala from its classes, where the last one stands for `+` and `s"..."`.
                || matches!(name.as_str(), "append" | "concat" | "format" | "formatted" | "makeConcatWithConstants")
        }),
    }
}

/// The checks of a flow of the engine: the conditions on the value, else the steps that are part of
/// a check or change, else only how many there are.
fn checks_of(flow: &Value) -> Vec<graph::Check> {
    let listed = |all: &Value, wanted: &dyn Fn(&Value) -> bool| -> Vec<graph::Check> {
        let made = all.as_array().into_iter().flatten().filter(|c| wanted(c)).map(|c| graph::Check {
            what: c["code"].as_str().unwrap_or_default().to_string(),
            file: c["file"].as_str().map(String::from),
            line: c["line"].as_u64().and_then(|l| u32::try_from(l).ok()).filter(|l| *l > 0),
        });
        made.collect()
    };
    let conditions = listed(&flow["facts"]["guards"], &|g| {
        matches!(g["kind"].as_str(), Some("condition" | "replaces" | "after"))
    });
    if !conditions.is_empty() {
        return conditions;
    }
    // A name on such a step is only the value that the check or change is given.
    let mut steps = listed(&flow["steps"], &|s| matches!(s["kind"].as_str(), Some("check" | "sanitizer")));
    let has_checks = !steps.is_empty() || flow["checks"].as_u64().unwrap_or(0) > 0;
    steps.retain(|s| s.what.ends_with(')'));
    if steps.is_empty() && has_checks {
        return vec![graph::Check { what: "a check or change by the project's own code".into(), file: None, line: None }];
    }
    steps
}

/// Why a path is not a finding.
enum Answer {
    /// With a guard on the value that does not leave the path out.
    Report(&'static Rule, Option<String>),
    LeftOut(&'static Rule, String),
    /// Left out for a check that may not be enough, which someone who reads it can tell.
    Checked(&'static Rule, String, Vec<graph::Check>),
    /// No rule is about this kind of call or input.
    NoRule(String),
    Nothing,
}

/// The findings that end at one call, with the paths of each.
type Place = (&'static str, String, u32);

fn apply(
    candidates: Vec<Candidate>,
    analyzer: &Analyzer,
    root: Option<&str>,
    set: &RuleSet,
    change: Option<&Change>,
) -> Scan {
    let mut sources = Sources::new(root);
    let mut groups: BTreeMap<Place, (&'static Rule, Vec<Candidate>)> = BTreeMap::new();
    let mut left_out: BTreeMap<(&'static str, String), BTreeSet<(String, u32)>> = BTreeMap::new();
    let mut no_rule: Vec<(String, (String, u32))> = Vec::new();
    let mut checked: Vec<(&'static Rule, Place, graph::Check)> = Vec::new();
    for mut candidate in candidates {
        for step in &mut candidate.path.steps {
            step.file = relative_file(root, &step.file);
        }
        let place = candidate.path.steps.last().map(|s| (s.file.clone(), s.line.unwrap_or(0))).unwrap_or_default();
        if analyzer.name == "atom" && candidate.input == Input::Remote && candidate.ends.source != own::DECLARED
            && let Some(first) = candidate.path.steps.first()
            && let Some(source) = candidate.facts.as_ref().and_then(|f| f.source.as_ref())
        {
            candidate.input = source::confirm(first, &candidate.ends.source, source);
        }
        match judge(&candidate, &analyzer.name, root, &mut sources, set) {
            Answer::Report(rule, doubt) => {
                candidate.doubt = doubt;
                let key = (rule.id, place.0, place.1);
                groups.entry(key).or_insert((rule, Vec::new())).1.push(candidate);
            }
            Answer::LeftOut(rule, reason) => {
                left_out.entry((rule.id, reason)).or_default().insert(place);
            }
            Answer::Checked(rule, reason, checks) => {
                let at = (rule.id, place.0.clone(), place.1);
                checked.extend(checks.into_iter().map(|c| (rule, at.clone(), c)));
                left_out.entry((rule.id, reason)).or_default().insert(place);
            }
            Answer::NoRule(kind) => no_rule.push((kind, place)),
            Answer::Nothing => {}
        }
    }

    // An atom can have one call under several tags, and one of them with a rule is enough.
    let judged: BTreeSet<(String, u32)> = groups
        .keys()
        .map(|(_, file, line)| (file.clone(), *line))
        .chain(left_out.values().flatten().cloned())
        .collect();
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for (kind, place) in no_rule {
        if !judged.contains(&place) {
            *kinds.entry(kind).or_default() += 1;
        }
    }

    let mut result = Scan { complete: true, ..Default::default() };
    for ((rule, reason), mut places) in left_out {
        places.retain(|(file, line)| !groups.contains_key(&(rule, file.clone(), *line)));
        if places.is_empty() {
            continue;
        }
        let named: Vec<String> = places.iter().map(|(f, l)| format!("{f}:{l}")).collect();
        result.left_out.push(format!(
            "The rule {rule} did not report {} call(s) that input reaches, because {reason}: {}.",
            places.len(),
            first_of(&named)
        ));
    }
    if !kinds.is_empty() {
        result.left_out.push(format!("No rule covers the paths to these calls: {}.", counted(kinds)));
    }
    for (key, (rule, paths)) in &groups {
        let found = paths.iter().flat_map(|c| c.checks.iter().cloned());
        checked.extend(found.map(|c| (*rule, key.clone(), c)));
        for path in paths {
            // The shortest path is the proof, and a doubt of any path is worth a look.
            if path.checks.is_empty() && let Some(doubt) = &path.doubt {
                checked.push((rule, key.clone(), graph::Check { what: doubt.clone(), file: None, line: None }));
            }
        }
    }
    // One entry for a call, with what stands on any path to it.
    let mut queue: BTreeMap<Place, (&'static Rule, Vec<graph::Check>)> = BTreeMap::new();
    for (rule, key, check) in checked {
        let (_, checks) = queue.entry(key).or_insert_with(|| (rule, Vec::new()));
        if !checks.contains(&check) {
            checks.push(check);
        }
    }
    result.checked.extend(queue.into_iter().take(MAX_CHECKED).map(|(key, (rule, checks))| {
        let first = checks.iter().find(|c| c.line.is_some()).or(checks.first());
        let mut names: Vec<&str> = checks.iter().filter(|c| c.line.is_some()).map(|c| c.what.as_str()).collect();
        names.dedup();
        if names.is_empty() {
            names.extend(checks.first().map(|c| c.what.as_str()));
        }
        CheckedPath {
            reported: groups.contains_key(&key),
            check: names.into_iter().take(MAX_CHECKS_NAMED).collect::<Vec<_>>().join("; "),
            check_file: first.and_then(|c| c.file.as_ref()).map(|f| relative_file(root, f)),
            check_line: first.and_then(|c| c.line),
            rule: rule.id.to_string(),
            cwe: rule.cwe.to_string(),
            line: (key.2 > 0).then_some(key.2),
            file: key.1,
        }
    }));
    for (rule, paths) in groups.into_values() {
        let changed = change.is_some_and(|change| {
            paths.iter().flat_map(|c| &c.path.steps).any(|step| change.holds(&step.file, step.line))
        });
        let finding = finding(rule, paths, analyzer, root);
        if changed {
            result.changed_paths.insert(finding.fingerprint.clone());
        }
        result.findings.push(finding);
    }
    result
}

fn judge(
    candidate: &Candidate,
    analyzer: &str,
    root: Option<&str>,
    sources: &mut Sources,
    set: &RuleSet,
) -> Answer {
    let Candidate { path, ends, input, .. } = candidate;
    let (Some(first), Some(last)) = (path.steps.first(), path.steps.last()) else { return Answer::Nothing };
    if ends.goes_on || path.steps.len() < 2 || ends.call.starts_with("<operator>.assignment") {
        return Answer::Nothing;
    }
    let mut covered = false;
    let mut chosen = None;
    let mut other_argument = None;
    for rule in set.rules.iter().copied() {
        for sink in rule.sinks.iter().filter(|s| s.is(analyzer, &ends.sink, &ends.call) && s.is_in(&last.file)) {
            covered = true;
            if !sink.takes(ends.argument.as_ref()) {
                other_argument.get_or_insert(rule);
                continue;
            }
            chosen.get_or_insert((rule, sink.need));
        }
    }
    if !covered {
        let call = ends.call.split(' ').next().unwrap_or(&ends.call);
        return Answer::NoRule(format!("{} {call}", ends.sink));
    }
    if *input == Input::Other {
        return Answer::NoRule(format!("{} {} from {}", ends.sink, ends.call, ends.source));
    }
    let Some((rule, need)) = chosen else {
        return other_argument.map_or(Answer::Nothing, |rule| {
            Answer::LeftOut(rule, "the value is another argument of the call, such as a bound value".into())
        });
    };
    let no = |reason: &str| Answer::LeftOut(rule, reason.to_string());
    if last.line.is_none() || first.line.is_none() {
        return no("the analyzer gives no line for one end of the path");
    }
    if is_test(&last.file) {
        return no("the call is in a test");
    }
    if is_example(&last.file) {
        return no("the call is in an example");
    }
    if sources.is_generated(&last.file) {
        return no("the call is in a generated file");
    }
    if is_elsewhere(root, &last.file) {
        return no("the call is in a dependency");
    }
    match input {
        Input::Settings => return no("the value comes from the settings or a file of the program"),
        Input::Local if rule.origin == Origin::Remote => {
            return no("the value comes from the person who runs the program");
        }
        Input::Field => return no("the value is a field of an object that does not look like a request"),
        Input::Parameter if analyzer != "atom" || ends.source != "parameter" => {
            return no("the value is a parameter, and the analyzer shows no input that reaches it");
        }
        Input::Parameter if !candidate.builds_text => {
            return no("the value is a parameter of a public method, and no text is put together");
        }
        _ => {}
    }
    if rule.id == "nosql-injection" && !sources.has_document_database(&last.file) {
        return no("the package names no document database, so the query is one of another kind");
    }
    if rule.id == "ssrf" && runs_in_browser(&last.file) && !path.steps.iter().any(|s| names_a_request(&s.code)) {
        return no("the code runs in a browser, so the server sends no request");
    }
    // Only the content of an uploaded file is that of the sender, not the path that PHP puts it at.
    if rule.id == "path-traversal" && is_made_by_php(path.steps.iter().map(|s| s.code.as_str())) {
        return no("the value is the path that PHP makes for an uploaded file");
    }
    let validators = set.validators(rule.id);
    // Without a graph the source text says what is around the path.
    if analyzer != "atom" {
        let text = sources.around(path);
        if let Some(call) = text.leaves_object() {
            return no(&whole_object(&call));
        }
        if let Some(reason) = text.unmet(need, ends.argument.as_ref(), &ends.call) {
            return no(&reason);
        }
        if let Some((check, at)) = text.check(&validators, &ends.call) {
            return no(&declared(&check, &at));
        }
        if let Some((setting, at)) = text.setting(rule.settings) {
            return Answer::Checked(rule, is_set(&setting, &at), vec![graph::Check::at(setting, &at)]);
        }
        if let Some((check, at)) = text.check(rule.checks, &ends.call) {
            return Answer::Checked(rule, not_judged(&check, &at), vec![graph::Check::at(check, &at)]);
        }
        let at = last.line.unwrap_or(0);
        return match checks::proven(sources, rule.id, &last.file, at, &ends.call) {
            Some(reason) if reason.starts_with("every value of the call is checked") => {
                let check = graph::Check { what: reason.clone(), file: None, line: None };
                Answer::Checked(rule, reason, vec![check])
            }
            Some(reason) => Answer::LeftOut(rule, reason),
            None => Answer::Report(rule, None),
        };
    }
    let Some(facts) = &candidate.facts else { return Answer::Report(rule, None) };
    let text = Around::of_graph(path, facts);
    if let Some(call) = text.leaves_object() {
        return no(&whole_object(&call));
    }
    if let Some(reason) = text.unmet(need, ends.argument.as_ref(), &ends.call) {
        return no(&reason);
    }
    if let Some((check, at)) = facts.check(&validators) {
        return no(&declared(&check, &at));
    }
    if let Some((setting, at)) = facts.setting(rule.settings) {
        return Answer::Checked(rule, is_set(&setting, &at), vec![graph::Check::at(setting, &at)]);
    }
    if let Some((check, at)) = facts.number() {
        return no(&not_judged(&check, &at));
    }
    if let Some((check, at)) = facts.check(rule.checks) {
        return Answer::Checked(rule, not_judged(&check, &at), vec![graph::Check::at(check, &at)]);
    }
    match facts.proven(rule, &validators) {
        Some((reason, checks)) if !checks.is_empty() => Answer::Checked(rule, reason, checks),
        Some((reason, _)) => Answer::LeftOut(rule, reason),
        None => Answer::Report(rule, facts.doubt(rule, &validators)),
    }
}

fn whole_object(call: &str) -> String {
    format!("the value only goes into the whole object, and `{call}` does not name it")
}

fn declared(check: &str, at: &str) -> String {
    format!("`{check}` is used on the value first ({at}), and a rule file declares it as a validator")
}

fn is_set(setting: &str, at: &str) -> String {
    format!("`{setting}` is set before the call ({at}) and a rule cannot tell if that is enough")
}

fn not_judged(check: &str, at: &str) -> String {
    format!("`{check}` is used on the value first ({at}) and a rule cannot tell if that is enough")
}

/// Whether a file is outside the project or in a dependency that lies in it.
fn is_elsewhere(root: Option<&str>, file: &str) -> bool {
    let has_drive = file.as_bytes().get(1..3) == Some(b":/");
    file.starts_with('/') || has_drive || is_dependency(root, file)
}

/// Whether what reaches the sink on a path with these steps is a path that PHP made.
/// That is so where the path starts at an element of `$_FILES` that the sender does not name a file
/// with, and passes through `tmp_name`: the engine follows flows between the elements.
fn is_made_by_php<'a>(mut steps: impl Iterator<Item = &'a str>) -> bool {
    let Some(first) = steps.next() else { return false };
    let named = ["name", "full_path"].iter().any(|n| first.ends_with(&format!("['{n}']")) || first.ends_with(&format!("[\"{n}\"]")));
    first.starts_with("$_FILES[") && !named && std::iter::once(first).chain(steps).any(is_upload_path)
}

/// Whether `code` reads where PHP put an uploaded file.
fn is_upload_path(code: &str) -> bool {
    let element = code.strip_suffix("['tmp_name']").or_else(|| code.strip_suffix("[\"tmp_name\"]"));
    element.is_some_and(|e| e.starts_with("$_FILES["))
}

/// Whether a script is in a folder that a server hands out.
pub(crate) fn runs_in_browser(file: &str) -> bool {
    let is_script = [".js", ".ts", ".jsx", ".tsx", ".mjs", ".vue", ".svelte"].iter().any(|e| file.ends_with(e));
    // Frameworks run the files of these folders on the server.
    let on_server = file.split('/').any(|d| matches!(d, "api" | "server"));
    is_script && !on_server && file.split('/').rev().skip(1).any(|d| matches!(d, "frontend" | "static" | "public"))
}

/// Whether code takes something from the request that a server got.
fn names_a_request(code: &str) -> bool {
    code.split(|c: char| !c.is_alphanumeric() && c != '_').any(|w| matches!(w, "req" | "request" | "ctx" | "searchParams"))
}

/// Whether a file is in a folder of examples beside the code. In Java the folder can be part of a package.
pub(crate) fn is_example(file: &str) -> bool {
    let folders = file.rsplit_once('/').map_or("", |(folders, _)| folders).split('/');
    folders.take_while(|d| !matches!(*d, "src" | "java" | "kotlin")).any(|d| d == "examples")
}

/// Whether a file holds tests, going by the names that test runners look for.
pub(crate) fn is_test(file: &str) -> bool {
    let mut parts: Vec<&str> = file.split('/').collect();
    let name = parts.pop().unwrap_or("");
    let stem = name.split('.').next().unwrap_or("");
    parts.iter().any(|d| matches!(*d, "test" | "tests" | "__tests__" | "spec" | "testdata" | "fixtures" | "__fixtures__"))
        // `test.js` can also hold the settings for tests.
        || matches!(name, "test.c" | "test.cc" | "test.cpp" | "tests.c" | "tests.cpp" | "tests.py" | "tests.rs")
        || stem.starts_with("test_")
        || stem.ends_with("_test")
        || name.contains(".test.")
        || name.contains(".spec.")
        || (name.ends_with("Test.java") || name.ends_with("Tests.cs") || name.ends_with("Test.kt"))
}

/// One finding for the paths that end at one call. The shortest of them is its proof.
fn finding(rule: &Rule, mut paths: Vec<Candidate>, analyzer: &Analyzer, root: Option<&str>) -> Finding {
    let order = |c: &Candidate| {
        let trust = match c.input {
            Input::Remote => 0,
            Input::Model => 1,
            Input::Local => 2,
            _ => 3,
        };
        let steps: Vec<_> = c.path.steps.iter().map(|s| (s.file.clone(), s.line, s.code.clone())).collect();
        (trust, c.doubt.is_some(), steps.len(), steps, c.path.id.clone())
    };
    paths.sort_by_cached_key(order);
    let count = paths.len();
    let location = |path: &FlowPath, first: bool, tag: &str| {
        let step = if first { path.steps.first() } else { path.steps.last() };
        let step = step.expect("a judged path has two ends");
        Location { file: step.file.clone(), line: step.line, tag: (!tag.is_empty()).then(|| tag.to_string()) }
    };
    let best = &paths[0];
    let source = location(&best.path, true, &best.ends.source);
    let sink = location(&best.path, false, &best.ends.sink);
    let mut other_sources: Vec<Location> =
        paths[1..].iter().map(|c| location(&c.path, true, &c.ends.source)).collect();
    other_sources.sort_by(|a, b| (&a.file, a.line, &a.tag).cmp(&(&b.file, b.line, &b.tag)));
    other_sources.dedup_by(|a, b| (&a.file, a.line) == (&b.file, b.line));
    other_sources.retain(|s| (&s.file, s.line) != (&source.file, source.line));

    let (title, confidence) = match best.input {
        Input::Remote => (format!("Untrusted input reaches {}", rule.reaches), Confidence::Plausible),
        Input::Model => (format!("The answer of a language model reaches {}", rule.reaches), Confidence::Plausible),
        Input::Local => (format!("Input of the person who runs the program reaches {}", rule.reaches), Confidence::Low),
        _ => (
            format!("A parameter of a public method reaches {}; where its value comes from is not known", rule.reaches),
            Confidence::Low,
        ),
    };
    let reference = best.path.id.clone().unwrap_or_else(|| format!("rule {}", rule.id));
    let claim = Claim { source: &source, sink: &sink };
    let mut proof = bind(claim, std::slice::from_ref(&best.path), true, &reference, Some(analyzer.clone()));
    proof.path_count = count;
    let mut confidence = confidence;
    // Every path to the call has a guard that may be meant to stop it.
    if let Some(doubt) = &best.doubt {
        confidence = Confidence::Low;
        proof.reason = format!("{}; {doubt}", proof.reason.trim_end_matches('.'));
    }
    let mut finding = Finding {
        id: String::new(),
        fingerprint: String::new(),
        title,
        severity: rule.severity.clone(),
        cwe: Some(rule.cwe.to_string()),
        confidence,
        asserted: false,
        source,
        sink,
        other_sources,
        other_sinks: Vec::new(),
        proof: proof.limit_to(Some(rule.cwe)),
        sanitizers_checked: Vec::new(),
        grounded_by: Some(format!("the rule {} of chennai scan", rule.id)),
        origin: None,
        remediation: Some(rule.remediation.to_string()),
        review: None,
        reproduction: None,
        rating: None,
        group: None,
        scope: Default::default(),
        triage: None,
        code_digest: None,
    };
    finding.settle(root);
    finding
}

/// The built-in rules with their CWE.
#[cfg(test)]
pub fn rule_classes() -> impl Iterator<Item = (&'static str, &'static str)> {
    rules::RULES.iter().map(|r| (r.id, r.cwe)).chain(calls::CALL_RULES.iter().map(|r| (r.id, r.cwe)))
}

/// The rules, one line each, for `chennai scan --list-rules`.
pub fn list_rules() -> String {
    let mut lines = Vec::new();
    for rule in &own::active().rules {
        let mut analyzers: Vec<&str> = rule.sinks.iter().map(|s| s.analyzer).collect();
        analyzers.dedup();
        let severity: &Severity = &rule.severity;
        lines.push(format!(
            "{:<24} {:<9} {:<7} input reaches {} ({})",
            rule.id,
            rule.cwe,
            format!("{severity:?}"),
            rule.reaches,
            analyzers.join(", ")
        ));
    }
    for rule in &own::active().calls {
        let severity = format!("{:?}", rule.severity);
        lines.push(format!("{:<24} {:<9} {severity:<7} {} (atom)", rule.id, rule.cwe, rule.title));
    }
    lines.join("\n")
}

#[cfg(test)]
mod upload_tests {
    #[test]
    fn a_value_that_input_put_at_the_path_of_an_upload_is_not_one_of_php() {
        assert!(!super::is_made_by_php(["$_GET[\"p\"]", "$_GET[\"p\"]", "$_FILES[\"f\"][\"tmp_name\"]"].into_iter()));
        assert!(!super::is_made_by_php(["$_FILES[\"f\"][\"name\"]", "$_FILES[\"f\"][\"tmp_name\"]"].into_iter()));
        assert!(super::is_made_by_php(["$_FILES[\"f\"][\"type\"]", "$_FILES[\"f\"][\"tmp_name\"]", "$t"].into_iter()));
        assert!(super::is_made_by_php(["$_FILES[\"f\"][\"tmp_name\"]"].into_iter()));
    }

    #[test]
    fn the_path_of_an_upload_is_one_of_php() {
        assert!(super::is_upload_path("$_FILES[\"f\"][\"tmp_name\"]"));
        assert!(super::is_upload_path("$_FILES['f']['tmp_name']"));
        assert!(!super::is_upload_path("$_FILES[\"f\"][\"name\"]"));
        assert!(!super::is_upload_path("$row[\"tmp_name\"]"));
    }
}
