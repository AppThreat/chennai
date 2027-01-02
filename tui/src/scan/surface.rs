//! `chennai surface`: where input enters a project, which dangerous calls it reaches from there,
//! and which functions most of the paths go through.
//!
//! This is an overview of the paths to all calls that some rule is about, with those that no rule
//! reports. It says nothing about whether a path is a weakness.

use super::{Input, is_elsewhere, Listed, is_test, listed, own};
use crate::agent::AgentCtx;
use crate::agent::fingerprint::relative_file;
use crate::agent::markdown::visible;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// The most entries of each list in the text. The JSON form has all of them.
const MAX_SHOWN: usize = 25;
const MAX_HUBS: usize = 10;
/// The most places of one call that an entry names in the text.
const MAX_PLACES: usize = 4;

#[derive(Debug, Serialize)]
pub struct Surface {
    schema: &'static str,
    analyzer: String,
    pub entries: Vec<Entry>,
    pub hubs: Vec<Hub>,
    /// Places where input enters and from which no dangerous call is reached.
    quiet: Vec<String>,
    /// What the analyzer says about HTTP endpoints, as its own text.
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoints: Option<String>,
    pub not_assessed: Vec<String>,
    /// Every function that a path goes through, for who asks about one of them.
    #[serde(skip)]
    pub on_path: Vec<OnPath>,
}

/// A function that input gets to on its way to a dangerous call.
#[derive(Debug, Default)]
pub struct OnPath {
    pub function: String,
    pub file: String,
    /// What the analyzer calls the input.
    pub input: BTreeSet<String>,
    /// The functions that the input enters, with their places.
    pub from: BTreeSet<String>,
    pub calls: Vec<Reached>,
    /// The packages on the way, as purls of the SBOM.
    pub packages: BTreeSet<String>,
}

/// A function that input enters.
#[derive(Debug, Serialize)]
pub struct Entry {
    pub function: String,
    pub file: String,
    pub line: Option<u32>,
    /// What the analyzer calls the input.
    input: BTreeSet<String>,
    pub reaches: Vec<Reached>,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reached {
    pub kind: String,
    pub call: String,
    pub file: String,
    pub line: Option<u32>,
}

/// A function that paths go through. A check there covers all of them.
#[derive(Debug, Serialize)]
pub struct Hub {
    pub function: String,
    pub file: String,
    pub entries: usize,
    pub calls: usize,
}

/// A file and a function in it.
type Function = (String, String);
type Place = (String, Option<u32>);

pub fn surface(ctx: &AgentCtx) -> Result<Surface, String> {
    let set = own::active();
    let root = ctx.source_root.as_deref();
    let Listed { analyzer, candidates, gaps, mut notes, .. } = listed(ctx, set)?;
    let mut entries: BTreeMap<Function, Entry> = BTreeMap::new();
    let mut through: BTreeMap<Function, (BTreeSet<Function>, BTreeSet<Place>)> = BTreeMap::new();
    let mut on_path: BTreeMap<Function, OnPath> = BTreeMap::new();
    let is_dangerous = |category: &str| {
        let sinks = set.rules.iter().flat_map(|r| r.sinks);
        sinks.into_iter().any(|s| s.analyzer == analyzer.name && s.category == category)
    };
    let is_outside = |file: &str| is_test(file) || is_elsewhere(root, file);
    // Where parameters are all there is, as in a library, each public function is an entry.
    let is_known = |input: Input| !matches!(input, Input::Other | Input::Parameter | Input::Field);
    let has_known = candidates.iter().any(|c| is_known(c.input) && is_dangerous(&c.ends.sink));
    let mut parameters = 0;
    let mut elsewhere = 0;
    let mut seen: BTreeSet<Place> = BTreeSet::new();
    for candidate in candidates {
        if candidate.input == Input::Other || !is_dangerous(&candidate.ends.sink) {
            continue;
        }
        if has_known && !is_known(candidate.input) {
            parameters += 1;
            continue;
        }
        let mut steps = candidate.path.steps;
        for step in &mut steps {
            step.file = relative_file(root, &step.file);
            // A copy of a method that the Python frontend makes for its class.
            step.method = step.method.trim_end_matches("<metaClassAdapter>").to_string();
        }
        seen.extend(steps.iter().map(|s| (s.file.clone(), s.line)));
        let (Some(first), Some(last)) = (steps.first(), steps.last()) else { continue };
        if is_outside(&last.file) || is_outside(&first.file) {
            elsewhere += 1;
            continue;
        }
        let from = (first.file.clone(), first.method.clone());
        let place = (last.file.clone(), last.line);
        let input: Vec<String> =
            candidate.ends.source.split(' ').filter(|t| !t.is_empty() && !t.contains(':')).map(String::from).collect();
        let kind = Some(candidate.ends.sink).filter(|k| k != own::ANY_TAG).unwrap_or_default();
        let call = Reached { kind: kind.clone(), call: candidate.ends.call, file: place.0.clone(), line: place.1 };
        let entered = format!("{} ({}{})", name(&first.method), first.file, first.line.map_or(String::new(), |l| format!(":{l}")));
        for step in &steps {
            let (starts, ends) = through.entry((step.file.clone(), step.method.clone())).or_default();
            starts.insert(from.clone());
            ends.insert(place.clone());
            let passed = on_path.entry((step.file.clone(), step.method.clone())).or_insert_with(|| OnPath {
                function: step.method.clone(),
                file: step.file.clone(),
                ..Default::default()
            });
            passed.input.extend(input.iter().cloned());
            passed.from.insert(entered.clone());
            if !passed.calls.contains(&call) {
                passed.calls.push(call.clone());
            }
        }
        let entry = entries.entry(from).or_insert_with(|| Entry {
            function: first.method.clone(),
            file: first.file.clone(),
            line: first.line,
            input: BTreeSet::new(),
            reaches: Vec::new(),
        });
        entry.line = entry.line.min(first.line).or(first.line);
        entry.input.extend(input);
        match entry.reaches.iter_mut().find(|r| (&r.file, r.line) == (&place.0, place.1)) {
            // A call can have a kind and be named by a rule as well.
            Some(known) if known.kind.is_empty() => known.kind = kind,
            Some(_) => {}
            None => entry.reaches.push(call),
        }
    }
    let mut entries: Vec<Entry> = entries.into_values().collect();
    for entry in &mut entries {
        entry.reaches.sort();
    }
    sort_entries(&mut entries);
    // A function with paths from one place only is that place, or a step after it.
    let mut hubs: Vec<Hub> = through
        .into_iter()
        .filter(|((_, function), (starts, _))| !function.is_empty() && starts.len() > 1)
        .map(|((file, function), (starts, ends))| Hub { function, file, entries: starts.len(), calls: ends.len() })
        .collect();
    sort_hubs(&mut hubs);
    if parameters > 0 {
        notes.push(format!("{parameters} path(s) that start at a parameter, whose callers are not known, are not counted."));
    }
    if elsewhere > 0 {
        notes.push(format!("{elsewhere} path(s) that start or end in tests, dependencies or the standard library are not counted."));
    }
    let gaps: BTreeSet<String> = gaps.into_iter().collect();
    notes.extend(gaps.into_iter().map(|g| format!("{}: {g}", analyzer.name)));
    Ok(Surface {
        schema: "chennai.surface.v1",
        analyzer: analyzer.name,
        entries,
        hubs,
        quiet: quiet(ctx, &seen),
        endpoints: ctx.backend.as_ref().map(|b| b.query("endpoints", None, 200)).filter(|text| text.contains('\n')),
        not_assessed: notes,
        on_path: on_path.into_values().collect(),
    })
}

fn sort_entries(entries: &mut [Entry]) {
    entries.sort_by(|a, b| (b.reaches.len(), &a.file, a.line).cmp(&(a.reaches.len(), &b.file, b.line)));
}

fn sort_hubs(hubs: &mut Vec<Hub>) {
    hubs.sort_by(|a, b| {
        (b.entries * b.calls, &a.file, &a.function).cmp(&(a.entries * a.calls, &b.file, &b.function))
    });
    hubs.truncate(MAX_HUBS);
}

/// The places where an atom has input and that no path goes through.
fn quiet(ctx: &AgentCtx, seen: &BTreeSet<Place>) -> Vec<String> {
    let Some(engine) = &ctx.engine else { return Vec::new() };
    let root = ctx.source_root.as_deref();
    let is_outside = |file: &str| is_test(file) || is_elsewhere(root, file);
    let ask = json!({"kind": "tags", "pattern": "framework-(route|input)|cli-source", "limit": 10_000});
    let reply: Value = engine.lock().unwrap().request("query", ask).unwrap_or_default();
    let text = |row: &Value, at: usize| row[at]["v"].as_str().unwrap_or("").to_string();
    let places: BTreeSet<(String, u32)> = reply["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| Some((relative_file(root, &text(row, 4)), text(row, 5).parse().ok()?)))
        .filter(|(file, line)| {
            !file.is_empty() && !is_outside(file) && !seen.contains(&(file.clone(), Some(*line)))
        })
        .collect();
    places.into_iter().map(|(file, line)| format!("{file}:{line}")).collect()
}

impl Surface {
    /// Add what the analysis of another part of the project shows.
    pub fn join(&mut self, other: Surface) {
        if !self.analyzer.split(", ").any(|name| name == other.analyzer) {
            self.analyzer = format!("{}, {}", self.analyzer, other.analyzer);
        }
        self.entries.extend(other.entries);
        self.on_path.extend(other.on_path);
        sort_entries(&mut self.entries);
        self.hubs.extend(other.hubs);
        sort_hubs(&mut self.hubs);
        self.quiet.extend(other.quiet);
        self.endpoints = match (self.endpoints.take(), other.endpoints) {
            (Some(own), Some(others)) => Some(format!("{own}\n{others}")),
            (own, others) => own.or(others),
        };
        for note in other.not_assessed {
            if !self.not_assessed.contains(&note) {
                self.not_assessed.push(note);
            }
        }
    }

    pub fn render(&self) -> String {
        let at = |file: &str, line: Option<u32>| line.map_or(file.to_string(), |l| format!("{file}:{l}"));
        let mut out = vec![format!("Input enters {} function(s) and reaches dangerous calls from there.", self.entries.len())];
        for entry in self.entries.iter().take(MAX_SHOWN) {
            let input: Vec<&str> = entry.input.iter().map(String::as_str).collect();
            let input = if input.is_empty() { String::new() } else { format!("  [{}]", input.join(", ")) };
            out.push(format!("\n{}  {}{input}", name(&entry.function), at(&entry.file, entry.line)));
            let mut calls: BTreeMap<(&str, &str), Vec<String>> = BTreeMap::new();
            for reached in &entry.reaches {
                let kind = if reached.kind.is_empty() { "named by a rule" } else { &reached.kind };
                calls.entry((kind, name(&reached.call))).or_default().push(at(&reached.file, reached.line));
            }
            for ((kind, call), places) in calls {
                let rest = places.len().saturating_sub(MAX_PLACES);
                let rest = if rest > 0 { format!(" and {rest} more") } else { String::new() };
                let places = places[..places.len().min(MAX_PLACES)].join(", ");
                out.push(format!("  -> {kind:<22} {call}  {places}{rest}"));
            }
        }
        more(&mut out, self.entries.len(), MAX_SHOWN);
        if !self.hubs.is_empty() {
            out.push("\nFunctions that most paths go through. A check there covers all of them.".into());
            for hub in &self.hubs {
                out.push(format!(
                    "  {}  {}  from {} place(s) to {} call(s)",
                    name(&hub.function), hub.file, hub.entries, hub.calls
                ));
            }
        }
        if !self.quiet.is_empty() {
            out.push("\nInput also enters here, and no path to a dangerous call was found.".into());
            out.extend(self.quiet.iter().take(MAX_SHOWN).map(|place| format!("  {place}")));
            more(&mut out, self.quiet.len(), MAX_SHOWN);
        }
        if let Some(endpoints) = &self.endpoints {
            out.push(format!("\n{endpoints}"));
        }
        if !self.not_assessed.is_empty() {
            out.push("\nNot looked at".into());
            out.extend(self.not_assessed.iter().map(|note| format!("  {note}")));
        }
        out.iter().flat_map(|part| part.split('\n')).map(visible).collect::<Vec<_>>().join("\n")
    }
}

fn name(function: &str) -> &str {
    if function.is_empty() { "(no name)" } else { function }
}

fn more(out: &mut Vec<String>, all: usize, shown: usize) {
    if all > shown {
        out.push(format!("  and {} more, which --json lists", all - shown));
    }
}
