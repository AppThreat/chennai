//! Weaknesses that one place in the code shows, without a path that leads to it: weak cryptography,
//! checks that are switched off, memory errors in C and missing protection of a binary.
//!
//! The analyzers record most of them. For the languages of atom, a [`CallRule`] names the calls and
//! how they are judged.

use super::calls::{self, Answer, Test};
use super::checks;
use super::files;
use super::source::Sources;
use super::{MAX_PLACES, is_test};
use crate::agent::AgentCtx;
use crate::agent::cwe::cwe_family;
use crate::agent::finding::{Confidence, Finding, Location, Severity};
use crate::agent::fingerprint::relative_file;
use crate::agent::markdown::{clip, visible};
use crate::agent::proof::{Analyzer, Proof, ProofKind, ProofState};
use crate::agent::seal;
use crate::bom;
use crate::evidence::{self, Kind};
use crate::shared::facts::{self, Fact};
use crate::shared::run::{self, Launch, Tool};
use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

/// The most calls to read for the rules.
const MAX_CALLS: usize = 20_000;
/// The report of `atom memory-safety` in the reports directory.
pub const MEMORY_REPORT: &str = "memory-safety.json";

/// How many lines after a digest is made the data is looked for.
const DIGEST_LINES: u32 = 3;

/// The name under which the rules of chennai report.
const OWN: &str = crate::agent::finding::OWN_ANALYZER;

/// A rule about calls that are weak by what they get.
pub struct CallRule {
    pub id: &'static str,
    pub cwe: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    /// The names of the calls.
    pub calls: &'static [&'static str],
    pub test: Test,
    pub remediation: &'static str,
}

/// What was found, with sentences on what was not.
#[derive(Default)]
pub struct Facts {
    pub findings: Vec<Finding>,
    pub left_out: Vec<String>,
    /// Something could not be looked at.
    pub incomplete: bool,
}

/// The words of a statement by which a digest protects something.
fn protects(statement: &str) -> bool {
    static WORDS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)passw|passphrase|\bpwd\b|\bpass\b|secret|token|hmac|signature|\bsign|credential|private_?key").unwrap()
    });
    WORDS.is_match(statement)
}

/// The CWE of an objection to cryptography that names none.
fn crypto_cwe(text: &str) -> &'static str {
    let text = text.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| text.contains(w));
    if has(&["short-key", "weak-key", "key-size", "bit modulus"]) {
        "CWE-326"
    } else if has(&["skip-verify", "verify-replaced", "custom-verify", "certificate verif", "trust-all", "hostname"]) {
        "CWE-295"
    } else if has(&["literal", "hardcoded", "hard-coded", "embedded key"]) {
        "CWE-321"
    } else if has(&["random", "prng", "-rng"]) {
        "CWE-338"
    } else if is_digest(&text) {
        "CWE-328"
    } else {
        "CWE-327"
    }
}

fn is_digest(text: &str) -> bool {
    static DIGEST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bmd[245]\b|\bsha-?1\b|digest").unwrap());
    DIGEST.is_match(text)
}

fn severity(text: &str) -> Severity {
    match text.to_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" | "error" => Severity::High,
        "medium" | "moderate" | "warning" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

/// What a match of a rule of chennai rests on.
enum Grounds {
    /// The text of a file.
    Text,
    /// A pattern on the statement of a call that atom listed.
    Statement,
    /// The graph shows the way of the data, and a name says what it is. With the reason.
    Name(String),
    /// The graph shows the weak value itself. With the reason.
    Graph(String),
}

/// The findings of one run, one for a rule and a place, and what was left out with the reason.
struct Collector<'a> {
    root: Option<&'a str>,
    sources: Sources<'a>,
    found: BTreeMap<(String, String, Option<u32>), Finding>,
    left_out: BTreeMap<(String, String), BTreeSet<String>>,
    /// What the rules of chennai that are added now go by.
    grounds: Grounds,
}

impl<'a> Collector<'a> {
    fn new(root: Option<&'a str>) -> Self {
        Collector {
            root,
            sources: Sources::new(root),
            found: BTreeMap::new(),
            left_out: BTreeMap::new(),
            grounds: Grounds::Text,
        }
    }

    /// Why an objection to cryptography is not worth reporting. Analyzers also list digests that
    /// only name a file, random numbers for a delay and constants whose names have "key" in them.
    fn harmless(&mut self, fact: &Fact, file: &str) -> Option<&'static str> {
        static KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"["'`]([A-Za-z0-9+/=_-]{16,})["'`]"#).unwrap());
        let words = format!("{} {}", fact.rule, fact.title).to_lowercase();
        let mut statement = fact.line.map(|l| self.sources.code_at(file, l)).unwrap_or_default();
        // An object for a digest gets the data in one of the next statements.
        if is_digest(&words) && !statement.trim_end().ends_with('{') {
            for line in fact.line.into_iter().flat_map(|l| l + 1..=l + DIGEST_LINES) {
                statement.push_str(&self.sources.code_at(file, line));
            }
        }
        if words.contains("password") {
            None
        } else if (is_digest(&words) || words.contains("random")) && !protects(&statement) {
            Some("nothing in the statement says that it protects something")
        } else if (words.contains("literal") || words.contains("hardcoded") && words.contains("material"))
            && !KEY.captures_iter(&statement).any(|c| {
                let has = |test: fn(&char) -> bool| c[1].chars().any(|c| test(&c));
                has(char::is_ascii_digit) && has(char::is_ascii_alphabetic)
            })
        {
            Some("no text in the statement looks like a key")
        } else {
            None
        }
    }

    fn add(&mut self, fact: Fact, analyzer: &Analyzer, crypto: bool) {
        let file = relative_file(self.root, &fact.file);
        let place = |line: Option<u32>| line.map_or(file.clone(), |l| format!("{file}:{l}"));
        let is_binary = analyzer.name == "blint";
        let bounded = match is_binary {
            false => checks::bounded(&mut self.sources, &file, fact.line, &fact.rule, &fact.title),
            true => None,
        };
        // The rules of chennai say how severe they are, and analyzers list much that hardly matters.
        let is_own = analyzer.name == OWN;
        let reason = if is_test(&file) {
            Some("the place is in a test")
        } else if super::is_example(&file) {
            Some("the place is in an example")
        } else if self.sources.is_generated(&file) {
            Some("the place is in a generated file")
        } else if !is_binary && super::is_elsewhere(self.root, &file) {
            Some("the place is in a dependency")
        } else if let Some(reason) = crypto.then(|| self.harmless(&fact, &file)).flatten() {
            Some(reason)
        } else if fact.unsure && fact.cwe.as_deref() == Some("CWE-476") && self.sources.is_checked(&file, fact.line, &fact.title) {
            Some("the code compares the pointer with NULL before that")
        } else if !is_own && matches!(severity(&fact.severity), Severity::Low | Severity::Info) {
            Some("its severity is low")
        } else {
            None
        };
        let reason = reason
            .map(String::from)
            .or_else(|| bounded.map(|(why, at)| format!("{why} ({file}:{at})")));
        if let Some(reason) = reason {
            self.left_out.entry((fact.rule, reason)).or_default().insert(place(fact.line));
            return;
        }
        let choice = fact.line.filter(|_| fact.cwe.as_deref() == Some("CWE-295"));
        let choice = choice.and_then(|line| self.sources.condition(&file, line));
        let (severity, title) = match &choice {
            Some(condition) => (Severity::Medium, format!("{}, under a condition: {condition}", fact.title.trim_end_matches('.'))),
            None => (severity(&fact.severity), fact.title.clone()),
        };
        let at = Location { file: file.clone(), line: fact.line, tag: None };
        // Where the graph shows the weak value, that is a record of atom. Whether the code gets there
        // under its condition, or with this one of several values, is not shown.
        let certain = !fact.unsure && choice.is_none();
        let (state, why) = match (is_own, &self.grounds) {
            (false, _) => (ProofState::Proven, format!("{} matched at this place", fact.rule)),
            (true, Grounds::Graph(why)) if certain => (ProofState::Proven, format!("the graph shows that {why}")),
            (true, Grounds::Graph(why)) => (ProofState::Matched, format!("the graph shows that {why}, though not always")),
            (true, Grounds::Name(why)) => (ProofState::Matched, why.clone()),
            (true, Grounds::Statement) => (
                ProofState::Matched,
                format!("atom lists this call, and the pattern of the rule {} fits its statement", fact.rule),
            ),
            (true, Grounds::Text) => (
                ProofState::Matched,
                format!("the pattern of the rule {} fits the text of the file, which no analyzer looked at", fact.rule),
            ),
        };
        let shown_by = match state {
            ProofState::Proven if is_own => Analyzer { name: "atom".into(), version: None, roots: Vec::new() },
            _ => analyzer.clone(),
        };
        let mut proof = Proof::without_witness(ProofKind::Evidence, state, &fact.reference, why, Some(shown_by));
        proof.path_count = usize::from(state == ProofState::Proven);
        let mut finding = Finding {
            id: String::new(),
            fingerprint: String::new(),
            title: clip(&visible(&title), 200),
            severity,
            cwe: fact.cwe.filter(|c| c.starts_with("CWE-")),
            confidence: if fact.unsure || choice.is_some() { Confidence::Low } else { Confidence::Plausible },
            asserted: false,
            source: at.clone(),
            sink: at,
            other_sources: Vec::new(),
            other_sinks: Vec::new(),
            proof,
            sanitizers_checked: Vec::new(),
            grounded_by: Some(format!("the rule {} of {}", fact.rule, analyzer.name)),
            origin: None,
            remediation: fact.advice.map(|a| clip(&visible(&a), 400)),
            review: None,
            reproduction: None,
            rating: None,
            group: None,
            scope: Default::default(),
            triage: None,
            code_digest: None,
        };
        finding.settle(self.root);
        let family = finding.cwe.as_deref().map(cwe_family).unwrap_or_else(|| fact.rule.clone());
        // Two analyzers, or two rules of one, can object to the same line. The identity of a finding
        // has the family and the line, so only one of them can stand.
        let known = self.found.entry((family, file.clone(), fact.line));
        let reason = "another check of the same kind reports that line";
        match known {
            // What an analyzer recorded takes the place of a match of a pattern.
            Entry::Occupied(mut known)
                if known.get().proof.state == ProofState::Matched && finding.proof.state == ProofState::Proven =>
            {
                let matched = known.insert(finding);
                let rule = matched.proof.reference.trim_start_matches("rule ").to_string();
                self.left_out.entry((rule, reason.to_string())).or_default().insert(place(fact.line));
            }
            Entry::Occupied(known) => {
                if is_own && known.get().grounded_by != finding.grounded_by {
                    self.left_out.entry((fact.rule, reason.to_string())).or_default().insert(place(fact.line));
                }
            }
            Entry::Vacant(free) => {
                free.insert(finding);
            }
        }
    }

    /// Take out of the records of atom the ciphers that a rule about calls has reported already, at
    /// the line that names the cipher or at one that uses it.
    fn without_reported(&self, records: &str) -> Result<String, String> {
        let mut report: Value = serde_json::from_str(records).map_err(|e| e.to_string())?;
        if let Some(records) = report["records"].as_array_mut() {
            records.retain(|record| {
                let Some(uses) = record["uses"].as_array() else { return true };
                let mut file = relative_file(self.root, record["file"].as_str().unwrap_or_default());
                if let Some(root) = self.root {
                    file = inside(&file, root);
                }
                !uses.iter().chain([&record["line"]]).filter_map(Value::as_u64).any(|line| {
                    let line = u32::try_from(line).ok();
                    let rule = format!("the rule weak-cipher of {OWN}");
                    let mut at = self.found.iter().filter(|((_, f, l), _)| *f == file && *l == line);
                    at.any(|(_, finding)| finding.grounded_by.as_ref() == Some(&rule))
                })
            });
        }
        Ok(report.to_string())
    }

    fn add_all(&mut self, facts: Vec<Fact>, analyzer: &Analyzer) {
        for fact in facts {
            let crypto = fact.rule.to_lowercase().contains("crypto");
            self.add(fact, analyzer, crypto);
        }
    }

    fn finish(self, result: &mut Facts) {
        result.findings.extend(self.found.into_values());
        for ((rule, reason), places) in self.left_out {
            let shown: Vec<_> = places.iter().take(MAX_PLACES).cloned().collect();
            let more = places.len().saturating_sub(MAX_PLACES);
            let more = if more > 0 { format!(" and {more} more") } else { String::new() };
            result.left_out.push(format!(
                "The check {} matched {} time(s) and was not reported, because {reason}: {}{more}.",
                clip(&visible(&rule), 80),
                places.len(),
                shown.join(", ")
            ));
        }
    }
}

/// The findings that the records of an analyzer give.
#[cfg(test)]
pub fn collect(facts: Vec<Fact>, analyzer: &Analyzer, root: Option<&str>) -> Facts {
    let mut result = Facts::default();
    let mut all = Collector::new(root);
    all.add_all(facts, analyzer);
    all.finish(&mut result);
    result
}

/// Look for the weaknesses that need no path. `calls` are the rules about calls, for an atom.
pub fn facts(ctx: &AgentCtx, calls: &[&CallRule]) -> Facts {
    let root = ctx.source_root.as_deref();
    let mut result = Facts::default();
    let mut all = Collector::new(root);
    all.sources.engine = ctx.engine.clone();
    if ctx.engine.is_some() {
        let own = Analyzer { name: OWN.into(), version: None, roots: Vec::new() };
        let by_text: Vec<_> = calls.iter().copied().filter(|r| matches!(r.test, Test::Text { .. })).collect();
        let mut capped = false;
        let mut excused = Vec::new();
        match calls_by_graph(ctx, calls) {
            Ok((found, more)) => {
                capped |= more;
                for (call, rule, answer) in found {
                    let mut fact = fact_of(rule, relative_file(root, &call.file), call.line);
                    all.grounds = match answer {
                        Answer::Shown(why) => Grounds::Graph(why),
                        Answer::Possible(why) => {
                            fact.unsure = true;
                            Grounds::Graph(why)
                        }
                        Answer::Named(why) => Grounds::Name(why),
                        Answer::Excused => {
                            excused.push((fact.rule, fact.file, call.line));
                            continue;
                        }
                        Answer::Fine => continue,
                    };
                    all.add(fact, &own, false);
                }
            }
            Err(e) => {
                result.incomplete = true;
                result.left_out.push(format!("The rules about single calls were not applied: {e}"));
            }
        }
        match named_calls(ctx, &by_text) {
            Ok((rows, more)) => {
                capped |= more;
                let (facts, left) = calls_that_match(&rows, &by_text, root, &mut all.sources);
                all.grounds = Grounds::Statement;
                facts.into_iter().for_each(|f| all.add(f, &own, false));
                excused.extend(left);
            }
            Err(e) => {
                result.incomplete = true;
                result.left_out.push(format!("The rules of the rule files about single calls were not applied: {e}"));
            }
        }
        all.grounds = Grounds::Text;
        if capped {
            result.incomplete = true;
            result.left_out.push(format!(
                "There are more than {MAX_CALLS} calls with a name that a rule asks about, and only that many were read."
            ));
        }
        for (rule, file, line) in excused {
            if !is_test(&file) && !super::is_elsewhere(root, &file) {
                let reason = "the call also has something that the rule takes as harmless";
                all.left_out.entry((rule, reason.to_string())).or_default().insert(format!("{file}:{line}"));
            }
        }
        if let Some(engine) = &ctx.engine {
            match super::unicode::source_integrity(&mut engine.lock().unwrap()) {
                Ok((facts, more)) => {
                    if more {
                        result.incomplete = true;
                        result.left_out.push("There is more Unicode that hides code than was read.".into());
                    }
                    let analyzer = Analyzer { name: "atom".into(), version: None, roots: Vec::new() };
                    facts.into_iter().for_each(|f| all.add(f, &analyzer, false));
                }
                Err(e) => {
                    result.incomplete = true;
                    result.left_out.push(format!("Unicode that hides code was not looked for: {e}"));
                }
            }
        }
        // The records also hold the broken ciphers of atom's crypto flows.
        let root = ctx.source_root.as_deref().unwrap_or_default();
        match tls_settings(ctx).and_then(|text| records(&all.without_reported(&text)?, root)) {
            Ok(facts) => {
                let analyzer = Analyzer { name: "atom".into(), version: None, roots: Vec::new() };
                facts.into_iter().for_each(|f| all.add(f, &analyzer, false));
            }
            Err(e) => result.left_out.push(format!("The settings of TLS and atom's crypto flows were not looked at: {e}")),
        }
        if is_c(ctx) {
            match memory_safety(ctx) {
                Ok(facts) => {
                    let analyzer = Analyzer { name: "atom".into(), version: None, roots: Vec::new() };
                    facts.into_iter().for_each(|f| all.add(f, &analyzer, false));
                }
                Err(e) => {
                    result.incomplete = true;
                    result.left_out.push(format!("Memory errors were not looked for: {e}"));
                }
            }
        }
    }
    if let Some(backend) = &ctx.backend {
        let set = super::own::active();
        let mut unused: Vec<String> =
            calls.iter().filter(|r| set.own.contains(r.id)).map(|r| format!("the rule {}", r.id)).collect();
        if !set.sources.is_empty() {
            unused.push(format!("the declared input {}", set.sources.join(", ")));
        }
        if !unused.is_empty() {
            result.left_out.push(format!(
                "These parts of the rule files work only for the languages of atom, and {} does not use them: {}.",
                backend.backend_name(),
                unused.join(", ")
            ));
        }
        all.add_all(backend.facts(), &backend.analyzer());
    }
    all.finish(&mut result);
    let more = of_evidence(ctx);
    result.findings.extend(more.findings);
    result.left_out.extend(more.left_out);
    result
}

/// Take out what the text of a file shows on a line that a data flow of the same kind ends at. The flow
/// says more.
pub fn leave_to_flows(facts: &mut Facts, findings: &[Finding]) {
    let place = |f: &Finding| (f.cwe.as_deref().map(cwe_family).unwrap_or_default(), f.sink.file.clone(), f.sink.line);
    let flows: BTreeSet<_> =
        findings.iter().filter(|f| f.proof.kind == ProofKind::Dataflow && f.cwe.is_some()).map(place).collect();
    let before = facts.findings.len();
    facts.findings.retain(|f| !flows.contains(&place(f)));
    let same = before - facts.findings.len();
    if same > 0 {
        facts.left_out.push(format!(
            "{same} check(s) on the text of a file matched a line that a data flow is reported for, and only the \
             flow is shown."
        ));
    }
}

/// The findings for places that the text of the files shows.
pub fn of_text(ctx: &AgentCtx, facts: Vec<Fact>) -> Facts {
    let mut result = Facts::default();
    let mut all = Collector::new(ctx.source_root.as_deref());
    let analyzer = Analyzer { name: OWN.into(), version: None, roots: Vec::new() };
    facts.into_iter().for_each(|f| all.add(f, &analyzer, false));
    all.finish(&mut result);
    result
}

/// What BOM tools and the analyzers object to in the cryptography, the services and the use of AI.
pub fn of_evidence(ctx: &AgentCtx) -> Facts {
    let mut result = Facts::default();
    let mut all = Collector::new(ctx.source_root.as_deref());
    let evidence = ctx.run.lock().unwrap().evidence.clone();
    for record in evidence.iter().flat_map(|e| &e.records) {
        let placed = record.places.first().filter(|p| p.line.is_some());
        let (evidence::Claim::Lead, Some(place), false) = (record.claim, placed, record.from_project) else {
            continue;
        };
        if record.kind == Kind::Package {
            continue;
        }
        let rule = record.rule.clone().unwrap_or_default();
        let crypto = record.kind == Kind::Crypto;
        let message = record.message.clone().unwrap_or_else(|| record.name.clone());
        let fact = Fact {
            cwe: crypto.then(|| crypto_cwe(&format!("{rule} {} {message}", record.name)).to_string()),
            severity: record.severity.clone().unwrap_or_default(),
            unsure: false,
            title: message,
            file: place.file.clone(),
            line: place.line,
            advice: record.advice.clone(),
            reference: record.id.clone(),
            rule,
        };
        all.add(fact, &record.analyzer(), crypto);
    }
    all.finish(&mut result);
    result
}

/// A call of the code: its name, its code, and where it is.
pub struct Call {
    pub name: String,
    pub code: String,
    pub file: String,
    pub line: u32,
}

/// A call with a rule and what that says about it.
type Judged<'r> = (calls::Call, &'r CallRule, Answer);

/// The calls that a rule says something about by the facts of the graph, and whether there are more
/// calls than were read.
fn calls_by_graph<'r>(
    ctx: &AgentCtx,
    rules: &[&'r CallRule],
) -> Result<(Vec<Judged<'r>>, bool), String> {
    let rules: Vec<_> = rules.iter().filter_map(|r| match r.test {
        Test::Graph(test) => Some((*r, test)),
        Test::Text { .. } => None,
    }).collect();
    let names: BTreeSet<&str> = rules.iter().flat_map(|(r, _)| r.calls).copied().collect();
    if names.is_empty() {
        return Ok((Vec::new(), false));
    }
    let engine = ctx.engine.as_ref().ok_or("no atom is open")?;
    let ask = json!({"names": names, "limit": MAX_CALLS});
    let mut reply: Value = engine.lock().unwrap().request("calls", ask).map_err(|e| e.to_string())?;
    let listed: Vec<calls::Call> = serde_json::from_value(reply["calls"].take()).map_err(|e| e.to_string())?;
    let mut found = Vec::new();
    for call in &listed {
        for (rule, test) in rules.iter().filter(|(r, _)| r.calls.contains(&call.name.as_str())) {
            match test(call) {
                Answer::Fine => {}
                answer => found.push((call.clone(), *rule, answer)),
            }
        }
    }
    Ok((found, reply["capped"] == true))
}

fn fact_of(rule: &CallRule, file: String, line: u32) -> Fact {
    Fact {
        rule: rule.id.to_string(),
        cwe: Some(rule.cwe.to_string()),
        severity: format!("{:?}", rule.severity),
        unsure: false,
        title: rule.title.to_string(),
        file,
        line: Some(line),
        advice: Some(rule.remediation.to_string()),
        reference: format!("rule {}", rule.id),
    }
}

/// The calls with a name that one of `rules` asks about, and whether there are more.
fn named_calls(ctx: &AgentCtx, rules: &[&CallRule]) -> Result<(Vec<Call>, bool), String> {
    let names: BTreeSet<String> = rules.iter().flat_map(|r| r.calls).map(|n| regex::escape(n)).collect();
    if names.is_empty() {
        return Ok((Vec::new(), false));
    }
    let pattern = names.into_iter().collect::<Vec<_>>().join("|");
    let engine = ctx.engine.as_ref().ok_or("no atom is open")?;
    let ask = json!({"kind": "namedCalls", "pattern": pattern, "limit": MAX_CALLS});
    let reply: Value = engine.lock().unwrap().request("query", ask).map_err(|e| e.to_string())?;
    let calls = reply["rows"].as_array().ok_or("the engine's reply has no rows")?;
    let calls = calls
        .iter()
        .filter_map(|row| {
            let cell = |i: usize| row[i]["v"].as_str().unwrap_or_default().to_string();
            Some(Call { name: cell(0), code: cell(1), file: cell(2), line: cell(3).parse().ok()? })
        })
        .collect();
    Ok((calls, reply["total"].as_u64().unwrap_or(0) as usize > MAX_CALLS))
}

/// The rules that a call breaks, and those that it would break if one of their `unless` patterns did not
/// match: the rule, the file and the line. The statement in the source is read as well, because the analyzer
/// splits long ones and leaves out the name that gets the value.
pub fn calls_that_match(
    calls: &[Call],
    rules: &[&CallRule],
    root: Option<&str>,
    sources: &mut Sources,
) -> (Vec<Fact>, Vec<(String, String, u32)>) {
    let compile = |patterns: &[&str]| patterns.iter().filter_map(|p| Regex::new(p).ok()).collect::<Vec<_>>();
    let compiled: Vec<_> = rules.iter().filter_map(|r| match r.test {
        Test::Text { code, unless } => Some((*r, compile(code), compile(unless))),
        Test::Graph(_) => None,
    }).collect();
    let (mut facts, mut excused) = (Vec::new(), Vec::new());
    for call in calls {
        let file = relative_file(root, &call.file);
        let mut text = None;
        for (rule, code, unless) in compiled.iter().filter(|(r, ..)| r.calls.contains(&call.name.as_str())) {
            let text = text.get_or_insert_with(|| match sources.code_at(&file, call.line) {
                statement if statement.trim().is_empty() => call.code.clone(),
                statement => statement,
            });
            if !code.iter().all(|p| p.is_match(text)) {
                continue;
            }
            if unless.iter().any(|p| p.is_match(text)) {
                excused.push((rule.id.to_string(), file.clone(), call.line));
            } else {
                facts.push(fact_of(rule, file.clone(), call.line));
            }
        }
    }
    (facts, excused)
}

fn atom_language(ctx: &AgentCtx) -> Option<String> {
    let engine = ctx.engine.as_ref().map(|e| e.lock().unwrap());
    engine.and_then(|e| e.atom.as_ref().map(|a| a.language.to_uppercase()))
}

/// `file` without the name of the analyzed directory, which atom puts before the files in its
/// reports.
fn inside(file: &str, root: &str) -> String {
    let directory = Path::new(root).file_name().map(|n| format!("{}/", n.to_string_lossy())).unwrap_or_default();
    let inner = file.strip_prefix(&directory).filter(|f| Path::new(root).join(f).is_file());
    inner.unwrap_or(file).to_string()
}

fn without_root(facts: &mut [Fact], root: &str) {
    for fact in facts {
        fact.file = inside(&fact.file, root);
    }
}

/// The languages in which atom records the settings of TLS, with their names for `-l`.
const TLS_LANGUAGES: &[(&str, &str)] = &[
    ("JAVASRC", "java"), ("JAVA", "java"), ("PYTHONSRC", "python"), ("PYTHON", "python"), ("PHP", "php"),
    ("RUBYSRC", "ruby"), ("RUBY", "ruby"), ("C", "c"), ("NEWC", "c"), ("CPP", "cpp"), ("C++", "cpp"),
];

/// The records of TLS that atom wrote last, kept in the reports directory.
const TLS_RECORDS: &str = "tls-records.json";

/// What every atom command that reuses an atom gets: the caches and the BOM of the project, and no
/// build tools, because `reachables` builds an atom that was made with another BOM again from the
/// source. `--parse-report` keeps such a build from reading parsed files of an earlier one.
fn reusing(command: &mut Launch, root: &str, reports: Option<&Path>, work: &Path) -> Result<bom::atom_cache::Cache, String> {
    command.arg("--no-build-tools").arg("--parse-report").arg(work.join("rebuild.parse.json"));
    let root = Path::new(root);
    let reports = reports.map_or_else(|| crate::shared::places::reports(root), Path::to_path_buf);
    if let Some(bom) = bom::uses::bom_for(root, &reports) {
        command.arg("--bom-file").arg(&bom).reads(&bom);
    }
    bom::atom_cache::give(command, root)
}

/// Ask atom for the settings of TLS and, from the same run, for the broken ciphers that its crypto
/// flows name.
fn tls_settings(ctx: &AgentCtx) -> Result<String, String> {
    let language = atom_language(ctx).unwrap_or_default();
    let Some((_, language)) = TLS_LANGUAGES.iter().find(|(name, _)| *name == language) else {
        return Ok(r#"{"records":[]}"#.to_string());
    };
    let (Some(root), Some(engine)) = (&ctx.source_root, &ctx.engine) else {
        return Err("the source directory is not known".into());
    };
    let work = run::temp_dir("atom").map_err(|e| e.to_string())?;
    let copy = work.path().join("copy.atom");
    engine.lock().unwrap().copy_atom(&copy)?;
    let atom = bom::atom_gen::find_atom()?;
    // Reading a large atom again takes atom many seconds, and gives the same while nothing changed.
    let kept = ctx.reports_dir.as_ref().map(|dir| (dir.join(TLS_RECORDS), dir));
    let kept = kept.and_then(|(file, dir)| Some((file, tls_key(&copy, &atom, language, root, dir)?)));
    if let Some(text) = kept.as_ref().and_then(|(file, key)| kept_records(file, key)) {
        return Ok(text);
    }
    let mut command = Launch::new(Tool::Atom, &atom);
    // The name of the command comes before every option.
    command.arg("reachables");
    let _cache = reusing(&mut command, root, ctx.reports_dir.as_deref(), work.path())?;
    let status = command
        .reads(root)
        .writes(work.path())
        .args(["--reuse-atom", "--include-crypto", "--language", language, "--output"])
        .arg(&copy)
        .arg("--slice-outfile")
        .arg(work.path().join("slices.json"))
        .arg(root)
        .current_dir(work.path())
        .stdout_as_messages()
        .status()
        .map_err(|e| format!("atom did not start: {e}"))?;
    let text = std::fs::read_to_string(work.path().join("slices.crypto.json"))
        .map_err(|_| format!("atom wrote no records of them ({status})"))?;
    let text = with_ciphers(&text, &work.path().join("slices.json"))?;
    records(&text, root)?;
    // What a failed run wrote may not be all.
    if let Some((file, key)) = kept.filter(|_| status.success()) {
        // Without it atom reads the atom again the next time.
        let _ = seal::write(&file, &format!("{key}\n{text}"));
    }
    Ok(text)
}

/// The slices of `atom reachables` for the open atom, where it was made without them. atom works on a copy.
pub fn reachables(ctx: &AgentCtx) -> Result<String, String> {
    let (Some(root), Some(engine)) = (&ctx.source_root, &ctx.engine) else { return Err("no atom is open".into()) };
    let work = run::temp_dir("atom").map_err(|e| e.to_string())?;
    let (copy, slices) = (work.path().join("copy.atom"), work.path().join("slices.json"));
    let language = {
        let engine = engine.lock().unwrap();
        engine.copy_atom(&copy)?;
        engine.atom.as_ref().map(|a| a.language.clone()).ok_or("the language of the atom is not known")?
    };
    let mut command = Launch::new(Tool::Atom, &bom::atom_gen::find_atom()?);
    command.arg("reachables");
    let _cache = reusing(&mut command, root, ctx.reports_dir.as_deref(), work.path())?;
    let status = command
        .reads(root)
        .writes(work.path())
        .args(["--reuse-atom", "--language", &language, "--output"])
        .arg(&copy)
        .arg("--slice-outfile")
        .arg(&slices)
        .arg(root)
        .current_dir(work.path())
        .stdout_as_messages()
        .status()
        .map_err(|e| format!("atom did not start: {e}"))?;
    match std::fs::read_to_string(&slices) {
        Ok(text) => Ok(text),
        Err(_) if status.success() => Ok("[]".into()),
        Err(_) => Err(format!("atom stopped with {status}")),
    }
}

/// The records of atom in `text`, with those of the broken ciphers that the crypto flows of the
/// slices at `slices` name. atom writes no slices when it found no flow.
fn with_ciphers(text: &str, slices: &Path) -> Result<String, String> {
    let mut report: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let Ok(flows) = std::fs::read_to_string(slices) else { return Ok(text.to_string()) };
    let flows: Value = serde_json::from_str(&flows).map_err(|e| format!("the slices cannot be read: {e}"))?;
    let records = report["records"].as_array_mut().ok_or("the records of atom have no list")?;
    records.extend(facts::broken_ciphers(&flows));
    Ok(report.to_string())
}

/// The records of TLS in a file that atom wrote.
fn records(text: &str, root: &str) -> Result<Vec<Fact>, String> {
    let report: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let mut found = facts::of_tls_records(&report);
    without_root(&mut found, root);
    Ok(found)
}

/// What the records of TLS depend on: the contents of the atom, the program of atom and the
/// version of its package, the language, the source files and this version of chennai. None, and
/// nothing is kept, when one of them cannot be told.
fn tls_key(copy: &Path, atom: &Path, language: &str, root: &str, reports_dir: &Path) -> Option<String> {
    let mut hash = Sha256::new();
    let mut file = std::fs::File::open(copy).ok()?;
    let mut block = vec![0; 1 << 16];
    loop {
        match file.read(&mut block).ok()? {
            0 => break,
            n => hash.update(&block[..n]),
        }
    }
    let atom = atom.canonicalize().ok()?;
    let program = atom.metadata().ok()?;
    // The script that npm installs can be the same in two versions, and the package says which it is.
    let package = atom.ancestors().skip(1).take(3).find_map(|dir| seal::read_plain(&dir.join("package.json")).ok());
    let code = files::code(Path::new(root), reports_dir)?;
    hash.update(
        format!("\n{atom:?} {} {:?} {package:?} {language} {code}", program.len(), program.modified().ok()),
    );
    Some(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// The records that were kept for `key`. The file is in the analyzed project, which can put one
/// there, so only one with the seal of this user is read.
fn kept_records(file: &Path, key: &str) -> Option<String> {
    let text = seal::read(file)?;
    let (of, records) = text.split_once('\n')?;
    (of == key).then(|| records.to_string())
}

/// `a.B.c` of `a.B.c:void(int)`. Names of JavaScript have `::program` in them.
fn without_signature(name: &str) -> &str {
    match name.rsplit_once(':') {
        Some((function, signature)) if signature.contains(['(', '<']) => function,
        _ => name,
    }
}

/// Say for findings about one place in the languages of atom whether an entry point calls that code.
/// `places` are more places to ask about. Returns the sentence for each place.
pub fn entries(ctx: &AgentCtx, places: &BTreeSet<(String, u32)>) -> BTreeMap<(String, u32), String> {
    let (Some(engine), false) = (&ctx.engine, places.is_empty()) else { return BTreeMap::new() };
    let asked: Vec<_> = places.iter().filter(|(f, _)| !f.contains('\n')).map(|(f, l)| format!("{f}:{l}")).collect();
    let ask = json!({"kind": "entries", "pattern": asked.join("\n"), "limit": asked.len()});
    let Ok(reply) = engine.lock().unwrap().request::<Value>("query", ask) else { return BTreeMap::new() };
    let rows = reply["rows"].as_array().into_iter().flatten();
    rows.filter_map(|row| {
        let cell = |i: usize| row[i]["v"].as_str().unwrap_or_default();
        let (file, line) = cell(0).rsplit_once(':')?;
        let entry = visible(&clip(without_signature(cell(1)), 120));
        // The code outside of functions, which every language names in its own way.
        let whole_file = ["::program", ":<module>", ":<global>"].iter().find_map(|end| entry.strip_suffix(end));
        let how = match (whole_file, cell(2)) {
            (Some(file), "0") => format!("it runs when {file} is loaded"),
            (Some(file), n) => format!("{file} calls it when it is loaded, {n} call(s) away"),
            (None, "0") => format!("it is in the entry point {entry}"),
            (None, n) => format!("the entry point {entry} calls it, {n} call(s) away"),
        };
        Some(((file.to_string(), line.parse().ok()?), how))
    })
    .collect()
}

fn is_c(ctx: &AgentCtx) -> bool {
    matches!(atom_language(ctx).as_deref(), Some("C" | "NEWC" | "CPP" | "C++"))
}

/// Run `atom memory-safety` on the open atom, which stays as it is.
fn memory_safety(ctx: &AgentCtx) -> Result<Vec<Fact>, String> {
    let (Some(root), Some(reports_dir), Some(engine)) = (&ctx.source_root, &ctx.reports_dir, &ctx.engine) else {
        return Err("the source directory is not known".into());
    };
    let out = Path::new(reports_dir).join(MEMORY_REPORT);
    if out.exists() {
        std::fs::remove_file(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    }
    let work = run::temp_dir("atom").map_err(|e| e.to_string())?;
    let copy = work.path().join("copy.atom");
    engine.lock().unwrap().copy_atom(&copy)?;
    let mut command = Launch::new(Tool::Atom, &bom::atom_gen::find_atom()?);
    command.arg("memory-safety");
    let _cache = reusing(&mut command, root, Some(reports_dir), work.path())?;
    let status = command
        .reads(root)
        .writes(work.path())
        // atom writes a file beside the report and renames it.
        .writes(reports_dir)
        .unfinished(&out)
        .args(["--reuse-atom", "--language", "c", "--output"])
        .arg(&copy)
        .arg("--slice-outfile")
        .arg(&out)
        .arg(root)
        .stdout_as_messages()
        .status()
        .map_err(|e| format!("atom did not start: {e}"))?;
    let text = std::fs::read_to_string(&out).map_err(|_| format!("atom memory-safety gave no report ({status})"))?;
    let report: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut found = facts::of_memory_safety(&report);
    without_root(&mut found, root);
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weak(rule: &str, unsure: bool, severity: &str) -> Fact {
        Fact {
            rule: rule.into(),
            cwe: Some("CWE-327".into()),
            severity: severity.into(),
            unsure,
            title: rule.into(),
            file: "a.py".into(),
            line: Some(3),
            advice: None,
            reference: format!("rule {rule}"),
        }
    }

    fn analyzer(name: &str) -> Analyzer {
        Analyzer { name: name.into(), version: None, roots: Vec::new() }
    }

    #[test]
    fn a_rule_of_chennai_is_matched_and_a_record_of_an_analyzer_is_proven() {
        let one = |name: &str, unsure: bool| {
            let mut found = collect(vec![weak("weak-cipher", unsure, "high")], &analyzer(name), None).findings;
            found.remove(0)
        };
        let ours = one(OWN, false);
        assert_eq!((ours.proof.state, ours.asserted, ours.proof.path_count), (ProofState::Matched, true, 0));
        assert!(ours.proof.reason.contains("no analyzer looked at"), "{}", ours.proof.reason);
        let guess = one(OWN, true);
        assert_eq!((guess.proof.state, guess.confidence, guess.asserted), (ProofState::Matched, Confidence::Low, false));
        let theirs = one("atom", true);
        assert_eq!((theirs.proof.state, theirs.asserted), (ProofState::Proven, true));
    }

    #[test]
    fn a_cipher_that_a_reported_call_uses_is_not_reported_again() {
        let mut all = Collector::new(None);
        all.add(Fact { line: Some(6), ..weak("weak-cipher", false, "high") }, &analyzer(OWN), false);
        let slices = json!([{"flows": [
            {"label": "LITERAL", "code": "\"DES/ECB/PKCS5Padding\"", "tags": "crypto-algorithm",
                "parentFileName": "a.py", "lineNumber": 7},
            {"label": "CALL", "name": "getInstance", "code": "Cipher.getInstance(", "tags": "crypto, crypto-generate",
                "parentFileName": "a.py", "lineNumber": 6},
        ]}]);
        let text = json!({"records": facts::broken_ciphers(&slices)}).to_string();
        all.add_all(records(&all.without_reported(&text).unwrap(), "/nowhere").unwrap(), &analyzer("atom"));
        let mut result = Facts::default();
        all.finish(&mut result);
        assert_eq!(result.findings.len(), 1, "{:?}", result.findings);
    }

    #[test]
    fn a_record_of_an_analyzer_takes_the_place_of_a_match_on_its_line() {
        for order in [[OWN, "atom"], ["atom", OWN]] {
            let mut all = Collector::new(None);
            for name in order {
                let rule = if name == OWN { "weak-cipher" } else { "atom-tls" };
                all.add(weak(rule, false, "high"), &analyzer(name), false);
            }
            let mut result = Facts::default();
            all.finish(&mut result);
            assert_eq!(result.findings.len(), 1);
            assert_eq!(result.findings[0].proof.state, ProofState::Proven);
            assert_eq!(result.left_out.len(), 1, "{:?}", result.left_out);
            assert!(result.left_out[0].contains("weak-cipher"), "{:?}", result.left_out);
        }
    }

    #[test]
    fn kept_records_of_tls_need_the_key_they_were_made_for_and_a_seal() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(TLS_RECORDS);
        seal::write(&file, "key\n{}").unwrap();
        assert_eq!(kept_records(&file, "key").as_deref(), Some("{}"));
        assert_eq!(kept_records(&file, "another"), None);
        std::fs::write(&file, "key\n{\"planted\": 1}").unwrap();
        assert_eq!(kept_records(&file, "key"), None);
    }

    #[test]
    fn the_key_of_the_records_changes_with_the_atom_the_program_and_the_code() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        std::fs::create_dir(at("src")).unwrap();
        for name in ["a.atom", "atom-program", "src/a.py"] {
            std::fs::write(at(name), "one").unwrap();
        }
        let root = at("src").to_string_lossy().into_owned();
        let key = || tls_key(&at("a.atom"), &at("atom-program"), "python", &root, &at("reports")).unwrap();
        let mut seen = vec![key()];
        assert_eq!(seen[0], key());
        for name in ["a.atom", "atom-program", "src/a.py"] {
            std::fs::write(at(name), "another").unwrap();
            seen.push(key());
        }
        seen.dedup();
        assert_eq!(seen.len(), 4);
    }
}
