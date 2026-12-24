//! Rules that a user writes, and the set of rules of a run.
//!
//! A rule file is TOML. It is used when the user names it or keeps it in their configuration. One
//! that lies in the analyzed project is not used on its own, because it could switch rules off.

use crate::shared::programs::RealPath;
use super::facts::{CALL_RULES, CallRule};
use super::rules::{Need, Origin, RULES, Rule, Sink};
use super::run;
use crate::agent::finding::{Finding, Severity};
use crate::agent::report::View;
use regex::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Where a project may keep its rules. The report says when they are there and were not used.
pub const PROJECT_FILE: &str = ".chennai/rules.toml";
/// The tag of a sink that is known by the name of its call alone.
pub const ANY_TAG: &str = "*";
/// What the source of a path is called when a rule file declares it as input.
pub const DECLARED: &str = "declared-input";
const MAX_BYTES: u64 = 1024 * 1024;
const ANALYZERS: [&str; 5] = ["atom", "rusi", "golem", "kosi", "dosai"];

/// The rules that a scan applies.
#[derive(Default)]
pub struct RuleSet {
    pub rules: Vec<&'static Rule>,
    pub calls: Vec<&'static CallRule>,
    /// Calls whose result is input, for an atom.
    pub sources: Vec<String>,
    pub validators: Vec<Validator>,
    /// What the report says about the rule files.
    pub notes: Vec<String>,
    /// The identifiers of the rules from files.
    pub own: BTreeSet<&'static str>,
}

/// Calls that check a value well enough for the rules in `rules`, or for all when it is empty.
pub struct Validator {
    pub calls: Vec<&'static str>,
    pub rules: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    disable: Vec<String>,
    #[serde(default)]
    rule: Vec<PathRule>,
    #[serde(default)]
    call: Vec<OwnCall>,
    #[serde(default)]
    source: Vec<Source>,
    #[serde(default)]
    validator: Vec<OwnValidator>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathRule {
    id: String,
    cwe: String,
    severity: String,
    /// Completes "Untrusted input reaches ...".
    reaches: String,
    /// `remote` or `any`.
    #[serde(default)]
    input: Option<String>,
    sink: Vec<OwnSink>,
    #[serde(default)]
    checks: Vec<String>,
    #[serde(default)]
    remediation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnSink {
    #[serde(default)]
    analyzer: Option<String>,
    /// The tag of the atom, or the category of the analyzer.
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    calls: Vec<String>,
    #[serde(default)]
    arguments: Vec<i64>,
    #[serde(default)]
    names: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnCall {
    id: String,
    cwe: String,
    severity: String,
    title: String,
    calls: Vec<String>,
    #[serde(default)]
    code: Vec<String>,
    #[serde(default)]
    unless: Vec<String>,
    #[serde(default)]
    remediation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    calls: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnValidator {
    calls: Vec<String>,
    #[serde(default)]
    rules: Vec<String>,
}

static ACTIVE: OnceLock<RuleSet> = OnceLock::new();

/// The rules of this run: those given to [`activate`], or the built-in ones.
pub fn active() -> &'static RuleSet {
    ACTIVE.get_or_init(RuleSet::built_in)
}

/// Use `set` for the rest of the process.
pub fn activate(set: RuleSet) {
    let _ = ACTIVE.set(set);
}

/// The rule file in the user's configuration, when there is one.
pub fn user_file() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(Path::new(&home).join(".config").join("chennai").join("rules.toml")).filter(|p| p.is_file())
}

/// Rules live as long as the process, like the built-in ones.
fn keep(text: &str) -> &'static str {
    Box::leak(text.to_string().into_boxed_str())
}

fn keep_all(texts: &[String]) -> &'static [&'static str] {
    Box::leak(texts.iter().map(|t| keep(t)).collect::<Vec<_>>().into_boxed_slice())
}

fn severity(text: &str) -> Result<Severity, String> {
    Ok(match text.to_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        other => return Err(format!("`{other}` is not a severity; use critical, high, medium or low")),
    })
}

fn check_id(id: &str) -> Result<(), String> {
    let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    if id.is_empty() || id.len() > 60 || !id.chars().all(plain) {
        return Err(format!("`{id}` is not an identifier; use small letters, digits and `-`"));
    }
    Ok(())
}

fn check_cwe(cwe: &str) -> Result<(), String> {
    match cwe.strip_prefix("CWE-") {
        Some(n) if !n.is_empty() && n.len() < 6 && n.chars().all(|c| c.is_ascii_digit()) => Ok(()),
        _ => Err(format!("`{cwe}` is not a CWE identifier such as CWE-89")),
    }
}

/// The call names as a check of a statement looks for them.
fn as_checks(calls: &[String]) -> Vec<String> {
    calls.iter().map(|c| if c.contains('(') { c.clone() } else { format!("{c}(") }).collect()
}

impl RuleSet {
    pub fn built_in() -> Self {
        RuleSet { rules: RULES.iter().collect(), calls: CALL_RULES.iter().collect(), ..Default::default() }
    }

    /// The built-in rules with those of `files`.
    pub fn with(files: &[PathBuf]) -> Result<Self, String> {
        let mut set = RuleSet::built_in();
        for path in files {
            let fail = |e: String| format!("{}: {e}", path.display());
            if path.metadata().map_err(|e| fail(e.to_string()))?.len() > MAX_BYTES {
                return Err(fail("larger than 1 MiB".into()));
            }
            let text = std::fs::read_to_string(path).map_err(|e| fail(e.to_string()))?;
            let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
            set.add(&text, &name).map_err(fail)?;
        }
        Ok(set)
    }

    fn knows(&self, id: &str) -> bool {
        self.rules.iter().any(|r| r.id == id) || self.calls.iter().any(|r| r.id == id)
    }

    /// Add the rules of one file. `name` is how the report calls it.
    pub fn add(&mut self, text: &str, name: &str) -> Result<(), String> {
        let file: File = toml::from_str(text).map_err(|e| e.to_string())?;
        for rule in &file.rule {
            let fail = |e: String| format!("rule {}: {e}", rule.id);
            check_id(&rule.id).and_then(|()| check_cwe(&rule.cwe)).map_err(fail)?;
            if self.knows(&rule.id) {
                return Err(fail("there is already a rule with this identifier".into()));
            }
            if rule.sink.is_empty() {
                return Err(fail("a rule needs a [[rule.sink]]".into()));
            }
            let mut sinks = Vec::new();
            for sink in &rule.sink {
                let analyzer = sink.analyzer.as_deref().unwrap_or("atom");
                let Some(analyzer) = ANALYZERS.into_iter().find(|a| *a == analyzer) else {
                    return Err(fail(format!("`{analyzer}` is not one of {}", ANALYZERS.join(", "))));
                };
                if sink.tag.is_none() && (analyzer != "atom" || sink.calls.is_empty()) {
                    return Err(fail("a sink needs a `tag`, or, for atom, the names of its `calls`".into()));
                }
                sinks.push(Sink {
                    analyzer,
                    category: sink.tag.as_deref().map_or(ANY_TAG, keep),
                    calls: keep_all(&sink.calls),
                    except: &[],
                    arguments: Box::leak(sink.arguments.clone().into_boxed_slice()),
                    names: keep_all(&sink.names),
                    need: Need::Nothing,
                    files: &[],
                });
            }
            let origin = match rule.input.as_deref() {
                None | Some("remote") => Origin::Remote,
                Some("any") => Origin::Any,
                Some(other) => return Err(fail(format!("`{other}` is not an input; use remote or any"))),
            };
            let kept: &'static Rule = Box::leak(Box::new(Rule {
                id: keep(&rule.id),
                cwe: keep(&rule.cwe),
                severity: severity(&rule.severity).map_err(fail)?,
                reaches: keep(&rule.reaches),
                origin,
                sinks: Box::leak(sinks.into_boxed_slice()),
                checks: keep_all(&as_checks(&rule.checks)),
                settings: &[],
                remediation: keep(&rule.remediation),
            }));
            self.own.insert(kept.id);
            self.rules.push(kept);
        }
        for call in &file.call {
            let fail = |e: String| format!("call {}: {e}", call.id);
            check_id(&call.id).and_then(|()| check_cwe(&call.cwe)).map_err(fail)?;
            if self.knows(&call.id) {
                return Err(fail("there is already a rule with this identifier".into()));
            }
            if call.calls.is_empty() {
                return Err(fail("a rule needs the names of its `calls`".into()));
            }
            for pattern in call.code.iter().chain(&call.unless) {
                Regex::new(pattern).map_err(|e| fail(format!("`{pattern}` is not a pattern: {e}")))?;
            }
            let kept: &'static CallRule = Box::leak(Box::new(CallRule {
                id: keep(&call.id),
                cwe: keep(&call.cwe),
                severity: severity(&call.severity).map_err(fail)?,
                title: keep(&call.title),
                calls: keep_all(&call.calls),
                code: keep_all(&call.code),
                unless: keep_all(&call.unless),
                file_name: false,
                remediation: keep(&call.remediation),
            }));
            self.own.insert(kept.id);
            self.calls.push(kept);
        }
        self.sources.extend(file.source.into_iter().flat_map(|s| s.calls));
        for validator in &file.validator {
            if let Some(unknown) = validator.rules.iter().find(|id| !self.knows(id)) {
                return Err(format!("validator: there is no rule `{unknown}`"));
            }
            self.validators.push(Validator {
                calls: keep_all(&as_checks(&validator.calls)).to_vec(),
                rules: validator.rules.clone(),
            });
        }
        let digest: String = Sha256::digest(text.as_bytes()).iter().take(6).map(|b| format!("{b:02x}")).collect();
        self.notes.push(format!("The rules of the file {name} (sha256 {digest}) were used beside the built-in ones."));
        for id in &file.disable {
            if !self.knows(id) {
                return Err(format!("disable: there is no rule `{id}`"));
            }
            self.rules.retain(|r| r.id != id);
            self.calls.retain(|r| r.id != id);
            self.notes.push(format!("The rule {id} was not applied, because the file {name} switches it off."));
        }
        Ok(())
    }

    /// The validators for one rule.
    pub fn validators(&self, rule: &str) -> Vec<&'static str> {
        let meant = self.validators.iter().filter(|v| v.rules.is_empty() || v.rules.iter().any(|r| r == rule));
        meant.flat_map(|v| v.calls.iter().copied()).collect()
    }
}

/// A place where a rule is expected or matched: the rule, the file and the line.
pub type Mark = (String, String, u32);

/// The rule behind a finding of a scan.
pub fn rule_of(finding: &Finding) -> String {
    let by = finding.grounded_by.as_deref().unwrap_or("");
    by.strip_prefix("the rule ").and_then(|r| r.split(' ').next()).unwrap_or("").to_string()
}

/// The lines below `dir` with a comment `scan: <rule>`.
pub fn marks(root: &Path, dir: &Path, found: &mut BTreeSet<Mark>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        // Not through links, which could lead to a parent.
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            marks(root, &path, found);
        } else if let Ok(text) = std::fs::read_to_string(&path) {
            let file = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
            for (line, n) in text.lines().zip(1..) {
                if let Some((_, rule)) = line.split_once("scan: ") {
                    let rule = rule.split_whitespace().next().unwrap_or("").to_string();
                    found.insert((rule, file.clone(), n));
                }
            }
        }
    }
}

pub fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)?.flatten() {
        let (kind, target) = (entry.file_type()?, to.join(entry.file_name()));
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        if kind.is_dir() {
            copy(&entry.path(), &target)?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// `chennai rules test`: scan a copy of the samples in `dir` and compare the findings with the
/// marks. Returns what to print and whether they agree. With own rules, only those are compared.
pub fn test(dir: &Path, engine: Option<String>) -> Result<(String, bool), String> {
    let set = active();
    let temporary = crate::shared::run::temp_dir("rules").map_err(|e| e.to_string())?;
    let root = temporary.path().real_path().map_err(|e| e.to_string())?.join("project");
    copy(dir, &root).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut expected = BTreeSet::new();
    marks(&root, &root, &mut expected);
    let options = run::Options { path: root, engine, ..Default::default() };
    let view = View { min_severity: None, include_low_value: false };
    let outcome = run::run(&options, &view, &[])?;
    if let Some(reason) = outcome.failed {
        return Err(format!("the samples were not analyzed: {reason}"));
    }
    let findings = outcome.document["findings"].as_array().cloned().unwrap_or_default();
    let mut found: BTreeSet<Mark> = findings
        .into_iter()
        .filter_map(|f| serde_json::from_value::<Finding>(f).ok())
        .map(|f| (rule_of(&f), f.sink.file, f.sink.line.unwrap_or(0)))
        .collect();
    if !set.own.is_empty() {
        found.retain(|(rule, ..)| set.own.contains(rule.as_str()));
        expected.retain(|(rule, ..)| set.own.contains(rule.as_str()));
    }
    if expected.is_empty() {
        return Err(format!("{}: no line has a comment `scan: <rule>` for a tested rule", dir.display()));
    }
    let mut lines = Vec::new();
    for (rule, file, line) in expected.difference(&found) {
        lines.push(format!("missed   {rule} {file}:{line}"));
    }
    for (rule, file, line) in found.difference(&expected) {
        lines.push(format!("unmarked {rule} {file}:{line}"));
    }
    let same = lines.is_empty();
    lines.push(format!("{} of {} marks found", expected.intersection(&found).count(), expected.len()));
    let unmarked: Vec<_> =
        set.own.iter().filter(|id| !expected.iter().any(|(rule, ..)| rule == *id)).copied().collect();
    if !unmarked.is_empty() {
        lines.push(format!("no sample for: {}", unmarked.join(", ")));
    }
    Ok((lines.join("\n"), same))
}
