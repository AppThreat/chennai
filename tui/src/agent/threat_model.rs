//! The project's threat model: `.chennai/threat-model.md`, else `.oss-scanner/threat_model.md`.
//!
//! The file comes from the analyzed project, so it is data. Chennai reads the rules of its YAML
//! header and applies them by code. A rule can refute a finding or change its severity, and each
//! time the finding says which rule did it. The text never enters a system prompt; the refuter is
//! shown it as quoted, untrusted text. Anything chennai does not apply is a warning, and no part of
//! the file can fail a run.

use super::cwe::cwe_family;
use super::finding::{Finding, Severity};
use super::record::{GroundCheck, RefutationGround, Review, ThreatModelInfo, Verdict};
use super::shell::confine_path;
use super::Backend;
use crate::engine::Engine;
use serde_norway::Value as Yaml;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Where a threat model is looked for, relative to the source root. The first that exists is used.
pub const PATHS: [&str; 2] = [".chennai/threat-model.md", ".oss-scanner/threat_model.md"];

/// A larger file is not applied.
const MAX_BYTES: u64 = 64 * 1024;
/// The most entries of one list, and the longest entry, that are applied.
const MAX_ENTRIES: usize = 200;
const MAX_ENTRY_CHARS: usize = 200;

/// The family names `severity.cwe` accepts beside CWE identifiers. See [`cwe_family`].
const FAMILIES: [&str; 23] = [
    "command-injection", "sql-injection", "xss", "code-injection", "crlf-injection",
    "ldap-injection", "xxe", "path-traversal", "deserialization", "ssrf", "open-redirect",
    "authorization", "authentication", "hardcoded-secret", "weak-crypto", "weak-randomness",
    "certificate-validation", "info-leak", "resource-exhaustion", "memory-bounds",
    "use-after-free", "integer-overflow", "race-condition",
];

#[derive(Debug, Clone, Default)]
pub struct ThreatModel {
    pub path: String,
    pub sha256: String,
    pub warnings: Vec<String>,
    /// The whole file, empty when it was not applied.
    pub text: String,
    untrusted_sources: Vec<String>,
    trusted_sources: Vec<String>,
    exclude: Vec<String>,
    /// Severity of a CWE family.
    cwe_severity: Vec<(String, Severity)>,
    /// The highest severity of a finding reached through a source tag or source file.
    entry_severity: Vec<(String, Severity)>,
    pub minimum_severity: Option<Severity>,
}

impl ThreatModel {
    pub fn info(&self) -> ThreatModelInfo {
        ThreatModelInfo {
            path: self.path.clone(),
            sha256: self.sha256.clone(),
            warnings: self.warnings.clone(),
        }
    }

    /// The threat model of the project at `root`, or `None` when it has none.
    pub fn load(root: &Path) -> Option<ThreatModel> {
        let path = PATHS.iter().find(|p| root.join(p).symlink_metadata().is_ok())?;
        let mut model = ThreatModel { path: path.to_string(), ..Default::default() };
        match read_inside(root, path) {
            Ok((sha256, text)) => {
                model.sha256 = sha256;
                match text {
                    Some(text) => {
                        model.parse(&text);
                        model.text = text;
                    }
                    None => model.warn(format!(
                        "the file is larger than {} KiB, so none of it was applied",
                        MAX_BYTES / 1024
                    )),
                }
            }
            Err(why) => model.warn(format!("the file was not read: {why}")),
        }
        Some(model)
    }

    /// The threat model in a file that the user named, or `None` when the file is empty.
    pub fn read(path: &Path) -> Result<Option<ThreatModel>, String> {
        let cannot = |e: std::io::Error| format!("{}: {e}", path.display());
        let bytes = std::fs::read(path).map_err(cannot)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(format!("{} is larger than {} KiB", path.display(), MAX_BYTES / 1024));
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if text.trim().is_empty() {
            return Ok(None);
        }
        let sha256 = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        let mut model = ThreatModel { path: path.display().to_string(), sha256, ..Default::default() };
        model.parse(&text);
        model.text = text;
        Ok(Some(model))
    }

    fn warn(&mut self, message: impl Into<String>) {
        self.warnings.push(message.into());
    }

    /// Read the rules of the YAML header. A file without a header is prose only.
    fn parse(&mut self, text: &str) {
        let text = text.trim_start_matches('\u{feff}').replace("\r\n", "\n");
        let Some(rest) = text.strip_prefix("---\n") else {
            return;
        };
        let header = if rest.starts_with("---") {
            ""
        } else if let Some(end) = rest.find("\n---") {
            &rest[..end]
        } else {
            self.warn("the YAML header has no closing `---`, so no rule was applied");
            return;
        };
        let value: Yaml = match serde_norway::from_str(header) {
            Ok(value) => value,
            Err(e) => {
                self.warn(format!("the YAML header does not parse, so no rule was applied: {e}"));
                return;
            }
        };
        let map = match value {
            Yaml::Mapping(map) => map,
            Yaml::Null => return,
            _ => {
                self.warn("the YAML header is not a set of keys, so no rule was applied");
                return;
            }
        };
        for (key, value) in &map {
            match key.as_str() {
                Some("untrusted_sources") => {
                    self.untrusted_sources = self.strings("untrusted_sources", value);
                }
                Some("trusted_sources") => {
                    self.trusted_sources = self.strings("trusted_sources", value);
                }
                Some("exclude") => self.parse_exclude(value),
                Some("severity") => self.parse_severity_rubric(value),
                Some("minimum_severity") => {
                    self.minimum_severity = self.severity("minimum_severity", value);
                }
                Some(other) => self.warn(format!("unknown key `{}`", short(other))),
                None => self.warn("a key that is not text was ignored"),
            }
        }
        let both: Vec<String> = self
            .trusted_sources
            .iter()
            .filter(|t| self.untrusted_sources.contains(t))
            .cloned()
            .collect();
        for tag in both {
            self.warn(format!("`{tag}` is listed as trusted and untrusted; it is treated as untrusted"));
            self.trusted_sources.retain(|t| *t != tag);
        }
    }

    fn strings(&mut self, key: &str, value: &Yaml) -> Vec<String> {
        let Yaml::Sequence(items) = value else {
            if !value.is_null() {
                self.warn(format!("`{key}` is not a list and was ignored"));
            }
            return Vec::new();
        };
        if items.len() > MAX_ENTRIES {
            self.warn(format!("`{key}` has more than {MAX_ENTRIES} entries; the rest were ignored"));
        }
        let mut out = Vec::new();
        for item in items.iter().take(MAX_ENTRIES) {
            match item.as_str().map(str::trim) {
                Some(s) if !s.is_empty() && s.chars().count() <= MAX_ENTRY_CHARS => {
                    out.push(s.to_string());
                }
                _ => self.warn(format!("an entry of `{key}` is not short text and was ignored")),
            }
        }
        out
    }

    fn parse_exclude(&mut self, value: &Yaml) {
        for pattern in self.strings("exclude", value) {
            let glob = pattern.trim_start_matches("./").trim_end_matches('/').to_string();
            let why = if glob.is_empty() {
                Some("is empty")
            } else if glob.starts_with('/') || glob.split('/').any(|c| c == "..") {
                Some("is not a path relative to the source root")
            } else if glob.contains(['[', ']', '{', '}', '\\']) {
                Some("uses syntax chennai does not support (only `*`, `**` and `?`)")
            } else if ["a", "b.c", "x/y/z.w"].iter().all(|p| excludes(&glob, p)) {
                Some("matches every file")
            } else {
                None
            };
            match why {
                Some(why) => self.warn(format!("exclude `{pattern}` {why} and was ignored")),
                None => self.exclude.push(glob),
            }
        }
    }

    fn severity(&mut self, key: &str, value: &Yaml) -> Option<Severity> {
        let parsed = value.as_str().and_then(severity_of);
        if parsed.is_none() {
            self.warn(format!(
                "`{}` needs Critical, High, Medium, Low or Info and was ignored",
                short(key)
            ));
        }
        parsed
    }

    fn parse_severity_rubric(&mut self, value: &Yaml) {
        let Yaml::Mapping(map) = value else {
            self.warn("`severity` is not a set of keys and was ignored");
            return;
        };
        for (section, rules) in map {
            let section = section.as_str().unwrap_or_default();
            if section != "cwe" && section != "entry_points" {
                self.warn(format!("unknown key `severity.{}`", short(section)));
                continue;
            }
            let Yaml::Mapping(rules) = rules else {
                self.warn(format!("`severity.{section}` is not a set of keys and was ignored"));
                continue;
            };
            for (name, level) in rules.iter().take(MAX_ENTRIES) {
                let Some(name) = name.as_str().filter(|n| n.chars().count() <= MAX_ENTRY_CHARS) else {
                    self.warn(format!("a key of `severity.{section}` was ignored"));
                    continue;
                };
                let Some(level) = self.severity(&format!("severity.{section}.{name}"), level) else {
                    continue;
                };
                if section == "entry_points" {
                    self.entry_severity.push((name.to_string(), level));
                    continue;
                }
                let family = cwe_family(name);
                let lower = name.to_ascii_lowercase();
                if FAMILIES.contains(&lower.as_str()) {
                    self.cwe_severity.push((lower, level));
                } else if FAMILIES.contains(&family.as_str()) || family.starts_with("CWE-") {
                    self.cwe_severity.push((family, level));
                } else {
                    self.warn(format!("`severity.cwe.{}` is not a CWE or a family name", short(name)));
                }
            }
        }
    }

    /// The rule that puts a finding outside what the project considers a weakness, as a
    /// refutation that names it.
    pub fn refutation(&self, finding: &Finding) -> Option<Review> {
        let sinks: Vec<&str> = std::iter::once(finding.sink.file.as_str())
            .chain(finding.other_sinks.iter().map(|s| s.file.as_str()))
            .collect();
        // Every sink has to be excluded: one rule must not take a second, live sink with it.
        let excluded: Option<Vec<&String>> = sinks
            .iter()
            .map(|file| self.exclude.iter().find(|glob| excludes(glob, file)))
            .collect();
        if let Some(rule) = excluded.as_ref().and_then(|rules| rules.first()) {
            return Some(Review {
                verdict: Verdict::Refuted,
                ground: Some(RefutationGround::OutOfScope),
                reason: format!(
                    "{SCOPE_RULE} {} excludes `{rule}`, which matches {}",
                    self.path, finding.sink.file
                ),
                citations: vec![finding.sink.clone()],
                check: Some(GroundCheck::verified("a rule of the project's threat model says so")),
            });
        }
        let tag = finding.source.tag.as_deref()?;
        self.trusted_sources.iter().any(|t| t == tag).then(|| Review {
            verdict: Verdict::Refuted,
            ground: Some(RefutationGround::TrustedInput),
            reason: format!(
                "{SCOPE_RULE} {} lists the source tag `{tag}`, which the finding names, as trusted",
                self.path
            ),
            citations: vec![finding.source.clone()],
            check: Some(GroundCheck::verified("a rule of the project's threat model says so")),
        })
    }

    /// The severity the rubric gives a CWE family.
    pub fn family_severity(&self, family: &str) -> Option<&Severity> {
        self.cwe_severity
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(family))
            .map(|(_, s)| s)
    }

    /// The highest severity the rubric allows for how the finding is reached, with the rule. Of
    /// several matching entry points the most severe applies.
    pub fn entry_severity(&self, finding: &Finding) -> Option<(&str, &Severity)> {
        self.entry_severity
            .iter()
            .filter(|(name, _)| {
                if name.contains(['/', '*', '.', '?']) {
                    excludes(name, &finding.source.file)
                } else {
                    finding.source.tag.as_deref() == Some(name.as_str())
                }
            })
            .min_by(|a, b| a.1.cmp(&b.1))
            .map(|(name, s)| (name.as_str(), s))
    }
}

/// The start of the reason of a refutation made by a rule of the threat model.
pub const SCOPE_RULE: &str = "threat model rule:";

fn severity_of(s: &str) -> Option<Severity> {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        "info" => Some(Severity::Info),
        _ => None,
    }
}

fn short(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(60).collect()
}

/// The hash of a regular file inside `root`, and its text when it is small enough to apply.
fn read_inside(root: &Path, path: &str) -> Result<(String, Option<String>), String> {
    let real = confine_path(root, path)?;
    if !real.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("it is not a regular file".into());
    }
    let mut file = std::fs::File::open(real).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    let mut kept = Vec::new();
    let mut buffer = [0u8; 8192];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        size += n as u64;
        hash.update(&buffer[..n]);
        if size <= MAX_BYTES {
            kept.extend_from_slice(&buffer[..n]);
        }
    }
    let sha256 = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let text = (size <= MAX_BYTES).then(|| String::from_utf8_lossy(&kept).into_owned());
    Ok((sha256, text))
}

/// Whether `glob` matches the relative path `file`, or a directory above it. `*` and `?` stay
/// within one component and `**` spans any number of them.
pub fn excludes(glob: &str, file: &str) -> bool {
    let path: Vec<&str> = file.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
    if path.is_empty() || path.contains(&"..") || file.starts_with('/') {
        return false;
    }
    let pattern: Vec<&str> = glob.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
    // reachable[j]: the pattern read so far can match the first j components.
    let mut reachable = vec![false; path.len() + 1];
    reachable[0] = true;
    for part in &pattern {
        let mut next = vec![false; path.len() + 1];
        if *part == "**" {
            let mut any = false;
            for j in 0..=path.len() {
                any |= reachable[j];
                next[j] = any;
            }
        } else {
            for j in 0..path.len() {
                next[j + 1] = reachable[j] && component_matches(part, path[j]);
            }
        }
        reachable = next;
    }
    reachable[1..].iter().any(|r| *r)
}

fn component_matches(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while j < n.len() {
        if i < p.len() && p[i] == '*' {
            star = Some((i, j));
            i += 1;
        } else if i < p.len() && (p[i] == '?' || p[i] == n[j]) {
            i += 1;
            j += 1;
        } else if let Some((at, from)) = star {
            i = at + 1;
            j = from + 1;
            star = Some((at, from + 1));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

// ---------------------------------------------------------------------------
// `chennai threat-model init`
// ---------------------------------------------------------------------------

/// Source tags that mark input from outside the program.
const SOURCE_TAGS: [&str; 6] = [
    "framework-input", "framework-route", "cli-source", "network-source", "env-source", "file-source",
];

/// What an analyzer reports about a project, for a draft.
#[derive(Debug, Default)]
pub struct DraftFacts {
    pub language: String,
    pub analyzer: Option<String>,
    pub source_tags: Vec<String>,
    /// The analyzer's own listing of entry points.
    pub entry_points: String,
}

impl DraftFacts {
    /// Ask the loaded analyzer. Nothing here uses a model.
    pub fn gather(
        language: &str,
        engine: Option<&Arc<Mutex<Engine>>>,
        backend: Option<&dyn Backend>,
    ) -> Self {
        let mut facts = DraftFacts { language: language.to_string(), ..Default::default() };
        if let Some(engine) = engine {
            facts.analyzer = Some("atom".into());
            let mut engine = engine.lock().unwrap();
            if let Ok(data) = engine
                .request::<serde_json::Value>("query", serde_json::json!({"kind": "tagNames", "limit": 1000}))
            {
                facts.source_tags = data["rows"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|row| row[0]["v"].as_str())
                    .filter(|t| SOURCE_TAGS.contains(t) || t.ends_with("-source") || t.ends_with("-input"))
                    .map(String::from)
                    .collect();
            }
            if let Ok(data) = engine.request::<serde_json::Value>(
                "query",
                serde_json::json!({"kind": "tags", "pattern": "framework-(route|input)|cli-source", "limit": 40}),
            ) {
                facts.entry_points = super::render::render_engine_result("query", &data).unwrap_or_default();
            }
        } else if let Some(backend) = backend {
            facts.analyzer = Some(backend.backend_name().into());
            let kind = match backend.backend_name() {
                "dosai" => "entry_points",
                _ => "entrypoints",
            };
            facts.entry_points = backend.query(kind, None, 40);
        }
        facts.source_tags.sort();
        facts.source_tags.dedup();
        facts
    }

    fn render(&self) -> String {
        let plain = |s: &str| -> String {
            s.chars().filter(|c| c.is_ascii_alphanumeric() || "-_. +#/".contains(*c)).take(60).collect()
        };
        let mut out = String::from(
            "---\n\
             # Rules chennai applies by code. Edit them, then delete the lines that do not fit.\n\
             # Source tags whose values an attacker controls, and tags the attacker cannot control.\n",
        );
        if self.source_tags.is_empty() {
            out.push_str("# untrusted_sources: [framework-input, cli-source]\n");
        } else {
            let tags: Vec<String> = self.source_tags.iter().map(|t| plain(t)).collect();
            out.push_str(&format!("untrusted_sources: [{}]\n", tags.join(", ")));
        }
        out.push_str(
            "# trusted_sources: [env-source]\n\
             # Paths that are not assessed, relative to the source root. `*`, `**` and `?` are supported.\n\
             # exclude: [\"tests/**\", \"vendor/**\"]\n\
             # `cwe` sets the severity of a family or a CWE. `entry_points` caps the severity of\n\
             # findings reached through a source tag or a source file.\n\
             # severity:\n\
             #   cwe:\n\
             #     command-injection: Critical\n\
             #     CWE-79: Medium\n\
             #   entry_points:\n\
             #     cli-source: Medium\n\
             # minimum_severity: Low\n\
             ---\n\n\
             # Threat model\n\n\
             This is a draft made from what the analyzer reports. Describe who the attackers are,\n\
             what they can control and what is out of scope.\n\n",
        );
        out.push_str(&format!("Language: {}\n", plain(&self.language)));
        if let Some(analyzer) = &self.analyzer {
            out.push_str(&format!("Analyzer: {}\n", plain(analyzer)));
        }
        if !self.entry_points.trim().is_empty() {
            out.push_str("\n## Entry points the analyzer reports\n\n");
            for line in self.entry_points.lines().take(60) {
                let line: String = line.chars().filter(|c| !c.is_control()).take(200).collect();
                out.push_str(&format!("    {line}\n"));
            }
        }
        out
    }
}

/// An existing threat model of the project at `root`.
pub fn existing(root: &Path) -> Option<PathBuf> {
    PATHS.iter().map(|p| root.join(p)).find(|p| p.symlink_metadata().is_ok())
}

/// Write a draft to `.chennai/threat-model.md`. A project that already has a threat model is left
/// as it is.
pub fn write_draft(root: &Path, facts: &DraftFacts) -> Result<PathBuf, String> {
    if let Some(found) = existing(root) {
        return Err(format!("{} exists and is not overwritten", found.display()));
    }
    let dir = root.join(".chennai");
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    confine_path(root, ".chennai")?;
    let path = root.join(PATHS[0]);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    file.write_all(facts.render().as_bytes()).map_err(|e| format!("cannot write: {e}"))?;
    Ok(path)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::agent::finding::{Confidence, Location};
    use crate::agent::proof::{Proof, ProofKind, ProofState};

    /// A project whose threat model is `text`.
    pub(crate) fn model(text: &str) -> ThreatModel {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".chennai")).unwrap();
        std::fs::write(dir.path().join(PATHS[0]), text).unwrap();
        ThreatModel::load(dir.path()).unwrap()
    }

    fn finding(sink: &str, tag: &str) -> Finding {
        Finding {
            id: "F-1".into(),
            fingerprint: String::new(),
            title: "t".into(),
            severity: Severity::High,
            cwe: Some("CWE-89".into()),
            confidence: Confidence::Plausible,
            asserted: true,
            source: Location { file: "src/in.py".into(), line: Some(1), tag: Some(tag.into()) },
            sink: Location { file: sink.into(), line: Some(2), tag: None },
            other_sources: Vec::new(),
            other_sinks: vec![],
            proof: Proof::without_witness(ProofKind::Dataflow, ProofState::NotAssessed, "", "", None),
            sanitizers_checked: vec![],
            grounded_by: None,
            origin: None,
            remediation: None,
            review: None,
            reproduction: None,
            rating: None,
            group: None,
            scope: Default::default(),
            triage: None,
            code_digest: None,
        }
    }

    #[test]
    fn globs_match_relative_paths() {
        for (glob, path) in [
            ("tests", "tests/a.py"),
            ("tests/**", "tests/a/b.py"),
            ("**/*.spec.ts", "src/a/x.spec.ts"),
            ("**/*.spec.ts", "x.spec.ts"),
            ("src/?.py", "src/a.py"),
            ("vendor/*/lib", "vendor/x/lib/y.go"),
        ] {
            assert!(excludes(glob, path), "{glob} {path}");
        }
        for (glob, path) in [
            ("tests/**", "src/tests.py"),
            ("*.py", "src/a.py"),
            ("src/*", "src"),
            ("tests/**", "tests/../src/a.py"),
            ("**", "../secret"),
            ("a", "/a"),
        ] {
            assert!(!excludes(glob, path), "{glob} {path}");
        }
        let hostile = format!("{}b", "a*".repeat(90));
        assert!(!excludes(&hostile, &"a".repeat(4000)));
    }

    #[test]
    fn unknown_keys_bad_globs_and_bad_values_are_warnings() {
        let m = model(
            "---\nrun: rm -rf /\nexclude: ['**', '*', '/etc/*', '../x', 'a[1]', 'tests/**', 7]\n\
             severity:\n  cwe:\n    nonsense: High\n    CWE-79: Huge\n  other: {}\n\
             minimum_severity: none\n---\nProse\n",
        );
        assert_eq!(m.exclude, ["tests/**"]);
        assert_eq!(m.minimum_severity, None);
        assert!(m.cwe_severity.is_empty());
        let all = m.warnings.join("\n");
        for part in ["unknown key `run`", "matches every file", "not a path relative", "does not support", "not a CWE", "severity.other"] {
            assert!(all.contains(part), "{part}: {all}");
        }
        assert_eq!(m.sha256.len(), 64);
        for broken in ["---\n: [", "---\nexclude: [a]\n", "---\n- a\n---\n"] {
            assert!(!model(broken).warnings.is_empty(), "{broken}");
        }
        assert!(model("Just prose.").warnings.is_empty());
    }

    #[test]
    fn a_large_file_is_hashed_and_not_applied() {
        let text = format!("---\nexclude: ['src/**']\n---\n{}", "x".repeat(MAX_BYTES as usize));
        let m = model(&text);
        assert!(m.warnings[0].contains("larger than"), "{:?}", m.warnings);
        assert!(m.text.is_empty() && m.exclude.is_empty());
        assert_eq!(m.sha256.len(), 64);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_out_of_the_root_is_refused() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("tm"), "---\nexclude: ['src/**']\n---\n").unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".chennai")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("tm"), dir.path().join(PATHS[0])).unwrap();
        let m = ThreatModel::load(dir.path()).unwrap();
        assert!(m.warnings[0].contains("escapes"), "{:?}", m.warnings);
        assert!(m.text.is_empty() && m.exclude.is_empty() && m.sha256.is_empty());
    }

    #[test]
    fn the_second_location_is_used_when_the_first_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ThreatModel::load(dir.path()).is_none());
        std::fs::create_dir(dir.path().join(".oss-scanner")).unwrap();
        std::fs::write(dir.path().join(PATHS[1]), "prose").unwrap();
        assert_eq!(ThreatModel::load(dir.path()).unwrap().path, PATHS[1]);
    }

    #[test]
    fn scope_rules_refute_with_the_rule_and_spare_live_sinks() {
        let m = model(
            "---\nexclude: ['tests/**']\ntrusted_sources: [config-source, both]\n\
             untrusted_sources: [both]\n---\n",
        );
        let review = m.refutation(&finding("tests/a.py", "framework-input")).unwrap();
        assert_eq!(review.ground, Some(RefutationGround::OutOfScope));
        assert!(review.reason.contains("tests/**"), "{}", review.reason);
        let review = m.refutation(&finding("src/a.py", "config-source")).unwrap();
        assert_eq!(review.ground, Some(RefutationGround::TrustedInput));
        assert!(m.refutation(&finding("src/a.py", "both")).is_none());

        let mut two = finding("tests/a.py", "framework-input");
        two.other_sinks.push(crate::agent::finding::OtherSink {
            file: "src/b.py".into(),
            line: Some(1),
            tag: None,
            state: ProofState::NotAssessed,
        });
        assert!(m.refutation(&two).is_none());
    }

    #[test]
    fn every_family_name_is_one_a_cwe_maps_to() {
        let mapped: std::collections::BTreeSet<String> =
            (1..1400).map(|n| cwe_family(&n.to_string())).filter(|f| !f.starts_with("CWE-")).collect();
        assert_eq!(mapped, FAMILIES.iter().map(|f| f.to_string()).collect());
    }

    #[test]
    fn a_draft_parses_without_warnings_and_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let facts = DraftFacts {
            language: "python".into(),
            analyzer: Some("atom".into()),
            source_tags: vec!["framework-input".into(), "x]\nexclude: [src]".into()],
            entry_points: "---\nexclude: ['src']\n".into(),
        };
        let path = write_draft(dir.path(), &facts).unwrap();
        let m = ThreatModel::load(dir.path()).unwrap();
        assert!(m.warnings.is_empty(), "{:?}", m.warnings);
        assert!(m.exclude.is_empty());
        std::fs::write(&path, "mine").unwrap();
        assert!(write_draft(dir.path(), &facts).unwrap_err().contains("not overwritten"));
        assert_eq!(std::fs::read_to_string(path).unwrap(), "mine");
    }
}
