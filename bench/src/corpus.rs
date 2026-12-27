//! Corpus management: loading and representing benchmark test cases with
//! ground-truth vulnerability entries.
//!
//! Each case is defined by a `case.toml` file under `bench/corpus/<case>/`.

use serde::{Deserialize, Serialize};
use std::path::Path;

/// Finding severity, ordered from the least to the most severe.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// All bands, the most severe first.
    pub const ALL: [Severity; 5] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];
}

/// A single ground-truth vulnerability entry for a corpus case.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GroundTruth {
    /// Unique identifier for this ground-truth entry (e.g. "GT-001").
    pub id: String,
    /// CWE family identifier (e.g. "CWE-89", "CWE-22").
    pub cwe: String,
    /// Severity that a matching finding should report.
    pub severity: Severity,
    /// Sink file path (relative to the case source root).
    pub sink_file: String,
    /// Sink line number.
    pub sink_line: u32,
    /// A snippet that the sink line contains, so that the line number can be checked.
    pub sink_code: String,
    /// Half-open line window around the sink: the finding's sink_line must be
    /// within `[sink_line - line_window, sink_line + line_window]` to match.
    /// Default: 5.
    #[serde(default = "default_line_window")]
    pub line_window: u32,
    /// If true, only a finding whose proof state is `proven` can match.
    /// Default: true.
    #[serde(default = "default_true")]
    pub must_be_reachable: bool,
}

fn default_line_window() -> u32 {
    5
}

fn default_true() -> bool {
    true
}

/// A check of an input that another input gets through. `ci/verify_labels.py` shows both in a
/// container.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WeakCheck {
    /// The source file, relative to the case root.
    pub file: String,
    /// The line of the check.
    pub line: u32,
    pub cwe: String,
    /// The line of the call that the check is meant to protect, in the same file.
    pub sink_line: u32,
    /// An input that the check stops.
    pub plain: String,
    /// An input that gets through it.
    pub input: String,
    /// The line of a call that changes the value after the check, when that is why it fails.
    #[serde(default)]
    pub changed_after: Option<u32>,
}

/// What a route gets wrong about who may do what.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    /// No question whose data it is.
    Owner,
    /// No login.
    Anonymous,
    /// The role is taken from the request.
    Role,
    /// Another value is taken from the request that the server has to decide. No difference between
    /// routes shows it.
    Logic,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AccessFlaw {
    /// The method and the path as the framework writes it, such as `GET /orders/:id`.
    pub route: String,
    pub file: String,
    /// The line that declares the route.
    pub line: u32,
    pub kind: AccessKind,
    /// A route of the same case that does right what this one does not.
    #[serde(default)]
    pub sibling: Option<String>,
}

/// A benchmark corpus case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusCase {
    /// Case name (directory name under corpus/).
    pub name: String,
    /// Programming language.
    pub lang: String,
    /// Source URL or vendored path for the case.
    pub source: String,
    /// Build recipe (command to generate the atom file, if needed).
    #[serde(default)]
    pub build: Option<String>,
    /// Human-readable description of what the case tests.
    pub description: String,
    /// The fixed objective text passed to chennai for all modes.
    #[serde(default)]
    pub objective: Option<String>,
    /// The vulnerable case this one repairs. Such a case has no ground truth.
    #[serde(default)]
    pub fixed_of: Option<String>,
    /// Known ground-truth vulnerabilities.
    #[serde(default)]
    pub ground_truth: Vec<GroundTruth>,
    /// Weak checks that `facts` expects `trace_back` to show.
    #[serde(default)]
    pub weak_check: Vec<WeakCheck>,
    /// Routes that `facts` expects `access_map` to tell apart.
    #[serde(default)]
    pub access: Vec<AccessFlaw>,
}

impl CorpusCase {
    /// Load a case from its `case.toml` file.
    pub fn load(toml_path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(toml_path)
            .map_err(|e| format!("read {}: {e}", toml_path.display()))?;
        let case: CorpusCase = toml::from_str(&content)
            .map_err(|e| format!("parse {}: {e}", toml_path.display()))?;
        // Results are matched to cases by name, and `run` finds the sources by it.
        let dir = toml_path.parent().and_then(Path::file_name);
        if dir.and_then(|d| d.to_str()) != Some(case.name.as_str()) {
            return Err(format!(
                "{}: name `{}` differs from the directory name",
                toml_path.display(),
                case.name
            ));
        }
        Ok(case)
    }

    /// Every case under the corpus root, sorted by name. A directory without `case.toml` is not a
    /// case; a `case.toml` that cannot be loaded is an error.
    pub fn discover_all(corpus_root: &Path) -> Result<Vec<CorpusCase>, String> {
        let read = |e: std::io::Error| format!("read {}: {e}", corpus_root.display());
        let mut cases = Vec::new();
        for entry in std::fs::read_dir(corpus_root).map_err(read)? {
            let toml_path = entry.map_err(read)?.path().join("case.toml");
            if toml_path.is_file() {
                cases.push(CorpusCase::load(&toml_path)?);
            }
        }
        if cases.is_empty() {
            return Err(format!("no corpus cases in {}", corpus_root.display()));
        }
        cases.sort_by(|a, b| a.name.cmp(&b.name));
        check_fixed_of(&cases)?;
        Ok(cases)
    }

    /// The cases of the corpus that `names` name, or all of them when it is empty. A case and its
    /// repaired copy come together, because what one of them shows means little without the other.
    pub fn select(corpus_root: &Path, names: &[String]) -> Result<Vec<CorpusCase>, String> {
        let cases = Self::discover_all(corpus_root)?;
        if names.is_empty() {
            return Ok(cases);
        }
        if let Some(name) = names.iter().find(|n| !cases.iter().any(|c| c.name == **n)) {
            return Err(format!("the corpus has no case `{name}`"));
        }
        let pair = |case: &CorpusCase| case.fixed_of.clone().unwrap_or_else(|| case.name.clone());
        let wanted: Vec<String> = cases
            .iter()
            .filter(|c| names.contains(&c.name))
            .map(pair)
            .collect();
        Ok(cases.into_iter().filter(|c| wanted.contains(&pair(c))).collect())
    }
}

/// A repaired case names a vulnerable case of the corpus and has no ground truth of its own.
fn check_fixed_of(cases: &[CorpusCase]) -> Result<(), String> {
    for case in cases {
        let Some(original) = &case.fixed_of else {
            continue;
        };
        if !(case.ground_truth.is_empty() && case.weak_check.is_empty() && case.access.is_empty()) {
            return Err(format!(
                "case {}: a fixed case has no ground truth and no labels",
                case.name
            ));
        }
        if !cases
            .iter()
            .any(|c| &c.name == original && !c.ground_truth.is_empty())
        {
            return Err(format!(
                "case {}: fixed_of `{original}` is not a case with ground truth",
                case.name
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cases for development and the held-out ones, each with its directory.
    fn all_cases() -> Vec<(std::path::PathBuf, CorpusCase)> {
        ["corpus", "fixtures-holdout"]
            .into_iter()
            .flat_map(|root| {
                let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(root);
                let cases = CorpusCase::discover_all(&root).unwrap();
                cases.into_iter().map(move |c| (root.join(&c.name), c))
            })
            .collect()
    }

    fn write_case(root: &Path, name: &str, toml: &str) {
        std::fs::create_dir_all(root.join(name)).unwrap();
        std::fs::write(root.join(name).join("case.toml"), toml).unwrap();
    }

    fn case_toml(name: &str, extra: &str) -> String {
        format!("name = \"{name}\"\nlang = \"c\"\nsource = \"v\"\ndescription = \"d\"\n{extra}")
    }

    const GT: &str = "[[ground_truth]]\nid = \"GT-001\"\ncwe = \"CWE-89\"\nseverity = \"High\"\n\
                      sink_file = \"a.c\"\nsink_line = 1\nsink_code = \"x\"\n";

    #[test]
    fn every_sink_line_holds_its_snippet() {
        let mut checked = 0;
        for (directory, case) in all_cases() {
            for gt in &case.ground_truth {
                let file = directory.join(&gt.sink_file);
                let text = std::fs::read_to_string(&file).unwrap();
                let line = text.lines().nth(gt.sink_line as usize - 1);
                assert!(
                    line.is_some_and(|l| l.contains(&gt.sink_code)),
                    "{}: {}:{} is {line:?}, not `{}`",
                    case.name,
                    gt.sink_file,
                    gt.sink_line,
                    gt.sink_code
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 23);
    }

    #[test]
    fn every_vulnerable_case_has_a_fixed_sibling() {
        let cases: Vec<CorpusCase> = all_cases().into_iter().map(|(_, case)| case).collect();
        assert_eq!(cases.len(), 48);
        for case in cases.iter().filter(|c| !c.ground_truth.is_empty()) {
            let fixed = cases
                .iter()
                .filter(|c| c.fixed_of.as_deref() == Some(case.name.as_str()))
                .count();
            assert_eq!(fixed, 1, "{}", case.name);
        }
    }

    #[test]
    fn every_label_names_lines_of_its_case() {
        let mut checked = 0;
        for (directory, case) in all_cases() {
            let line = |file: &str, line: u32| {
                let text = std::fs::read_to_string(directory.join(file)).unwrap();
                let found = text.lines().nth(line as usize - 1).map(|l| l.trim().to_string());
                found.unwrap_or_else(|| panic!("{}: {file}:{line} is past the end", case.name))
            };
            let sinks: Vec<(&str, u32)> = case
                .ground_truth
                .iter()
                .map(|g| (g.sink_file.as_str(), g.sink_line))
                .collect();
            for check in &case.weak_check {
                assert!(!line(&check.file, check.line).is_empty(), "{}", case.name);
                assert!(sinks.contains(&(check.file.as_str(), check.sink_line)), "{}", case.name);
                assert_ne!(check.plain, check.input, "{}", case.name);
                if let Some(changed) = check.changed_after {
                    assert!(changed > check.line, "{}", case.name);
                    line(&check.file, changed);
                }
                checked += 1;
            }
            for flaw in &case.access {
                let (method, path) = flaw.route.split_once(' ').unwrap();
                let declared = line(&flaw.file, flaw.line);
                assert!(declared.contains(path), "{}: {declared}", case.name);
                assert!(declared.to_uppercase().contains(method), "{}: {declared}", case.name);
                // Only what no other route shows may go without one that does it right.
                assert_eq!(flaw.sibling.is_none(), flaw.kind == AccessKind::Logic, "{}", case.name);
                checked += 1;
            }
        }
        assert_eq!(checked, 11);
    }

    fn files(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            match path.is_dir() {
                true => files(&path, found),
                false => found.push(path),
            }
        }
    }

    #[test]
    fn a_case_holds_its_metadata_and_its_sources() {
        for (directory, case) in all_cases() {
            for entry in std::fs::read_dir(directory).unwrap() {
                let name = entry.unwrap().file_name().into_string().unwrap();
                assert!(name == "case.toml" || name == "src", "{}: {name}", case.name);
            }
            for gt in &case.ground_truth {
                assert!(gt.sink_file.starts_with("src/"), "{}", gt.sink_file);
            }
            // The objective is passed to chennai.
            assert_eq!(case.objective, None, "{}", case.name);
        }
    }

    #[test]
    fn no_source_gives_the_answer_away() {
        const WORDS: [&str; 22] = [
            "vulnerab", "safe", "secur", "saniti", "fixed", "repair", "patched", "inject",
            "travers", "exploit", "attack", "malicious", "taint", "escap", "parameteri",
            "unvalidated", "xss", "sqli", "cmdi", "cwe", "ground truth", "negative control",
        ];
        const COMMENTS: [&str; 4] = ["//", "/*", "\"\"\"", "'\'\'"];
        let mut scanned = 0;
        for (root, case) in all_cases() {
            let mut sources = Vec::new();
            files(&root.join("src"), &mut sources);
            for path in sources {
                let name = path.strip_prefix(&root).unwrap().to_string_lossy().into_owned();
                let text = std::fs::read_to_string(&path).unwrap();
                // Jinja's `safe` filter turns escaping off: it is the weakness, not a label.
                // Addresses, the name of a database and the packages of Java are no hints either.
                let text = text
                    .replace("|safe", "")
                    .replace("://", "")
                    .replace("sqlite", "")
                    .replace("springframework.security", "")
                    .replace("java.security", "");
                let lower = format!("{name}\n{text}").to_lowercase();
                for word in WORDS {
                    assert!(!lower.contains(word), "{}/{name} says `{word}`", case.name);
                }
                for mark in COMMENTS {
                    assert!(!text.contains(mark), "{}/{name} has a comment", case.name);
                }
                if name.ends_with(".py") {
                    assert!(!text.contains('#'), "{}/{name} has a comment", case.name);
                }
                scanned += 1;
            }
        }
        assert!(scanned >= all_cases().len());
    }

    #[test]
    fn a_selected_case_brings_its_repaired_copy() {
        let root = tempfile::tempdir().unwrap();
        write_case(root.path(), "a", &case_toml("a", GT));
        write_case(root.path(), "a-fixed", &case_toml("a-fixed", "fixed_of = \"a\"\n"));
        write_case(root.path(), "b", &case_toml("b", ""));
        let select = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            CorpusCase::select(root.path(), &names)
                .map(|cases| cases.into_iter().map(|c| c.name).collect::<Vec<_>>())
        };
        assert_eq!(select(&[]).unwrap(), ["a", "a-fixed", "b"]);
        assert_eq!(select(&["a"]).unwrap(), ["a", "a-fixed"]);
        assert_eq!(select(&["a-fixed"]).unwrap(), ["a", "a-fixed"]);
        assert_eq!(select(&["b"]).unwrap(), ["b"]);
        assert!(select(&["c"]).unwrap_err().contains("`c`"));
    }

    #[test]
    fn window_and_reachability_have_defaults() {
        let root = tempfile::tempdir().unwrap();
        write_case(root.path(), "a", &case_toml("a", GT));
        let cases = CorpusCase::discover_all(root.path()).unwrap();
        assert_eq!(cases[0].ground_truth[0].line_window, 5);
        assert!(cases[0].ground_truth[0].must_be_reachable);
    }

    #[test]
    fn a_case_that_does_not_parse_is_reported() {
        let root = tempfile::tempdir().unwrap();
        write_case(root.path(), "good", &case_toml("good", ""));
        write_case(root.path(), "broken", "Some prose\nname = \"broken\"");
        let error = CorpusCase::discover_all(root.path()).unwrap_err();
        assert!(error.contains("broken") && error.contains("case.toml"), "{error}");
    }

    #[test]
    fn fixed_of_must_name_a_vulnerable_case_and_have_no_ground_truth() {
        let root = tempfile::tempdir().unwrap();
        write_case(root.path(), "a", &case_toml("a", "fixed_of = \"gone\"\n"));
        let error = CorpusCase::discover_all(root.path()).unwrap_err();
        assert!(error.contains("gone"), "{error}");

        write_case(root.path(), "a", &case_toml("a", &format!("fixed_of = \"gone\"\n{GT}")));
        let error = CorpusCase::discover_all(root.path()).unwrap_err();
        assert!(error.contains("no ground truth"), "{error}");
    }
}
