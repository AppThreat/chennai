//! `chennai scan` on real projects at fixed commits.
//!
//! The labels say what the projects themselves document. A label counts as found when a finding of
//! the same CWE family ends within [`WINDOW`] lines of it. One that is missed is either named in the
//! report as something that was not reported or not looked at, or the report says nothing about it.
//! Findings without a label are counted and not judged, because no list of a project's weaknesses is
//! complete.

use crate::cwe::cwe_family;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// How far a finding may be from the line of a label. Statements can span lines.
const WINDOW: u32 = 5;

#[derive(clap::Args, Debug)]
pub struct RealArgs {
    /// The directory with one label file for each project.
    #[arg(long, default_value = "./real")]
    pub labels: PathBuf,
    /// The directory with the checkouts. A project that is not there is cloned.
    #[arg(long)]
    pub projects: PathBuf,
    /// Path to the chennai binary.
    #[arg(long, default_value = "chennai")]
    pub chennai: PathBuf,
    /// Look at this project only. Can be repeated.
    #[arg(long = "project")]
    pub only: Vec<String>,
    /// Write the table to this file as well.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Labels {
    repository: String,
    commit: String,
    #[serde(default)]
    weakness: Vec<Label>,
    /// Code that the project shows as the repaired version of a weakness.
    #[serde(default)]
    safe: Vec<Label>,
    /// Weaknesses that need knowledge of what the program is meant to do.
    #[serde(default)]
    beyond: Vec<Beyond>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Label {
    cwe: String,
    /// Relative to the project, with `/`.
    file: String,
    line: u32,
    #[serde(default)]
    title: String,
    /// Where the project says so.
    basis: String,
    /// Whether input has to reach the place, or the place is wrong by itself.
    #[serde(default)]
    path: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct Beyond {
    cwe: String,
    title: String,
    basis: String,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    line: Option<u32>,
}

#[derive(Debug, Default, Serialize)]
pub struct Score {
    pub name: String,
    pub found: Vec<String>,
    pub named: Vec<String>,
    pub silent: Vec<String>,
    /// Repaired code that a finding is about.
    pub wrong: Vec<String>,
    /// Findings without a label.
    pub others: Vec<String>,
    pub beyond: usize,
}

struct Place {
    family: String,
    file: String,
    line: u32,
}

impl Place {
    fn is(&self, label: &Label) -> bool {
        self.family == cwe_family(&label.cwe) && self.is_near(label)
    }
    fn is_near(&self, label: &Label) -> bool {
        self.file == label.file && self.line.abs_diff(label.line) <= WINDOW
    }
}

/// The places that each finding is about.
fn places(finding: &Value) -> Vec<Place> {
    let family = cwe_family(finding["cwe"].as_str().unwrap_or_default());
    let others = finding["other_sinks"].as_array().into_iter().flatten();
    std::iter::once(&finding["sink"])
        .chain(others)
        .filter_map(|p| {
            Some(Place {
                family: family.clone(),
                file: p["file"].as_str()?.to_string(),
                line: u32::try_from(p["line"].as_u64().unwrap_or(0)).ok()?,
            })
        })
        .collect()
}

/// The `file:line` pairs in the sentences about what the scan did not report.
fn mentions(report: &Value) -> BTreeSet<(String, u32)> {
    let notes = report["coverage"]["not_assessed"].as_array().into_iter().flatten();
    notes
        .filter_map(Value::as_str)
        .flat_map(|note| note.split([' ', ',', '(', ')']))
        .filter_map(|word| {
            let (file, line) = word.trim_end_matches(['.', ';', ':']).rsplit_once(':')?;
            Some((file.to_string(), line.parse().ok()?))
        })
        .collect()
}

pub fn score(name: &str, labels: &Labels, report: &Value) -> Score {
    let findings: Vec<Vec<Place>> = report["findings"].as_array().into_iter().flatten().map(places).collect();
    let mentions = mentions(report);
    let mut score = Score { name: name.into(), beyond: labels.beyond.len(), ..Default::default() };
    for label in &labels.weakness {
        let kind = if label.path { "" } else { " (without a path)" };
        let line = format!("{} {}:{} {}{kind}", label.cwe, label.file, label.line, label.title);
        if findings.iter().flatten().any(|p| p.is(label)) {
            score.found.push(line);
        } else if mentions.iter().any(|(file, at)| *file == label.file && at.abs_diff(label.line) <= WINDOW) {
            score.named.push(line);
        } else {
            score.silent.push(line);
        }
    }
    for label in &labels.safe {
        let nearer = |p: &Place| {
            labels.weakness.iter().any(|w| p.is(w) && p.line.abs_diff(w.line) <= p.line.abs_diff(label.line))
        };
        if findings.iter().flatten().any(|p| p.is(label) && !nearer(p)) {
            score.wrong.push(format!("{} {}:{} {}", label.cwe, label.file, label.line, label.basis));
        }
    }
    for places in &findings {
        let known = places.iter().any(|p| labels.weakness.iter().chain(&labels.safe).any(|l| p.is(l)));
        if let (false, Some(first)) = (known, places.first()) {
            score.others.push(format!("{} {}:{}", first.family, first.file, first.line));
        }
    }
    score
}

pub fn table(scores: &[Score]) -> String {
    let mut out = String::from(
        "| Project | Labels | Found | Named in the report | Not mentioned | Repaired code reported | \
         Findings without a label | Beyond a scan |\n|---|--:|--:|--:|--:|--:|--:|--:|\n",
    );
    let mut row = |name: &str, n: [usize; 6]| {
        let all = n[0] + n[1] + n[2];
        let _ = writeln!(
            out,
            "| {name} | {all} | {} | {} | {} | {} | {} | {} |",
            n[0], n[1], n[2], n[3], n[4], n[5]
        );
    };
    let mut sum = [0; 6];
    for s in scores {
        let n = [s.found.len(), s.named.len(), s.silent.len(), s.wrong.len(), s.others.len(), s.beyond];
        sum.iter_mut().zip(n).for_each(|(all, n)| *all += n);
        row(&s.name, n);
    }
    row("All", sum);
    out
}

fn succeeds(command: &mut Command) -> Result<(), String> {
    let status = command.stdout(Stdio::null()).status().map_err(|e| format!("{command:?}: {e}"))?;
    if status.success() { Ok(()) } else { Err(format!("{command:?} exited with {status}")) }
}

/// Fetch one commit of a repository.
fn clone(labels: &Labels, target: &Path) -> Result<(), String> {
    if !labels.repository.starts_with("https://") || !labels.commit.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{} at {} is not a repository and a commit", labels.repository, labels.commit));
    }
    std::fs::create_dir_all(target).map_err(|e| format!("{}: {e}", target.display()))?;
    let git = |args: &[&str]| succeeds(Command::new("git").arg("-C").arg(target).args(args));
    git(&["init", "--quiet"])?;
    git(&["fetch", "--quiet", "--depth", "1", &labels.repository, &labels.commit])?;
    git(&["checkout", "--quiet", "FETCH_HEAD"])
}

pub fn run(args: &RealArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut scores = Vec::new();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&args.labels)?.flatten().map(|e| e.path()).collect();
    files.retain(|f| f.extension().is_some_and(|e| e == "toml"));
    files.sort();
    for file in files {
        let name = file.file_stem().unwrap_or_default().to_string_lossy().into_owned();
        if !args.only.is_empty() && !args.only.contains(&name) {
            continue;
        }
        let labels: Labels = toml::from_str(&std::fs::read_to_string(&file)?).map_err(|e| format!("{name}: {e}"))?;
        let project = args.projects.join(&name);
        if !project.is_dir() {
            eprintln!("Cloning {name}...");
            clone(&labels, &project)?;
        }
        // Reports from an earlier run must not be read as part of the project.
        let reports = tempfile::tempdir()?;
        eprintln!("Scanning {name}...");
        let output = Command::new(&args.chennai)
            .arg("scan")
            .arg(&project)
            .args(["--json", "--reports-dir"])
            .arg(reports.path())
            .stderr(Stdio::null())
            .output()?;
        let report: Value = serde_json::from_slice(&output.stdout)
            .map_err(|e| format!("chennai exited with {} for {name}: {e}", output.status))?;
        scores.push(score(&name, &labels, &report));
    }
    let mut text = table(&scores);
    for s in &scores {
        let parts = [
            ("Found", &s.found),
            ("Named in the report", &s.named),
            ("Not mentioned", &s.silent),
            ("Repaired code reported", &s.wrong),
            ("Findings without a label", &s.others),
        ];
        let _ = write!(text, "\n## {}\n", s.name);
        for (title, lines) in parts.iter().filter(|(_, lines)| !lines.is_empty()) {
            let _ = write!(text, "\n{title}:\n\n");
            lines.iter().for_each(|l| {
                let _ = writeln!(text, "- {l}");
            });
        }
    }
    print!("{text}");
    if let Some(output) = &args.output {
        std::fs::write(output, text)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Labels, score, table};
    use serde_json::json;
    use std::path::Path;

    #[test]
    fn labels_are_found_named_or_not_mentioned() {
        let label = |cwe: &str, line: u32| {
            format!("cwe = \"{cwe}\"\nfile = \"a.js\"\nline = {line}\ntitle = \"t\"\nbasis = \"b\"\n")
        };
        let text = format!(
            "repository = \"https://example.com/a\"\ncommit = \"ab\"\n[[weakness]]\n{}[[weakness]]\n{}\
             [[weakness]]\n{}[[safe]]\n{}[[beyond]]\ncwe = \"CWE-639\"\ntitle = \"t\"\nbasis = \"b\"\n",
            label("CWE-89", 10),
            label("CWE-78", 20),
            label("CWE-918", 30),
            label("CWE-89", 14),
        );
        let labels: Labels = toml::from_str(&text).unwrap();
        let finding = |cwe: &str, line: u32| json!({"cwe": cwe, "sink": {"file": "a.js", "line": line}});
        let report = json!({
            "findings": [finding("CWE-943", 11), finding("CWE-89", 15), finding("CWE-79", 40)],
            "coverage": {"not_assessed": ["The rule x did not report 1 call(s), because y: a.js:21."]},
        });
        let s = score("a", &labels, &report);
        assert_eq!((s.found.len(), s.named.len(), s.silent.len()), (1, 1, 1), "{s:?}");
        assert_eq!((s.wrong.len(), s.others.len(), s.beyond), (1, 1, 1), "{s:?}");
        assert!(table(&[s]).ends_with("| All | 3 | 1 | 1 | 1 | 1 | 1 | 1 |\n"));
    }

    #[test]
    fn every_label_file_can_be_read() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("real");
        let mut count = 0;
        for file in std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()) {
            if file.extension().is_some_and(|e| e == "toml") {
                let labels: Labels = toml::from_str(&std::fs::read_to_string(&file).unwrap())
                    .unwrap_or_else(|e| panic!("{}: {e}", file.display()));
                assert_eq!(labels.commit.len(), 40, "{}", file.display());
                assert!(labels.weakness.iter().all(|l| l.line > 0 && !l.basis.is_empty()));
                assert!(labels.weakness.iter().any(|l| l.path), "{}", file.display());
                count += 1;
            }
        }
        assert!(count >= 10);
    }
}
