//! The raw result files that `run` writes, and reading a directory of them back.

use crate::corpus::CorpusCase;
use crate::output::{self, Output};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// One run of chennai on one case, as stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawRun {
    pub case: String,
    pub mode: String,
    /// Repetition, from 1.
    pub rep: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chennai_output: Option<serde_json::Value>,
    pub wall_secs: f64,
    /// Why the run failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Outcome {
    Completed { output: Output, wall_secs: f64 },
    Failed(String),
    /// The case has no result file for a mode and repetition that other cases have.
    Missing,
}

#[derive(Debug, Clone)]
pub struct Run {
    pub mode: String,
    pub case: String,
    pub rep: usize,
    pub outcome: Outcome,
}

/// Read every result in `dir`, ordered by mode, case and repetition. For each mode in it, every
/// corpus case is expected as often as the highest repetition seen. A file that cannot be read as
/// a result of this corpus is an error that names it.
pub fn load(dir: &Path, cases: &[CorpusCase]) -> Result<Vec<Run>, String> {
    let read = |e: std::io::Error| format!("read {}: {e}", dir.display());
    let mut outcomes = BTreeMap::new();
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(read)? {
        let path = entry.map_err(read)?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if name.ends_with(".json") && !name.starts_with("rollup") {
            paths.push(path);
        }
    }
    paths.sort();

    for path in paths {
        let in_file = |e: String| format!("{}: {e}", path.display());
        let text = std::fs::read_to_string(&path).map_err(|e| in_file(e.to_string()))?;
        let raw: RawRun = serde_json::from_str(&text).map_err(|e| in_file(e.to_string()))?;
        if !cases.iter().any(|c| c.name == raw.case) {
            return Err(in_file(format!("the corpus has no case `{}`", raw.case)));
        }
        if raw.rep == 0 {
            return Err(in_file("repetitions start at 1".to_string()));
        }
        let outcome = match (raw.error, raw.chennai_output) {
            (Some(error), _) => Outcome::Failed(error),
            (None, None) => Outcome::Failed("no output recorded".to_string()),
            (None, Some(json)) => Outcome::Completed {
                output: output::parse(&json).map_err(in_file)?,
                wall_secs: raw.wall_secs,
            },
        };
        if outcomes
            .insert((raw.mode, raw.case, raw.rep), outcome)
            .is_some()
        {
            return Err(in_file("a second result for this case, mode and rep".to_string()));
        }
    }
    if outcomes.is_empty() {
        return Err(format!("no result files in {}", dir.display()));
    }

    let modes: BTreeSet<String> = outcomes.keys().map(|(mode, _, _)| mode.clone()).collect();
    for mode in modes {
        let reps = outcomes
            .keys()
            .filter(|k| k.0 == mode)
            .map(|k| k.2)
            .max()
            .unwrap_or(0);
        for case in cases {
            for rep in 1..=reps {
                outcomes
                    .entry((mode.clone(), case.name.clone(), rep))
                    .or_insert(Outcome::Missing);
            }
        }
    }

    Ok(outcomes
        .into_iter()
        .map(|((mode, case, rep), outcome)| Run { mode, case, rep, outcome })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoring::tests::case;

    fn write(dir: &Path, file: &str, text: &str) {
        std::fs::write(dir.join(file), text).unwrap();
    }

    fn raw(case: &str, rep: usize, rest: &str) -> String {
        format!(r#"{{"case":"{case}","mode":"audit","rep":{rep},"wall_secs":1.0{rest}}}"#)
    }

    const EMPTY_V2: &str = r#","chennai_output":{"schema":"chennai.audit.v2",
        "tool":{"version":"2.0.0"},"findings":[]}"#;

    #[test]
    fn failed_and_missing_runs_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a1.json", &raw("a", 1, EMPTY_V2));
        write(dir.path(), "a2.json", &raw("a", 2, r#","error":"exit code 1""#));
        write(dir.path(), "b1.json", &raw("b", 1, ""));
        write(dir.path(), "rollup.json", "not a result");
        let runs = load(dir.path(), &[case("a", vec![]), case("b", vec![])]).unwrap();
        let seen: Vec<String> = runs
            .iter()
            .map(|r| {
                let status = match &r.outcome {
                    Outcome::Completed { .. } => "completed",
                    Outcome::Failed(error) => error,
                    Outcome::Missing => "missing",
                };
                format!("{}{} {status}", r.case, r.rep)
            })
            .collect();
        assert_eq!(
            seen,
            ["a1 completed", "a2 exit code 1", "b1 no output recorded", "b2 missing"]
        );
    }

    #[test]
    fn bad_files_are_errors_that_name_them() {
        let cases = [case("a", vec![])];
        for (text, expected) in [
            ("{", "EOF"),
            (&raw("zzz", 1, ""), "no case `zzz`"),
            (&raw("a", 0, ""), "start at 1"),
            (&raw("a", 1, r#","chennai_output":{"schema":"x"}"#), "unknown schema"),
            (&raw("a", 1, r#","chennai_output":{"schema":"chennai.audit.v2"}"#), "malformed"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "bad.json", text);
            let error = load(dir.path(), &cases).unwrap_err();
            assert!(error.contains("bad.json") && error.contains(expected), "{error}");
        }
    }

    #[test]
    fn an_empty_directory_and_a_repeated_result_are_errors() {
        let cases = [case("a", vec![])];
        let dir = tempfile::tempdir().unwrap();
        assert!(load(dir.path(), &cases).unwrap_err().contains("no result files"));
        write(dir.path(), "1.json", &raw("a", 1, EMPTY_V2));
        write(dir.path(), "2.json", &raw("a", 1, EMPTY_V2));
        assert!(load(dir.path(), &cases).unwrap_err().contains("2.json"));
    }
}
