//! `run`: chennai on every corpus case, one result file per case, mode and repetition.
//!
//! chennai must not learn the answers. Each run gets a fresh temporary directory with a neutral
//! name that holds a copy of the case's `src/` and nothing else, and it is removed afterwards.
//! Neither the arguments nor the working directory name the case.

use crate::corpus::CorpusCase;
use crate::output;
use crate::results::RawRun;
use clap::Args;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

const MODES: [&str; 5] = ["scan", "audit", "audit-no-refute", "orchestrate", "single"];

#[derive(Args, Debug)]
pub struct RunArgs {
    /// Corpus root directory.
    #[arg(long, default_value = "./corpus")]
    pub corpus: PathBuf,
    /// Run only this case and its repaired copy. Repeatable.
    #[arg(long = "case", value_name = "NAME")]
    cases: Vec<String>,
    /// Path to chennai binary (default: chennai on PATH).
    #[arg(long, default_value = "chennai")]
    chennai: PathBuf,
    /// Mode(s) to benchmark. Repeatable.
    #[arg(long, value_parser = MODES, default_values = ["audit"])]
    pub mode: Vec<String>,
    /// Number of repetitions per case and mode.
    #[arg(long, default_value_t = 1)]
    pub reps: usize,
    /// Directory to write raw results to.
    #[arg(long, default_value = "./results")]
    results_dir: PathBuf,
    /// Global turn budget override.
    #[arg(long)]
    turn_budget: Option<u64>,
    /// Global token budget override.
    #[arg(long)]
    token_budget: Option<u64>,
    /// LLM provider.
    #[arg(long)]
    provider: Option<String>,
    /// LLM model.
    #[arg(long)]
    model: Option<String>,
    /// API key (or set CHENNAI_API_KEY env).
    #[arg(long)]
    api_key: Option<String>,
    /// Base URL for the LLM API.
    #[arg(long)]
    base_url: Option<String>,
    /// Output effort level.
    #[arg(long)]
    effort: Option<String>,
    /// Omit thinking blocks.
    #[arg(long)]
    no_thinking: bool,
}

pub fn run(args: &RunArgs) -> Result<(), Box<dyn std::error::Error>> {
    let cases = CorpusCase::select(&args.corpus, &args.cases)?;
    eprintln!("Running {} corpus cases.", cases.len());
    std::fs::create_dir_all(&args.results_dir)?;

    // A relative path to the binary would be resolved against the run's working directory.
    let chennai = match args.chennai.components().count() {
        1 => args.chennai.clone(),
        _ => std::path::absolute(&args.chennai)?,
    };

    for case in &cases {
        eprintln!("\n=== Case: {} ({}) ===", case.name, case.lang);
        // Every mode gets the same objective. `single` and `orchestrate` need one to run headless.
        let objective = case
            .objective
            .as_deref()
            .unwrap_or("Perform a full security audit of this codebase.");

        for mode in &args.mode {
            for rep in 1..=args.reps {
                eprintln!("[run] {} x {mode} x rep {rep}", case.name);
                let reports = args
                    .results_dir
                    .join("reports")
                    .join(&case.name)
                    .join(format!("{mode}_rep{rep}"));
                let start = Instant::now();
                let (chennai_output, error) =
                    isolated(args, &chennai, case, mode, objective, &reports);
                if let Some(error) = &error {
                    eprintln!("[run] failed: {error}");
                }
                let raw = RawRun {
                    case: case.name.clone(),
                    mode: mode.clone(),
                    rep,
                    chennai_output,
                    wall_secs: start.elapsed().as_secs_f64(),
                    error,
                };
                let path = args
                    .results_dir
                    .join(format!("{}_{mode}_rep{rep}.json", case.name));
                std::fs::write(path, serde_json::to_string_pretty(&raw)?)?;
            }
        }
    }

    eprintln!("\nAll runs complete. Results in {}", args.results_dir.display());
    Ok(())
}

/// One run in a temporary directory: the JSON chennai printed, if any, and why the run failed, if
/// it did. The reports chennai wrote are copied to `reports`.
fn isolated(
    args: &RunArgs,
    chennai: &Path,
    case: &CorpusCase,
    mode: &str,
    objective: &str,
    reports: &Path,
) -> (Option<serde_json::Value>, Option<String>) {
    let failed = |error: String| (None, Some(error));
    // Dropping the handle removes the directory, however the run ends.
    let scratch = match tempfile::Builder::new().prefix("job-").tempdir() {
        Ok(dir) => dir,
        Err(e) => return failed(format!("temporary directory: {e}")),
    };
    let project = scratch.path().join("project");
    let written = scratch.path().join("reports");
    let sources = args.corpus.join(&case.name).join("src");
    let prepared = copy_tree(&sources, &project.join("src"))
        .and_then(|()| std::fs::create_dir(&written).map_err(|e| e.to_string()))
        .and_then(|()| build(case, &project));
    if let Err(error) = prepared {
        return failed(error);
    }

    let mut command = args.command(chennai, mode, &project, objective);
    command
        .arg("--reports-dir")
        .arg(&written)
        .current_dir(&project)
        .env("PWD", &project)
        .env_remove("OLDPWD");
    let (json, mut error) = invoke(&mut command);
    if let Err(e) = copy_tree(&written, reports) {
        error.get_or_insert(format!("keeping the reports: {e}"));
    }
    (json, error)
}

/// Copy a directory of regular files, leaving out hidden entries, which hold the state of tools.
fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    let in_from = |e: std::io::Error| format!("copy {}: {e}", from.display());
    std::fs::create_dir_all(to).map_err(in_from)?;
    for entry in std::fs::read_dir(from).map_err(in_from)? {
        let entry = entry.map_err(in_from)?;
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let kind = entry.file_type().map_err(in_from)?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), target).map_err(in_from)?;
        } else {
            return Err(format!("{} is not a regular file", entry.path().display()));
        }
    }
    Ok(())
}

/// Run the case's build step, if it has one, in the copy of its sources.
fn build(case: &CorpusCase, source: &Path) -> Result<(), String> {
    let Some(build) = &case.build else {
        return Ok(());
    };
    eprintln!("[run] Running build: {build}");
    let status = Command::new("sh")
        .arg("-c")
        .arg(build)
        .current_dir(source)
        .status()
        .map_err(|e| format!("build step: {e}"))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("build step failed: {status}"))
}

/// The JSON that chennai printed, and why the run failed if it did. Output that cannot be scored
/// fails the run; it is kept for inspection.
fn invoke(command: &mut Command) -> (Option<serde_json::Value>, Option<String>) {
    let out = match command
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
    {
        Ok(out) => out,
        Err(e) => return (None, Some(e.to_string())),
    };
    if !out.status.success() {
        let code = out.status.code().unwrap_or(-1);
        return (None, Some(format!("exit code {code}")));
    }
    match serde_json::from_slice::<serde_json::Value>(&out.stdout) {
        Ok(json) => {
            let error = output::parse(&json).err();
            (Some(json), error)
        }
        Err(e) => (None, Some(format!("stdout is not JSON: {e}"))),
    }
}

impl RunArgs {
    /// The flags of `tui/src/main.rs`. `chennai.audit.v2` is the default `--json` schema.
    fn command(&self, chennai: &Path, mode: &str, source: &Path, objective: &str) -> Command {
        let mut command = Command::new(chennai);
        // Rules only, without a model, so none of the options below apply.
        if mode == "scan" {
            command.arg("scan").arg(source).arg("--json");
            return command;
        }
        match mode {
            // Deterministic fixed pipeline.
            "audit" => command
                .arg("audit")
                .arg(source)
                .args(["--json", "--objective", objective]),
            // The same without the second opinion, to show what that stage changes and costs.
            "audit-no-refute" => command
                .arg("audit")
                .arg(source)
                .args(["--no-refute", "--json", "--objective", objective]),
            // LLM-driven coordinator.
            "orchestrate" => command
                .arg(source)
                .args(["--orchestrate", "--json", "--ask", objective]),
            // Flat single agent.
            _ => command.arg(source).args(["--json", "--ask", objective]),
        };
        for (flag, value) in [
            ("--turn-budget", self.turn_budget.map(|v| v.to_string())),
            ("--token-budget", self.token_budget.map(|v| v.to_string())),
            ("--provider", self.provider.clone()),
            ("--model", self.model.clone()),
            ("--api-key", self.api_key.clone()),
            ("--base-url", self.base_url.clone()),
            ("--effort", self.effort.clone()),
        ] {
            if let Some(value) = value {
                command.arg(flag).arg(value);
            }
        }
        if self.no_thinking {
            command.arg("--no-thinking");
        }
        command
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use clap::Parser;
    use std::os::unix::fs::PermissionsExt;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        run: RunArgs,
    }

    struct Fake {
        dir: tempfile::TempDir,
    }

    const OUTPUT: &str = r#"{"schema":"chennai.audit.v2","tool":{"version":"fake"},"findings":[]}"#;

    impl Fake {
        /// A stand-in for chennai that logs what it was given, leaves a report and then runs
        /// `ending`.
        fn new(ending: &str) -> Fake {
            let dir = tempfile::tempdir().unwrap();
            let log = dir.path().join("log");
            let script = format!(
                r#"#!/bin/sh
if [ "$1" = audit ] || [ "$1" = scan ]; then project=$2; else project=$1; fi
{{
  echo call
  for a in "$@"; do echo "arg $a"; done
  echo "cwd $(pwd)"
  echo "project $project"
  (cd "$project" && find . -type f | sort | sed 's/^/file /')
}} >> '{}'
previous=
for a in "$@"; do
  [ "$previous" = --reports-dir ] && echo report > "$a/report.md"
  previous=$a
done
{ending}
"#,
                log.display()
            );
            let path = dir.path().join("chennai");
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            Fake { dir }
        }

        /// Run the corpus against it; return the calls it logged and the results it gave.
        fn run(&self, corpus: &Path, extra: &[&str]) -> (Vec<Vec<String>>, Vec<RawRun>) {
            let results = self.dir.path().join("results");
            let chennai = self.dir.path().join("chennai");
            let mut args = vec![
                "bench",
                "--corpus",
                corpus.to_str().unwrap(),
                "--chennai",
                chennai.to_str().unwrap(),
                "--results-dir",
                results.to_str().unwrap(),
            ];
            args.extend(extra);
            run(&Cli::parse_from(args).run).unwrap();
            let log = std::fs::read_to_string(self.dir.path().join("log")).unwrap();
            let calls = log
                .split("call\n")
                .skip(1)
                .map(|call| call.lines().map(String::from).collect())
                .collect();
            let mut paths: Vec<_> = std::fs::read_dir(&results)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.is_file())
                .collect();
            paths.sort();
            let mut raw: Vec<RawRun> = paths
                .iter()
                .map(|p| serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap())
                .collect();
            raw.sort_by(|a, b| a.case.cmp(&b.case));
            (calls, raw)
        }
    }

    fn corpus() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus")
    }

    /// The corpus without the build steps, which need the analyzers.
    fn corpus_without_builds() -> tempfile::TempDir {
        let copy = tempfile::tempdir().unwrap();
        copy_tree(&corpus(), copy.path()).unwrap();
        for case in std::fs::read_dir(copy.path()).unwrap() {
            let toml = case.unwrap().path().join("case.toml");
            let text = std::fs::read_to_string(&toml).unwrap();
            let kept: Vec<&str> = text.lines().filter(|l| !l.starts_with("build = ")).collect();
            std::fs::write(&toml, kept.join("\n")).unwrap();
        }
        copy
    }

    fn values<'a>(call: &'a [String], key: &str) -> Vec<&'a str> {
        call.iter().filter_map(|l| l.strip_prefix(key)).collect()
    }

    #[test]
    fn chennai_sees_only_the_sources_under_neutral_names() {
        let fake = Fake::new(&format!("echo '{OUTPUT}'"));
        let (calls, raw) = fake.run(corpus_without_builds().path(), &["--model", "m", "--turn-budget", "3"]);
        let cases = CorpusCase::discover_all(&corpus()).unwrap();
        assert_eq!(calls.len(), cases.len());

        for call in &calls {
            let project = values(call, "project ")[0];
            let reports = Path::new(project).with_file_name("reports");
            assert_eq!(
                values(call, "arg "),
                [
                    "audit",
                    project,
                    "--json",
                    "--objective",
                    "Perform a full security audit of this codebase.",
                    "--turn-budget",
                    "3",
                    "--model",
                    "m",
                    "--reports-dir",
                    reports.to_str().unwrap(),
                ]
            );
            assert!(project.ends_with("/project") && project.contains("/job-"), "{project}");
            assert!(values(call, "cwd ")[0].ends_with("/project"));
            let seen = values(call, "file ");
            assert!(!seen.is_empty());
            assert!(seen.iter().all(|f| f.starts_with("./src/")), "{seen:?}");
            for case in &cases {
                assert!(!call.iter().any(|l| l.contains(&case.name)), "{}", case.name);
            }
            assert!(!Path::new(project).parent().unwrap().exists(), "left behind: {project}");
        }

        assert_eq!(raw.len(), cases.len());
        for (result, case) in raw.iter().zip(&cases) {
            assert_eq!(result.case, case.name);
            assert_eq!(result.error, None);
            let report = fake
                .dir
                .path()
                .join("results/reports")
                .join(&case.name)
                .join("audit_rep1/report.md");
            assert!(report.is_file());
        }
    }

    /// A corpus of one case with a hidden directory among its sources.
    fn one_case() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        let case = root.path().join("alpha");
        std::fs::create_dir_all(case.join("src/.chen")).unwrap();
        std::fs::write(case.join("src/a.js"), "a\n").unwrap();
        std::fs::write(case.join("src/.chen/findings.json"), "[]").unwrap();
        std::fs::write(case.join("notes.md"), "answers").unwrap();
        std::fs::write(
            case.join("case.toml"),
            "name = \"alpha\"\nlang = \"js\"\nsource = \"v\"\ndescription = \"d\"\n",
        )
        .unwrap();
        root
    }

    #[test]
    fn the_other_modes_pass_the_path_first_and_hidden_files_stay_behind() {
        let fake = Fake::new(&format!("echo '{OUTPUT}'"));
        let (calls, _) = fake.run(
            one_case().path(),
            &["--mode", "orchestrate", "--mode", "single", "--mode", "audit-no-refute"],
        );
        let flags: Vec<Vec<&str>> = calls
            .iter()
            .map(|c| {
                values(c, "arg ")
                    .into_iter()
                    .filter(|a| a.starts_with("--"))
                    .collect()
            })
            .collect();
        assert_eq!(
            flags,
            [
                vec!["--orchestrate", "--json", "--ask", "--reports-dir"],
                vec!["--json", "--ask", "--reports-dir"],
                vec!["--no-refute", "--json", "--objective", "--reports-dir"],
            ]
        );
        for call in &calls[..2] {
            assert_eq!(values(call, "arg ")[0], values(call, "project ")[0]);
            assert_eq!(values(call, "file "), ["./src/a.js"]);
        }
    }

    #[test]
    fn a_scan_gets_no_options_for_a_model() {
        let fake = Fake::new(&format!("echo '{OUTPUT}'"));
        let (calls, _) = fake.run(one_case().path(), &["--mode", "scan", "--model", "m", "--api-key", "k"]);
        let args = values(&calls[0], "arg ");
        assert_eq!((args[0], args[2], args[3], args.len()), ("scan", "--json", "--reports-dir", 5));
    }

    #[test]
    fn failing_and_unreadable_runs_are_recorded_and_cleaned_up() {
        for (ending, expected, kept) in [
            ("echo partial; exit 3", "exit code 3", false),
            ("echo oops", "stdout is not JSON", false),
            (r#"echo '{"schema":"chennai.audit.v9"}'"#, "unknown schema", true),
            (r#"echo '{"schema":"chennai.audit.v2"}'"#, "malformed", true),
        ] {
            let fake = Fake::new(ending);
            let (calls, raw) = fake.run(one_case().path(), &[]);
            let error = raw[0].error.as_deref().unwrap();
            assert!(error.contains(expected), "{ending}: {error}");
            assert_eq!(raw[0].chennai_output.is_some(), kept, "{ending}");
            let project = values(&calls[0], "project ")[0];
            assert!(!Path::new(project).parent().unwrap().exists(), "left behind: {project}");
        }
    }

    #[test]
    fn a_failing_build_is_a_failed_run_and_chennai_is_not_called() {
        let corpus = one_case();
        let toml = corpus.path().join("alpha/case.toml");
        let text = std::fs::read_to_string(&toml).unwrap() + "build = \"exit 1\"\n";
        std::fs::write(toml, text).unwrap();
        let fake = Fake::new("");
        std::fs::write(fake.dir.path().join("log"), "").unwrap();
        let (calls, raw) = fake.run(corpus.path(), &[]);
        assert!(calls.is_empty());
        assert!(raw[0].error.as_deref().unwrap().starts_with("build step failed"));
    }
}
