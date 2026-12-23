//! `run`: chennai on every corpus case, one result file per case, mode and repetition.

use crate::corpus::CorpusCase;
use crate::results::RawRun;
use clap::Args;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

#[derive(Args, Debug)]
pub struct RunArgs {
    /// Corpus root directory.
    #[arg(long, default_value = "./corpus")]
    pub corpus: PathBuf,
    /// Path to chennai binary (default: chennai on PATH).
    #[arg(long, default_value = "chennai")]
    chennai: PathBuf,
    /// Mode(s) to benchmark. Repeatable.
    #[arg(long, value_parser = ["audit", "orchestrate", "single"], default_values = ["audit"])]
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
    let cases = CorpusCase::discover_all(&args.corpus)?;
    eprintln!("Found {} corpus cases.", cases.len());
    std::fs::create_dir_all(&args.results_dir)?;

    for case in &cases {
        eprintln!("\n=== Case: {} ({}) ===", case.name, case.lang);
        // chennai resolves or generates the atom from this path in every mode.
        let source = args.corpus.join(&case.name);
        let build = build(case, &source);

        // Every mode gets the same objective. `single` and `orchestrate` need one to run headless.
        let objective = case
            .objective
            .as_deref()
            .unwrap_or("Perform a full security audit of this codebase.");

        for mode in &args.mode {
            for rep in 1..=args.reps {
                eprintln!("[run] {} x {mode} x rep {rep}", case.name);
                let start = Instant::now();
                let result = build.clone().and_then(|()| {
                    // Reports go into a directory of their own so that runs do not clobber.
                    let reports = args
                        .results_dir
                        .join("reports")
                        .join(&case.name)
                        .join(format!("{mode}_rep{rep}"));
                    std::fs::create_dir_all(&reports).map_err(|e| e.to_string())?;
                    invoke(args.command(mode, &source, objective).arg("--reports-dir").arg(reports))
                });
                let (chennai_output, error) = match result {
                    Ok(json) => (Some(json), None),
                    Err(error) => (None, Some(error)),
                };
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

/// Run the case's build step, if it has one.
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

/// The JSON that chennai printed, or why there is none.
fn invoke(command: &mut Command) -> Result<serde_json::Value, String> {
    let output = command
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!("exit code {}", output.status.code().unwrap_or(-1)));
    }
    serde_json::from_slice(&output.stdout).map_err(|e| format!("stdout is not JSON: {e}"))
}

impl RunArgs {
    fn command(&self, mode: &str, source: &Path, objective: &str) -> Command {
        let mut command = Command::new(&self.chennai);
        match mode {
            // Deterministic fixed pipeline.
            "audit" => command
                .arg("audit")
                .arg(source)
                .args(["--json", "--objective", objective]),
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
