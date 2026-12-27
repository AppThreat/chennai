//! `chennai-bench`: benchmark harness for measuring chennai analysis quality
//! and token cost against a curated ground-truth corpus.
//!
//! Usage:
//!   chennai-bench run    [--corpus DIR] [--chennai PATH] [--mode MODE] [--reps N] [--results-dir DIR]
//!   chennai-bench score  [--corpus DIR] [--results-dir DIR] [--output-dir DIR] [--expect FILE]
//!   chennai-bench facts  [--corpus DIR] [--case NAME] [--chennai PATH] [--engine PATH]
//!   chennai-bench replay DIR [--corpus DIR] [--output-dir DIR] [--json]

mod corpus;
#[path = "../../tui/src/agent/cwe.rs"]
mod cwe;
#[cfg(all(test, unix))]
#[path = "../../tui/tests/common/program.rs"]
mod test_program;
mod expect;
mod facts;
mod matching;
mod output;
mod real;
mod report;
mod results;
mod run;
mod scoring;

use clap::{Parser, Subcommand};
use corpus::CorpusCase;
use report::{Prices, Rollup};
use std::path::{Path, PathBuf};

/// Benchmark harness for chennai.
#[derive(Parser, Debug)]
#[command(name = "chennai-bench", about = "Benchmark harness for chennai analysis quality")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Run chennai against each corpus case and collect raw results.
    Run(run::RunArgs),
    /// Check what `trace_back` and `access_map` show about the labelled cases, without a model.
    Facts(facts::FactsArgs),
    /// Scan real projects at fixed commits and compare the findings with what the projects document.
    Real(real::RealArgs),
    /// Score collected results and write rollup.json and rollup.md.
    Score {
        /// Directory containing raw result JSON files.
        #[arg(long, default_value = "./results")]
        results_dir: PathBuf,
        /// Directory to write the rollup to (default: the results directory).
        #[arg(long)]
        output_dir: Option<PathBuf>,
        /// Corpus root directory.
        #[arg(long, default_value = "./corpus")]
        corpus: PathBuf,
        /// Expect results only for this case and its repaired copy. Repeatable.
        #[arg(long = "case", value_name = "NAME")]
        cases: Vec<String>,
        /// Fail when the results are worse than this file says.
        #[arg(long, value_name = "FILE")]
        expect: Option<PathBuf>,
        #[command(flatten)]
        prices: PriceArgs,
    },
    /// Score recorded results and print the rollup, without running chennai.
    Replay {
        /// Directory containing raw result JSON files.
        dir: PathBuf,
        /// Corpus root directory.
        #[arg(long, default_value = "./corpus")]
        corpus: PathBuf,
        /// Expect results only for this case and its repaired copy. Repeatable.
        #[arg(long = "case", value_name = "NAME")]
        cases: Vec<String>,
        /// Also write rollup.json and rollup.md here.
        #[arg(long)]
        output_dir: Option<PathBuf>,
        /// Print the JSON rollup instead of the Markdown one.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        prices: PriceArgs,
    },
}

/// Prices per million tokens. Cost is reported only when all three are given.
#[derive(clap::Args, Debug)]
struct PriceArgs {
    /// Price of a million input tokens.
    #[arg(long, value_parser = price, requires_all = ["price_output", "price_cache_read"])]
    price_input: Option<f64>,
    /// Price of a million output tokens.
    #[arg(long, value_parser = price, requires = "price_input")]
    price_output: Option<f64>,
    /// Price of a million cache-read tokens.
    #[arg(long, value_parser = price, requires = "price_input")]
    price_cache_read: Option<f64>,
}

impl PriceArgs {
    fn prices(&self) -> Option<Prices> {
        Some(Prices {
            input: self.price_input?,
            output: self.price_output?,
            cache_read: self.price_cache_read?,
        })
    }
}

fn price(text: &str) -> Result<f64, String> {
    text.parse()
        .ok()
        .filter(|p: &f64| p.is_finite() && *p >= 0.0)
        .ok_or_else(|| "a price is a number of zero or more".to_string())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().command {
        Command::Run(args) => run::run(&args),
        Command::Real(args) => real::run(&args),
        Command::Facts(args) => facts::run(&args),
        Command::Score {
            results_dir,
            output_dir,
            corpus,
            cases,
            expect,
            prices,
        } => {
            let expected = expect.as_deref().map(expect::Expected::read).transpose()?;
            let rollup = rollup(&results_dir, &corpus, &cases, prices.prices())?;
            write(&rollup, output_dir.as_deref().unwrap_or(&results_dir))?;
            print!("{}", rollup.to_markdown());
            let Some(expected) = expected else { return Ok(()) };
            let difference = expected.compare(&rollup);
            for line in &difference.better {
                eprintln!("Better than expected, so the file can be updated: {line}.");
            }
            for line in &difference.worse {
                eprintln!("Worse than expected: {line}.");
            }
            if difference.worse.is_empty() {
                Ok(())
            } else {
                Err("the results are worse than expected".into())
            }
        }
        Command::Replay {
            dir,
            corpus,
            cases,
            output_dir,
            json,
            prices,
        } => {
            let rollup = rollup(&dir, &corpus, &cases, prices.prices())?;
            if let Some(out) = output_dir {
                write(&rollup, &out)?;
            }
            if json {
                print!("{}", rollup.to_json()?);
            } else {
                print!("{}", rollup.to_markdown());
            }
            Ok(())
        }
    }
}

fn rollup(
    results: &Path,
    corpus: &Path,
    cases: &[String],
    prices: Option<Prices>,
) -> Result<Rollup, String> {
    let cases = CorpusCase::select(corpus, cases)?;
    let runs = results::load(results, &cases)?;
    Ok(Rollup::new(&runs, &cases, prices))
}

fn write(rollup: &Rollup, dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("rollup.json"), rollup.to_json()?)?;
    std::fs::write(dir.join("rollup.md"), rollup.to_markdown())?;
    eprintln!("Wrote rollup.json and rollup.md to {}", dir.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Cli, Command, rollup};
    use clap::Parser;
    use std::path::{Path, PathBuf};

    /// The cases that the recorded outputs are about.
    const REPLAYED: [&str; 5] =
        ["clean-rust", "cmdi-node", "path-traversal-go", "sqli-java", "xss-python"];

    #[test]
    fn replay_fixtures_give_the_expected_rollup() {
        let bench = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixtures = bench.join("fixtures/replay");
        let cases = REPLAYED.map(String::from);
        let rollup = rollup(&fixtures.join("results"), &bench.join("corpus"), &cases, None).unwrap();
        let expected = |name| std::fs::read_to_string(fixtures.join("expected").join(name)).unwrap();
        assert_eq!(rollup.to_json().unwrap(), expected("rollup.json"));
        assert_eq!(rollup.to_markdown(), expected("rollup.md"));
    }

    #[test]
    fn run_defaults() {
        match Cli::parse_from(["chennai-bench", "run"]).command {
            Command::Run(args) => {
                assert_eq!(args.corpus, PathBuf::from("./corpus"));
                assert_eq!(args.mode, ["audit"]);
                assert_eq!(args.reps, 1);
            }
            _ => panic!("expected run"),
        }
    }

    #[test]
    fn prices_come_as_a_set() {
        let parse = |extra: &[&str]| {
            Cli::try_parse_from(["chennai-bench", "replay", "dir"].iter().chain(extra))
        };
        assert!(parse(&[]).is_ok());
        assert!(parse(&["--price-input", "3"]).is_err());
        assert!(parse(&["--price-output", "3"]).is_err());
        assert!(parse(&["--price-input=-1", "--price-output", "1", "--price-cache-read", "1"]).is_err());
        match parse(&["--price-input", "3", "--price-output", "15", "--price-cache-read", "0.3"])
            .unwrap()
            .command
        {
            Command::Replay { prices, .. } => assert_eq!(prices.prices().unwrap().output, 15.0),
            _ => panic!("expected replay"),
        }
    }
}
