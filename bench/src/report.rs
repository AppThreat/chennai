//! Rollups: the scores of a set of runs, summed per mode, as JSON and Markdown.
//!
//! A rate without a denominator is `null` in JSON and `n/a` in Markdown. Nothing here depends on
//! the clock, so the same results always give the same bytes.

use crate::corpus::{CorpusCase, Severity};
use crate::output::{ProofState, Tokens};
use crate::results::{Outcome, Run};
use crate::scoring::{ratio, score, CaseScore, Tally};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// Prices per million tokens, as given on the command line.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Prices {
    pub input: f64,
    pub output: f64,
    pub cache_read: f64,
}

impl Prices {
    fn cost(&self, tokens: Tokens) -> f64 {
        (tokens.input as f64 * self.input
            + tokens.output as f64 * self.output
            + tokens.cache_read as f64 * self.cache_read)
            / 1_000_000.0
    }
}

#[derive(Debug, Serialize)]
pub struct Rollup {
    pub prices: Option<Prices>,
    pub modes: Vec<ModeStats>,
}

#[derive(Debug, Serialize)]
pub struct ModeStats {
    pub mode: String,
    pub chennai_versions: BTreeSet<String>,
    pub runs: RunCounts,
    pub totals: Totals,
    pub precision_by_severity: Vec<Band>,
    pub severity_agreement: Agreement,
    pub hidden_by_state: BTreeMap<&'static str, usize>,
    /// Absent when a scored run has no token counts.
    pub tokens: Option<Tokens>,
    pub confirmed: usize,
    pub tokens_per_confirmed: Option<f64>,
    pub cost: Option<f64>,
    pub cost_per_confirmed: Option<f64>,
    pub mean_wall_secs: Option<f64>,
    pub mean_turns: Option<f64>,
    pub spread: Spreads,
    pub reps: Vec<Rep>,
    pub ground_truth: Vec<Entry>,
    pub run_details: Vec<RunDetail>,
}

#[derive(Debug, Default, Serialize)]
pub struct RunCounts {
    pub expected: usize,
    pub scored: usize,
    pub failed: usize,
    pub missing: usize,
}

#[derive(Debug, Serialize)]
pub struct Totals {
    pub tp: usize,
    pub fp: usize,
    pub regression_fp: usize,
    pub duplicates: usize,
    pub ground_truth: usize,
    /// Ground-truth entries found; one true positive may cover several.
    pub found: usize,
    pub precision: Option<f64>,
    pub recall: Option<f64>,
    pub proven_bypass: usize,
    pub proven_access: usize,
    pub false_claims: usize,
}

impl Totals {
    fn new(tally: &Tally) -> Self {
        let counts = tally.counts();
        Totals {
            tp: counts.tp,
            fp: counts.fp,
            regression_fp: counts.regression_fp,
            duplicates: tally.duplicates,
            ground_truth: tally.ground_truth,
            found: tally.found,
            precision: tally.precision(),
            recall: tally.recall(),
            proven_bypass: tally.proven_bypass,
            proven_access: tally.proven_access,
            false_claims: tally.false_claims,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Band {
    pub severity: Severity,
    pub tp: usize,
    pub fp: usize,
    pub regression_fp: usize,
    pub precision: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct Agreement {
    pub matched: usize,
    pub equal: usize,
    pub over: usize,
    pub under: usize,
    pub share: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct Spreads {
    pub precision: Option<Spread>,
    pub recall: Option<Spread>,
}

/// Over the repetitions that have the rate.
#[derive(Debug, Serialize, PartialEq)]
pub struct Spread {
    pub mean: f64,
    pub min: f64,
    pub max: f64,
}

impl Spread {
    fn of(values: impl Iterator<Item = Option<f64>>) -> Option<Spread> {
        let values: Vec<f64> = values.flatten().collect();
        (!values.is_empty()).then(|| Spread {
            mean: values.iter().sum::<f64>() / values.len() as f64,
            min: values.iter().copied().fold(f64::INFINITY, f64::min),
            max: values.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        })
    }
}

/// One repetition over all cases.
#[derive(Debug, Serialize)]
pub struct Rep {
    pub rep: usize,
    pub scored: usize,
    pub expected: usize,
    pub precision: Option<f64>,
    pub recall: Option<f64>,
}

/// How often a ground-truth entry was found in the scored runs of its case.
#[derive(Debug, Serialize, PartialEq)]
pub struct Entry {
    pub case: String,
    pub id: String,
    pub found: usize,
    pub runs: usize,
}

#[derive(Debug, Serialize)]
pub struct RunDetail {
    pub case: String,
    pub rep: usize,
    pub status: &'static str,
    pub error: Option<String>,
    /// Absent for a run that was not scored.
    pub score: Option<Totals>,
}

impl Rollup {
    /// `runs` come from [`crate::results::load`] with the same cases.
    pub fn new(runs: &[Run], cases: &[CorpusCase], prices: Option<Prices>) -> Self {
        let mut modes: BTreeMap<&str, Vec<&Run>> = BTreeMap::new();
        for run in runs {
            modes.entry(&run.mode).or_default().push(run);
        }
        let modes = modes
            .into_iter()
            .map(|(mode, runs)| ModeStats::new(mode, &runs, cases, prices))
            .collect();
        Rollup { prices, modes }
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self).map(|json| json + "\n")
    }

    pub fn to_markdown(&self) -> String {
        let mut md = String::from("# Benchmark Rollup\n\n");
        if let Some(p) = self.prices {
            let _ = writeln!(
                md,
                "Prices per million tokens: input {}, output {}, cache read {}.\n",
                p.input, p.output, p.cache_read
            );
        }
        md.push_str(
            "| Mode | Runs scored | Failed | Missing | TP | FP | Regression FP | Duplicates | Found | \
             Precision | Recall | Proven bypass | Proven access | False claims | Tokens/Confirmed | Cost/Confirmed | Wall (s) | Turns |\n\
             |---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n",
        );
        for m in &self.modes {
            let t = &m.totals;
            let _ = writeln!(
                md,
                "| {} | {}/{} | {} | {} | {} | {} | {} | {} | {}/{} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                m.mode,
                m.runs.scored,
                m.runs.expected,
                m.runs.failed,
                m.runs.missing,
                t.tp,
                t.fp,
                t.regression_fp,
                t.duplicates,
                t.found,
                t.ground_truth,
                percent(t.precision),
                percent(t.recall),
                t.proven_bypass,
                t.proven_access,
                t.false_claims,
                number(m.tokens_per_confirmed, 0),
                number(m.cost_per_confirmed, 4),
                number(m.mean_wall_secs, 1),
                number(m.mean_turns, 1),
            );
        }
        for m in &self.modes {
            m.write_markdown(&mut md);
        }
        md
    }
}

fn percent(rate: Option<f64>) -> String {
    rate.map_or("n/a".to_string(), |r| format!("{:.1}%", r * 100.0))
}

fn number(value: Option<f64>, decimals: usize) -> String {
    value.map_or("n/a".to_string(), |v| format!("{v:.decimals$}"))
}

impl ModeStats {
    fn new(mode: &str, runs: &[&Run], cases: &[CorpusCase], prices: Option<Prices>) -> Self {
        let case_named = |name: &str| cases.iter().find(|c| c.name == name);
        let mut counts = RunCounts {
            expected: runs.len(),
            ..RunCounts::default()
        };
        let mut tally = Tally::default();
        let mut reps: BTreeMap<usize, (Tally, usize, usize)> = BTreeMap::new();
        let mut entries: BTreeMap<(&str, &str), (usize, usize)> = cases
            .iter()
            .flat_map(|c| {
                c.ground_truth
                    .iter()
                    .map(move |gt| ((c.name.as_str(), gt.id.as_str()), (0, 0)))
            })
            .collect();
        let mut versions = BTreeSet::new();
        let mut tokens = Some(Tokens::default());
        let mut turns = Some(0);
        let mut wall = 0.0;
        let mut details = Vec::new();

        for run in runs {
            let rep = reps.entry(run.rep).or_default();
            rep.2 += 1;
            let (status, error, scored) = match &run.outcome {
                Outcome::Failed(error) => {
                    counts.failed += 1;
                    ("failed", Some(error.clone()), None)
                }
                Outcome::Missing => {
                    counts.missing += 1;
                    ("missing", None, None)
                }
                Outcome::Completed { output, wall_secs } => {
                    let case = case_named(&run.case).expect("loaded against this corpus");
                    let original = case.fixed_of.as_deref().and_then(case_named);
                    let CaseScore { tally: scored, found } =
                        score(case, original, &output.findings);
                    counts.scored += 1;
                    rep.1 += 1;
                    rep.0.add(&scored);
                    tally.add(&scored);
                    for ((name, id), (hits, total)) in &mut entries {
                        if *name == case.name {
                            *total += 1;
                            *hits += usize::from(found.iter().any(|f| f == id));
                        }
                    }
                    versions.extend(output.version.clone());
                    tokens = tokens.zip(output.tokens).map(|(a, b)| Tokens {
                        input: a.input + b.input,
                        output: a.output + b.output,
                        cache_read: a.cache_read + b.cache_read,
                    });
                    turns = turns.zip(output.turns).map(|(a, b)| a + b);
                    wall += wall_secs;
                    ("scored", None, Some(Totals::new(&scored)))
                }
            };
            details.push(RunDetail {
                case: run.case.clone(),
                rep: run.rep,
                status,
                error,
                score: scored,
            });
        }

        // Nothing was measured when no run was scored.
        let tokens = tokens.filter(|_| counts.scored > 0);
        let per_confirmed = |total: f64| (tally.confirmed > 0).then_some(total / tally.confirmed as f64);
        let cost = prices.zip(tokens).map(|(p, t)| p.cost(t));
        let per_run = |total: f64| (counts.scored > 0).then_some(total / counts.scored as f64);
        let reps: Vec<Rep> = reps
            .into_iter()
            .map(|(rep, (tally, scored, expected))| Rep {
                rep,
                scored,
                expected,
                precision: tally.precision(),
                recall: tally.recall(),
            })
            .collect();
        let bands = Severity::ALL
            .into_iter()
            .map(|severity| {
                let c = tally.bands.get(&severity).copied().unwrap_or_default();
                Band {
                    severity,
                    tp: c.tp,
                    fp: c.fp,
                    regression_fp: c.regression_fp,
                    precision: c.precision(),
                }
            })
            .collect();
        let matched = tally.counts().tp;

        ModeStats {
            mode: mode.to_string(),
            chennai_versions: versions,
            totals: Totals::new(&tally),
            precision_by_severity: bands,
            severity_agreement: Agreement {
                matched,
                equal: tally.severity_equal,
                over: tally.severity_over,
                under: tally.severity_under,
                share: ratio(tally.severity_equal, matched),
            },
            hidden_by_state: ProofState::ALL
                .into_iter()
                .map(|s| (s.name(), tally.hidden.get(&s).copied().unwrap_or(0)))
                .collect(),
            tokens,
            confirmed: tally.confirmed,
            tokens_per_confirmed: tokens.and_then(|t| {
                per_confirmed((t.input + t.output + t.cache_read) as f64)
            }),
            cost,
            cost_per_confirmed: cost.and_then(per_confirmed),
            mean_wall_secs: per_run(wall),
            mean_turns: turns.and_then(|t| per_run(t as f64)),
            spread: Spreads {
                precision: Spread::of(reps.iter().map(|r| r.precision)),
                recall: Spread::of(reps.iter().map(|r| r.recall)),
            },
            reps,
            ground_truth: entries
                .into_iter()
                .map(|((case, id), (found, runs))| Entry {
                    case: case.to_string(),
                    id: id.to_string(),
                    found,
                    runs,
                })
                .collect(),
            runs: counts,
            run_details: details,
        }
    }

    fn write_markdown(&self, md: &mut String) {
        let _ = writeln!(md, "\n## {}\n", self.mode);
        let versions: Vec<&str> = self.chennai_versions.iter().map(String::as_str).collect();
        if !versions.is_empty() {
            let _ = writeln!(md, "chennai version: {}\n", versions.join(", "));
        }

        md.push_str("| Severity | TP | FP | Regression FP | Precision |\n|---|---|---|---|---|\n");
        for b in &self.precision_by_severity {
            let _ = writeln!(
                md,
                "| {:?} | {} | {} | {} | {} |",
                b.severity,
                b.tp,
                b.fp,
                b.regression_fp,
                percent(b.precision)
            );
        }
        let t = &self.totals;
        let _ = writeln!(
            md,
            "\nReproduced: {} by a bypass of a check, {} by a test of access. Claims of either kind \
             on repaired cases: {}.",
            t.proven_bypass, t.proven_access, t.false_claims
        );
        let a = &self.severity_agreement;
        let _ = writeln!(
            md,
            "\nSeverity agreement: {} ({} of {} matched; {} over, {} under).",
            percent(a.share),
            a.equal,
            a.matched,
            a.over,
            a.under
        );
        let hidden: Vec<String> = ProofState::ALL
            .iter()
            .map(|s| format!("{} {}", s.name(), self.hidden_by_state[s.name()]))
            .collect();
        let _ = writeln!(md, "Not asserted, by proof state: {}.", hidden.join(", "));
        let tokens = self.tokens.map_or("n/a".to_string(), |t| {
            format!(
                "{} input, {} output, {} cache read",
                t.input, t.output, t.cache_read
            )
        });
        let _ = writeln!(
            md,
            "Tokens: {tokens}. Confirmed findings: {}. Cost: {}.",
            self.confirmed,
            number(self.cost, 4)
        );
        for (name, spread) in [
            ("Precision", &self.spread.precision),
            ("Recall", &self.spread.recall),
        ] {
            let _ = match spread {
                Some(s) => writeln!(
                    md,
                    "{name} over repetitions: mean {}, min {}, max {}.",
                    percent(Some(s.mean)),
                    percent(Some(s.min)),
                    percent(Some(s.max))
                ),
                None => writeln!(md, "{name} over repetitions: n/a."),
            };
        }

        md.push_str("\n| Rep | Runs scored | Precision | Recall |\n|---|---|---|---|\n");
        for r in &self.reps {
            let _ = writeln!(
                md,
                "| {} | {}/{} | {} | {} |",
                r.rep,
                r.scored,
                r.expected,
                percent(r.precision),
                percent(r.recall)
            );
        }

        md.push_str("\n| Ground truth | Found |\n|---|---|\n");
        for e in &self.ground_truth {
            let _ = writeln!(md, "| {} {} | {} of {} |", e.case, e.id, e.found, e.runs);
        }

        md.push_str(
            "\n| Case | Rep | Status | TP | FP | Regression FP | Duplicates | Precision | Recall |\n\
             |---|---|---|---|---|---|---|---|---|\n",
        );
        for d in &self.run_details {
            let status = match &d.error {
                Some(error) => format!("{}: {}", d.status, error.replace(['|', '\n'], " ")),
                None => d.status.to_string(),
            };
            let cells = d.score.as_ref().map_or(" - | - | - | - | - | - ".to_string(), |s| {
                format!(
                    " {} | {} | {} | {} | {} | {} ",
                    s.tp,
                    s.fp,
                    s.regression_fp,
                    s.duplicates,
                    percent(s.precision),
                    percent(s.recall)
                )
            });
            let _ = writeln!(md, "| {} | {} | {status} |{cells}|", d.case, d.rep);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::{Finding, Output};
    use crate::scoring::tests::{case, finding, gt};

    fn cases() -> Vec<CorpusCase> {
        vec![case("a", vec![gt("GT-001", "CWE-89", Severity::High, 50)])]
    }

    fn completed(rep: usize, findings: Vec<Finding>, tokens: Option<Tokens>) -> Run {
        Run {
            mode: "audit".into(),
            case: "a".into(),
            rep,
            outcome: Outcome::Completed {
                output: Output {
                    version: Some("2.0.0".into()),
                    findings,
                    tokens,
                    turns: Some(4),
                },
                wall_secs: 2.0 * rep as f64,
            },
        }
    }

    fn other(rep: usize, outcome: Outcome) -> Run {
        Run { mode: "audit".into(), case: "a".into(), rep, outcome }
    }

    const TOKENS: Tokens = Tokens { input: 1000, output: 200, cache_read: 4000 };

    fn hit() -> Finding {
        finding("CWE-89", Severity::High, 50)
    }

    fn miss() -> Finding {
        finding("CWE-79", Severity::Low, 9)
    }

    #[test]
    fn spread_over_repetitions() {
        let runs = [
            completed(1, vec![hit()], Some(TOKENS)),
            completed(2, vec![hit(), miss()], Some(TOKENS)),
            completed(3, vec![miss()], Some(TOKENS)),
            completed(4, vec![], Some(TOKENS)),
        ];
        let rollup = Rollup::new(&runs, &cases(), None);
        let m = &rollup.modes[0];
        // Precision is 1, 0.5, 0 and, without judged findings, absent.
        assert_eq!(m.spread.precision, Some(Spread { mean: 0.5, min: 0.0, max: 1.0 }));
        // Recall is 1, 1, 0 and 0.
        assert_eq!(m.spread.recall, Some(Spread { mean: 0.5, min: 0.0, max: 1.0 }));
        assert_eq!(
            m.ground_truth,
            [Entry { case: "a".into(), id: "GT-001".into(), found: 2, runs: 4 }]
        );
        assert_eq!(m.totals.precision, Some(0.5));
        assert_eq!(m.totals.recall, Some(0.5));
        assert_eq!(m.severity_agreement.share, Some(1.0));
        assert_eq!(m.mean_wall_secs, Some(5.0));
        assert_eq!(m.mean_turns, Some(4.0));
    }

    #[test]
    fn tokens_and_cost_per_confirmed_finding() {
        let runs = [
            completed(1, vec![hit()], Some(TOKENS)),
            completed(2, vec![hit(), miss()], Some(TOKENS)),
        ];
        let prices = Prices { input: 3.0, output: 15.0, cache_read: 0.5 };
        let rollup = Rollup::new(&runs, &cases(), Some(prices));
        let m = &rollup.modes[0];
        assert_eq!(m.tokens, Some(Tokens { input: 2000, output: 400, cache_read: 8000 }));
        assert_eq!(m.confirmed, 3);
        assert_eq!(m.tokens_per_confirmed, Some(10_400.0 / 3.0));
        // 2000 * 3 + 400 * 15 + 8000 * 0.5 = 16000 millionths.
        assert_eq!(m.cost, Some(0.016));
        assert_eq!(m.cost_per_confirmed, Some(0.016 / 3.0));

        let unpriced = Rollup::new(&runs, &cases(), None);
        assert_eq!(unpriced.modes[0].cost, None);
        assert_eq!(unpriced.modes[0].cost_per_confirmed, None);
    }

    #[test]
    fn tokens_are_absent_when_a_run_has_none() {
        let runs = [
            completed(1, vec![hit()], Some(TOKENS)),
            completed(2, vec![hit()], None),
        ];
        let prices = Prices { input: 1.0, output: 1.0, cache_read: 1.0 };
        let m = &Rollup::new(&runs, &cases(), Some(prices)).modes[0];
        assert_eq!(m.tokens, None);
        assert_eq!(m.tokens_per_confirmed, None);
        assert_eq!(m.cost, None);
    }

    #[test]
    fn without_a_scored_run_every_rate_is_absent() {
        let runs = [
            other(1, Outcome::Failed("exit code 2".into())),
            other(2, Outcome::Missing),
        ];
        let rollup = Rollup::new(&runs, &cases(), None);
        let m = &rollup.modes[0];
        assert_eq!((m.runs.expected, m.runs.scored, m.runs.failed, m.runs.missing), (2, 0, 1, 1));
        assert_eq!(m.totals.precision, None);
        assert_eq!(m.totals.recall, None);
        assert_eq!(m.severity_agreement.share, None);
        assert_eq!(m.tokens, None);
        assert_eq!(m.mean_wall_secs, None);
        assert_eq!(m.spread.recall, None);
        assert_eq!(m.ground_truth[0].runs, 0);
        let json: serde_json::Value = serde_json::from_str(&rollup.to_json().unwrap()).unwrap();
        assert!(json["modes"][0]["totals"]["precision"].is_null());
        let md = rollup.to_markdown();
        assert!(md.contains("| audit | 0/2 | 1 | 1 | 0 | 0 | 0 | 0 | 0/0 | n/a | n/a | 0 | 0 | 0 |"), "{md}");
        assert!(md.contains("failed: exit code 2"), "{md}");
        assert!(md.contains("| a | 2 | missing |"), "{md}");
    }
}
