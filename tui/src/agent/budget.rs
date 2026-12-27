//! Token budgets: what a token costs, the defaults, and how an audit's budget is shared between
//! its stages.
//!
//! Budgets count weighted tokens, which follow the price: input, cache writes and output count
//! one each and a cache read counts one tenth. An agent sends its whole conversation again on
//! every turn, mostly from the cache, so plain counts would end a stage after a few turns. The
//! totals shown to the user are plain counts.

use super::finding::LedgerSnapshot;

/// The orchestrator's budget when the user sets none. It only raises a notice there.
pub const DEFAULT_TOKEN_BUDGET: u64 = 256_000;

/// The budget of `audit` when the user sets none. It is large enough that turn limits end the
/// stages, and the budget only stops a run that has run away.
pub const AUDIT_TOKEN_BUDGET: u64 = 2_000_000;

/// The weighted size of what the ledger has recorded. `cache_read` does not overlap `input`,
/// which includes cache writes. Cache reads cost a tenth of input or less, depending on the model.
pub fn weighted_tokens(used: &LedgerSnapshot) -> u64 {
    used.input + used.output + used.cache_read / 10
}

/// The limits of one sub-agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_turns: u32,
    /// Weighted tokens after which no further turn starts. `None` means no limit of its own.
    pub max_tokens: Option<u64>,
}

impl Limits {
    pub fn turns(max_turns: u32) -> Self {
        Limits { max_turns, max_tokens: None }
    }
}

/// The share of a stage, relative to the others. Verifying and reporting get the most, since a
/// finding that is not checked or written down is lost.
fn weight(stage: &str) -> u64 {
    match stage {
        "refuter" | "reporter" => 3,
        "sink-hunter" | "taint-prover" | "bypass-hunter" => 2,
        _ => 1,
    }
}

/// The token budget, in weighted tokens, of a run with a fixed list of stages. Each stage has a share that no earlier
/// stage can use, and it also gets whatever the earlier stages left over.
#[derive(Debug, Clone)]
pub struct AuditBudget {
    total: u64,
    stages: Vec<String>,
}

impl AuditBudget {
    pub fn new(total: u64, stages: &[String]) -> Self {
        AuditBudget { total, stages: stages.to_vec() }
    }

    fn share(&self, stage: &str) -> u64 {
        let all: u64 = self.stages.iter().map(|s| weight(s)).sum();
        match all {
            0 => 0,
            _ => (u128::from(self.total) * u128::from(weight(stage)) / u128::from(all)) as u64,
        }
    }

    /// The tokens `stage` may use when the run has used `used` so far.
    ///
    /// A stage can go past its allowance by a turn or two. So that this never leaves the refuter
    /// or the reporter with nothing, each of them always gets at least a quarter of its share.
    pub fn allowance(&self, stage: &str, used: u64) -> Option<u64> {
        let left = self.total.saturating_sub(used);
        let Some(position) = self.stages.iter().position(|s| s == stage) else {
            return Some(left);
        };
        let reserved: u64 = self.stages[position + 1..].iter().map(|s| self.share(s)).sum();
        let floor = if weight(stage) == 3 { self.share(stage) / 4 } else { 0 };
        Some(left.saturating_sub(reserved).max(floor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stages() -> Vec<String> {
        ["recon", "sink-hunter", "taint-prover", "auth-boundary", "supply-chain", "reporter", "refuter"]
            .map(String::from)
            .to_vec()
    }

    #[test]
    fn every_later_stage_keeps_its_share() {
        let budget = AuditBudget::new(130_000, &stages());
        assert_eq!(budget.allowance("recon", 0), Some(10_000));
        // What recon left over goes to the next stage.
        assert_eq!(budget.allowance("sink-hunter", 4_000), Some(26_000));
        assert_eq!(budget.allowance("reporter", 70_000), Some(30_000));
        assert_eq!(budget.allowance("refuter", 100_000), Some(30_000));
    }

    #[test]
    fn refuter_and_reporter_can_run_after_an_overspent_run() {
        let budget = AuditBudget::new(130_000, &stages());
        assert_eq!(budget.allowance("supply-chain", 500_000), Some(0));
        assert_eq!(budget.allowance("reporter", 500_000), Some(7_500));
        assert_eq!(budget.allowance("refuter", 500_000), Some(7_500));
    }

    #[test]
    fn a_small_budget_still_reaches_the_reporter_and_the_refuter() {
        let budget = AuditBudget::new(100_000, &stages());
        let mut used = 0;
        for stage in stages() {
            let allowance = budget.allowance(&stage, used).unwrap();
            if weight(&stage) == 3 {
                assert!(allowance > 0, "{stage} has nothing left after {used}");
            }
            // A stage overshoots by one turn and then has its last one.
            used += allowance + 12_000;
        }
    }

    #[test]
    fn cache_reads_weigh_a_tenth() {
        let used = LedgerSnapshot { input: 2_000, output: 1_000, cache_read: 30_000, turns: 1 };
        assert_eq!(weighted_tokens(&used), 6_000);
    }

    #[test]
    fn a_stage_that_is_not_listed_gets_what_is_left() {
        let budget = AuditBudget::new(1_000, &stages());
        assert_eq!(budget.allowance("custom", 400), Some(600));
        assert_eq!(AuditBudget::new(1_000, &[]).allowance("recon", 0), Some(1_000));
    }
}
