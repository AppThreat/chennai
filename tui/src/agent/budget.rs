//! How the token budget of an audit is shared between its stages.

/// The limits of one sub-agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_turns: u32,
    /// Tokens after which no further turn starts. `None` means no limit of its own.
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
        "sink-hunter" | "taint-prover" => 2,
        _ => 1,
    }
}

/// The token budget of a run with a fixed list of stages. Each stage has a share that no earlier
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
    fn a_stage_that_is_not_listed_gets_what_is_left() {
        let budget = AuditBudget::new(1_000, &stages());
        assert_eq!(budget.allowance("custom", 400), Some(600));
        assert_eq!(AuditBudget::new(1_000, &[]).allowance("recon", 0), Some(1_000));
    }
}
