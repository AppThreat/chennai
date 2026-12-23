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

/// The token budget of a run with a fixed list of stages.
#[derive(Debug, Clone)]
pub struct AuditBudget {
    total: u64,
}

impl AuditBudget {
    pub fn new(total: u64, _stages: &[String]) -> Self {
        AuditBudget { total }
    }

    /// The tokens `stage` may use when the run has used `used` so far.
    pub fn allowance(&self, _stage: &str, used: u64) -> Option<u64> {
        Some(self.total.saturating_sub(used))
    }
}
