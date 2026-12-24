//! The context of the first run of the agent in a session.

use crate::agent::{self, AgentCtx, DebugLogger};
use crate::config::Config;

/// A context for the first run of the agent, when a model can be asked.
pub(super) fn first_context(config: &Config) -> Option<AgentCtx> {
    if !config.enabled {
        return None;
    }
    match agent::create_provider(config) {
        Ok(provider) => {
            crate::debug_eprintln!(config.debug, "AI agent enabled: {} ({})", config.provider, config.model);
            Some(AgentCtx::new(provider, config))
        }
        Err(e) => {
            crate::debug_eprintln!(config.debug, "Warning: failed to create LLM provider: {e}. Agent disabled.");
            None
        }
    }
}

pub(crate) fn debug_logger(config: &Config, source_root: Option<&str>) -> Option<DebugLogger> {
    if config.debug { DebugLogger::new(source_root) } else { None }
}
