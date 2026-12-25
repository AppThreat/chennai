//! The model of a session, and the log of its tool calls.

use crate::agent::{self, DebugLogger};
use crate::agent::provider::LlmProvider;
use crate::config::Config;
use std::sync::Arc;

/// The model to ask, when one can be asked.
pub(super) fn provider(config: &Config) -> Option<Arc<dyn LlmProvider + Send + Sync>> {
    if !config.enabled {
        return None;
    }
    match agent::create_provider(config) {
        Ok(provider) => {
            crate::debug_eprintln!(config.debug, "AI agent enabled: {} ({})", config.provider, config.model);
            Some(provider)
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
