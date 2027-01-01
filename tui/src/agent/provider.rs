//! Core abstractions for the LLM agent: provider trait, event types, and transcript messages.
//!
//! The [`LlmProvider`] trait abstracts over Anthropic and OpenAI-compatible APIs. Each
//! implementation handles its own wire format and SSE streaming, emitting [`AgentEvent`]s through
//! an [`EventSink`] for real-time TUI rendering while building the full [`TurnResult`] internally.

use super::record::StageStatus;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("API error (status {status}): {body}")]
    Api { status: u16, body: String },
    #[error("Stream error: {0}")]
    Stream(String),
    #[error("Protocol error: {0}")]
    Protocol(String),
    #[error("Configuration error: {0}")]
    Config(String),
}

// ---------------------------------------------------------------------------
// Events sent from the agent worker to the TUI event loop
// ---------------------------------------------------------------------------

/// Events emitted by a streaming LLM provider call.
#[derive(Debug, Clone)]
pub enum AgentEvent {
    /// A fragment of the model's reasoning (available only on certain providers).
    ThinkingDelta(String),
    /// A fragment of the assistant's text response.
    TextDelta(String),
    /// A tool call request from the model.
    ToolCall { id: String, name: String, input: Value },
    /// The result of executing a tool call, so the UI can attach it to the
    /// matching tool card. `content` is the (already truncated) text result.
    ToolResult { id: String, content: String, is_error: bool },
    /// Token usage for the current turn.
    Usage { input_tokens: u32, output_tokens: u32, cache_read_tokens: Option<u32> },
    /// The reason the model stopped (end_turn, tool_use, max_tokens, refusal).
    StopReason(String),
    /// An error from the provider or agent loop.
    Error(String),
    /// The full conversation transcript at the end of a run, emitted just
    /// before [`AgentEvent::Done`] so the UI can persist it and seed the next
    /// turn with prior context.
    History(Vec<Message>),
    /// The agent loop has finished.
    Done,
    /// A live profile update from the orchestrator showing per-segment cost and timing.
    /// Emitted after each sub-agent completes so the TUI can display a progress line.
    Profile(String),
}

// ---------------------------------------------------------------------------
// Content blocks (the building blocks of messages)
// ---------------------------------------------------------------------------

/// A single content block produced by the model.
///
/// `Thinking` carries the model's reasoning **and its cryptographic
/// `signature`**. On Anthropic models with adaptive/extended thinking enabled,
/// thinking blocks that appear in an assistant turn alongside `tool_use` MUST be
/// echoed back to the API verbatim — including the signature — on the next
/// request, or the API rejects the turn with a 400. Dropping or mutating the
/// signature breaks every multi-turn tool loop. See [`crate::agent::anthropic`].
#[derive(Debug, Clone, PartialEq)]
pub enum ContentBlock {
    Text(String),
    /// Summarized (or empty, when `display: "omitted"`) reasoning plus the
    /// opaque signature the API uses to validate the block on replay. The
    /// signature may be empty for providers that don't emit one (e.g. most
    /// OpenAI-compatible endpoints) — in that case it is simply omitted on the
    /// wire.
    Thinking { text: String, signature: String },
    /// Encrypted reasoning the API chose not to expose. The opaque `data` must
    /// be echoed back unchanged on replay, exactly like a signed thinking block.
    RedactedThinking { data: String },
    ToolUse { id: String, name: String, input: Value },
}

/// A message in the conversation transcript.
#[derive(Debug, Clone)]
pub struct Message {
    pub role: String,
    pub content: Vec<ContentBlock>,
    /// For tool_result messages, the id of the tool_use block this is a result for.
    pub tool_call_id: Option<String>,
    /// True when the tool execution returned an error.
    pub is_error: bool,
}

impl Message {
    pub fn user(text: &str) -> Self {
        Message { role: "user".into(), content: vec![ContentBlock::Text(text.into())], tool_call_id: None, is_error: false }
    }

    pub fn assistant(blocks: Vec<ContentBlock>) -> Self {
        Message { role: "assistant".into(), content: blocks, tool_call_id: None, is_error: false }
    }

    pub fn tool_result(tool_call_id: &str, content: &str, is_error: bool) -> Self {
        Message { role: "tool_result".into(), content: vec![ContentBlock::Text(content.into())], tool_call_id: Some(tool_call_id.into()), is_error }
    }
}

// ---------------------------------------------------------------------------
// Turn request / result
// ---------------------------------------------------------------------------

/// Input for a single LLM turn.
pub struct TurnRequest<'a> {
    /// The system prompt (seeded once per agent session, cached).
    pub system: &'a str,
    /// JSON Schema tool definitions sent to the provider.
    pub tools: &'a [Value],
    /// The conversation transcript so far.
    pub messages: &'a [Message],
    /// Maximum tokens the model may generate in this turn.
    pub max_tokens: u32,
    /// When true, omit the `thinking` block from the request body for providers that support it.
    /// Useful for Anthropic-compatible endpoints (e.g. DeepSeek) that may not understand the
    /// Anthropic-specific `thinking` parameter.
    pub no_thinking: bool,
    /// Reasoning/output effort for Anthropic's `output_config.effort`
    /// (`low` | `medium` | `high` | `xhigh` | `max`). Ignored by providers that
    /// don't support it. Empty string means "don't send the field".
    pub effort: &'a str,
    /// A model to use instead of the provider's, for a role that has one of its own.
    pub model: Option<&'a str>,
    /// Cooperative cancellation flag. Providers check this between streamed SSE
    /// chunks and abort the in-flight HTTP read (dropping the connection) when it
    /// flips to `true`, so the UI's `Esc`/cancel is responsive even mid-turn.
    pub cancel: &'a AtomicBool,
}

/// Result of a completed turn.
#[derive(Debug)]
pub struct TurnResult {
    pub content: Vec<ContentBlock>,
    pub stop_reason: String,
    /// The size of the prompt, cached parts included, and of the reply.
    pub usage: Option<(u32, u32)>,
}

// ---------------------------------------------------------------------------
// Stop reasons
// ---------------------------------------------------------------------------

/// What a turn's stop reason asks of the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnOutcome {
    /// The model asked for tool calls and they may run.
    RunTools,
    /// The conversation stops here. Tool calls of this turn do not run.
    Stop(StageStatus),
}

/// The one place where stop reasons of both APIs are read. A reason that is not listed here is a
/// failure, so that a new or unexpected one never reads as a finished answer.
pub fn turn_outcome(stop_reason: &str) -> TurnOutcome {
    match stop_reason {
        "tool_use" | "tool_calls" => TurnOutcome::RunTools,
        "end_turn" | "stop" => TurnOutcome::Stop(StageStatus::Completed),
        "refusal" | "content_filter" => TurnOutcome::Stop(StageStatus::Refused),
        "max_tokens" | "length" | "model_context_window_exceeded" => {
            TurnOutcome::Stop(StageStatus::Truncated)
        }
        _ => TurnOutcome::Stop(StageStatus::Failed),
    }
}

/// The stop reason of a stream that ended before the API said why the turn stopped.
pub const INCOMPLETE_STREAM: &str = "incomplete_stream";

// ---------------------------------------------------------------------------
// Model settings
// ---------------------------------------------------------------------------

/// What the user chose about models, carried by the provider to the agent loops.
#[derive(Debug, Clone, Default)]
pub struct ModelSettings {
    pub model: String,
    /// From `--role-model`.
    pub role_models: BTreeMap<String, String>,
    /// From `--role-effort`.
    pub role_efforts: BTreeMap<String, String>,
    /// The `compaction_tokens` key of the config file.
    pub compaction_tokens: Option<usize>,
}

static NO_SETTINGS: ModelSettings = ModelSettings {
    model: String::new(),
    role_models: BTreeMap::new(),
    role_efforts: BTreeMap::new(),
    compaction_tokens: None,
};

// ---------------------------------------------------------------------------
// Event sink trait
// ---------------------------------------------------------------------------

/// A sink that receives streaming [`AgentEvent`]s in real time.
pub trait EventSink {
    fn emit(&mut self, event: AgentEvent);
}

/// An [`EventSink`] that forwards events to an `mpsc::Sender`.
pub struct ChannelSink(pub std::sync::mpsc::Sender<AgentEvent>);

impl EventSink for ChannelSink {
    fn emit(&mut self, event: AgentEvent) {
        let _ = self.0.send(event);
    }
}

// ---------------------------------------------------------------------------
// Provider trait
// ---------------------------------------------------------------------------

/// A provider that can stream LLM responses.
pub trait LlmProvider {
    /// Send a turn request and stream events to `sink`. Returns the accumulated turn result.
    fn stream_turn(&self, req: &TurnRequest, sink: &mut dyn EventSink) -> Result<TurnResult, ProviderError>;

    fn settings(&self) -> &ModelSettings {
        &NO_SETTINGS
    }
}

/// A provider whose calls take one of the places of [`crate::shared::slots`], so that many
/// sessions and agents do not send more at once than the user allows.
pub struct Counted<P>(pub P);

impl<P: LlmProvider> LlmProvider for Counted<P> {
    fn stream_turn(&self, req: &TurnRequest, sink: &mut dyn EventSink) -> Result<TurnResult, ProviderError> {
        use std::sync::atomic::Ordering;
        let stopped = || req.cancel.load(Ordering::SeqCst);
        // A request that was given up is left to the provider, which says so in its own words.
        let _slot = crate::shared::slots::take(crate::shared::slots::Kind::Model, stopped);
        let result = self.0.stream_turn(req, sink);
        if let Ok(TurnResult { usage: Some((input, output)), .. }) = &result {
            crate::events::used((*input).into(), (*output).into());
        }
        result
    }

    fn settings(&self) -> &ModelSettings {
        self.0.settings()
    }
}

/// The provider of a run without a model.
pub struct NoModel;

impl LlmProvider for NoModel {
    fn stream_turn(&self, _: &TurnRequest, _: &mut dyn EventSink) -> Result<TurnResult, ProviderError> {
        Err(ProviderError::Config("this run has no model".into()))
    }
}

// ---------------------------------------------------------------------------
// Shared retry / backoff helpers (used by both providers)
// ---------------------------------------------------------------------------

/// Maximum send attempts for transient failures (network drop, 429, 5xx).
pub const MAX_SEND_ATTEMPTS: u32 = 3;

/// True for HTTP statuses worth retrying with backoff.
pub fn is_retryable_status(status: u16) -> bool {
    status == 408 || status == 429 || status >= 500
}

/// Exponential backoff for attempt `n` (1-based): ~0.4s, 0.8s, 1.6s…
pub fn backoff_delay(attempt: u32) -> std::time::Duration {
    let millis = 400u64.saturating_mul(1u64 << attempt.saturating_sub(1).min(5));
    std::time::Duration::from_millis(millis.min(8_000))
}

/// The output limit from the effort `high` on. Thinking counts as output, and at such an effort it can take more
/// than the answer is allowed to.
pub(super) const REASONING_MAX_TOKENS: u32 = 128_000;

/// Whether a model thinks long enough at `effort` to need [`REASONING_MAX_TOKENS`].
pub(super) fn thinks_long(effort: &str) -> bool {
    matches!(effort, "high" | "xhigh" | "max")
}

/// What Claude Code adds to the name of a model with a window of a million tokens. No API knows it.
pub(super) const MILLION: &str = "[1m]";

/// The name of `model` as its API knows it.
pub(super) fn model_id(model: &str) -> &str {
    model.strip_suffix(MILLION).unwrap_or(model)
}

/// How often a request with this answer is sent in all. A limit on requests is for a minute in most places, so
/// it is waited for longer than a server that fails.
pub fn send_attempts(status: u16) -> u32 {
    if status == 429 { 9 } else { MAX_SEND_ATTEMPTS }
}

/// How long to wait after attempt `n` (1-based) when the server does not say: 2 s, 4 s and so on up to a minute
/// after a limit on requests, about four minutes in all.
pub fn status_delay(status: u16, attempt: u32) -> std::time::Duration {
    if status == 429 { std::time::Duration::from_secs(1 << attempt.clamp(1, 6)).min(std::time::Duration::from_secs(60)) } else { backoff_delay(attempt) }
}

/// Sleep for `dur`, but wake early (returning `true`) if cancellation is requested.
/// Polls in small steps so `Esc` stays responsive during backoff waits.
pub fn interruptible_sleep(dur: std::time::Duration, cancel: &AtomicBool) -> bool {
    use std::sync::atomic::Ordering;
    let step = std::time::Duration::from_millis(100);
    let mut slept = std::time::Duration::ZERO;
    while slept < dur {
        if cancel.load(Ordering::Relaxed) {
            return true;
        }
        std::thread::sleep(step.min(dur - slept));
        slept += step;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_on_requests_is_waited_for() {
        let all = |status| (1..send_attempts(status)).map(|n| status_delay(status, n)).sum::<std::time::Duration>().as_secs();
        assert_eq!((all(429), all(503)), (242, 1));
    }

    #[test]
    fn every_stop_reason_has_an_outcome() {
        use StageStatus::*;
        for reason in ["tool_use", "tool_calls"] {
            assert_eq!(turn_outcome(reason), TurnOutcome::RunTools, "{reason}");
        }
        for (reason, status) in [
            ("end_turn", Completed),
            ("stop", Completed),
            ("refusal", Refused),
            ("content_filter", Refused),
            ("max_tokens", Truncated),
            ("length", Truncated),
            ("model_context_window_exceeded", Truncated),
            ("pause_turn", Failed),
            ("schema_enforcement_failed", Failed),
            ("stop_sequence", Failed),
            (INCOMPLETE_STREAM, Failed),
            ("", Failed),
        ] {
            assert_eq!(turn_outcome(reason), TurnOutcome::Stop(status), "{reason}");
        }
    }
}
