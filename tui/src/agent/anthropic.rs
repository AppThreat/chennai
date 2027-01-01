//! Anthropic Messages API provider implementation.
//!
//! Communicates with the Anthropic API via raw HTTP (no SDK). Uses SSE streaming for real-time
//! event delivery. Supports the Messages API with `thinking` (adaptive, summarized), tool use,
//! and prompt caching.

use super::provider::{
    backoff_delay, interruptible_sleep, is_retryable_status, model_id, send_attempts, status_delay, thinks_long, AgentEvent, ContentBlock, EventSink,
    LlmProvider, Message, ModelSettings, ProviderError, TurnRequest, TurnResult, INCOMPLETE_STREAM,
    MAX_SEND_ATTEMPTS, REASONING_MAX_TOKENS,
};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read};
use std::sync::Mutex;
use std::time::Duration;

/// Parse a `Retry-After` header (delta-seconds form) into a duration.
fn retry_after<T>(resp: &ureq::http::Response<T>) -> Option<Duration> {
    let secs: u64 = resp.headers().get("retry-after")?.to_str().ok()?.trim().parse().ok()?;
    Some(Duration::from_secs(secs.min(60)))
}

const ANTHROPIC_API: &str = "https://api.anthropic.com/v1/messages";
const ANTHROPIC_VERSION: &str = "2023-06-01";
const DEFAULT_MAX_TOKENS: u32 = 8192;
const DEFAULT_EFFORT: &str = "medium";

/// What a model accepts in a request, told by its id. A Claude model that is not listed is taken
/// to be a current one. Ids that are not Claude's belong to Anthropic-compatible endpoints.
struct Capabilities {
    claude: bool,
    adaptive_thinking: bool,
    effort: bool,
    /// The least `max_tokens` to send. Thinking counts toward the limit, so it has to hold the
    /// thinking of a long agentic turn as well as the reply.
    max_tokens: u32,
}

fn capabilities(model: &str) -> Capabilities {
    let claude = model.contains("claude");
    let is = |ids: &[&str]| ids.iter().any(|id| model.contains(id));
    let claude_3 = is(&["claude-3"]);
    let old_4 = is(&["claude-opus-4-0", "claude-opus-4-1", "claude-opus-4-2025", "claude-sonnet-4-0", "claude-sonnet-4-2025"]);
    let without_effort = claude_3 || old_4 || is(&["claude-haiku-4-5", "claude-sonnet-4-5"]);
    let max_tokens = if !claude || claude_3 {
        DEFAULT_MAX_TOKENS
    } else if old_4 {
        32_000
    } else if is(&["claude-opus-5-6", "claude-sonnet-5-6"]) {
        128_000
    } else {
        64_000
    };
    Capabilities {
        claude,
        adaptive_thinking: !claude || !(without_effort || is(&["claude-opus-4-5"])),
        effort: !claude || !without_effort,
        max_tokens,
    }
}

/// Hard backstop for a single streamed turn. A high-effort agentic turn on a
/// large atom can legitimately run for *minutes* (long-horizon reasoning plus
/// many tool round-trips), so this is deliberately generous — it exists only to
/// reap a wedged connection, not to bound normal work. User-initiated aborts are
/// handled separately and promptly via the per-chunk cancel check in
/// [`parse_sse_stream`], so we never rely on this timeout for responsiveness.
const HTTP_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Normalize a user-supplied base URL so it always ends with `/v1/messages`.
/// Acceptable inputs: `https://api.deepseek.com`, `https://api.deepseek.com/anthropic`,
/// `https://api.deepseek.com/anthropic/v1/messages`.
fn normalize_anthropic_url(url: &str) -> String {
    let url = url.trim_end_matches('/');
    if url.ends_with("/v1/messages") {
        url.to_string()
    } else if url.ends_with("/v1") {
        format!("{url}/messages")
    } else {
        format!("{url}/v1/messages")
    }
}

/// Provider for the Anthropic Messages API.
pub struct AnthropicProvider {
    api_key: String,
    model: String,
    base_url: String,
    settings: ModelSettings,
    /// Fields of the request that a compatible endpoint refused. They are not sent again.
    refused: Mutex<Vec<&'static str>>,
}

impl AnthropicProvider {
    pub fn new(api_key: String, model: String) -> Self {
        let settings = ModelSettings { model: model.clone(), ..Default::default() };
        AnthropicProvider { api_key, model, base_url: ANTHROPIC_API.into(), settings, refused: Mutex::default() }
    }

    pub fn with_base_url(api_key: String, model: String, base_url: String) -> Self {
        let base_url = normalize_anthropic_url(&base_url);
        AnthropicProvider { base_url, ..Self::new(api_key, model) }
    }

    pub fn with_settings(mut self, settings: ModelSettings) -> Self {
        self.settings = settings;
        self
    }

    /// Build a configured ureq Agent with timeout and no automatic status-code errors.
    fn agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_global(Some(HTTP_TIMEOUT))
            .http_status_as_error(false)
            .build()
            .into()
    }
}

impl LlmProvider for AnthropicProvider {
    fn settings(&self) -> &ModelSettings {
        &self.settings
    }

    fn stream_turn(&self, req: &TurnRequest, sink: &mut dyn EventSink) -> Result<TurnResult, ProviderError> {
        let mut body = build_request_body(req, &self.model);
        let claude = capabilities(req.model.unwrap_or(&self.model)).claude;
        for field in self.refused.lock().unwrap().iter() {
            leave_out(&mut body, field, req);
        }
        let mut body_bytes = serde_json::to_vec(&body).map_err(|e| ProviderError::Protocol(e.to_string()))?;

        let agent = Self::agent();

        // Send with bounded retry on transient failures (network drop, 429, 5xx),
        // honouring Retry-After. Retries happen only before we start consuming the
        // stream, so they never replay partial output.
        let mut attempt = 0;
        let resp = loop {
            attempt += 1;
            if req.cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(ProviderError::Stream("cancelled".into()));
            }
            match agent
                .post(&self.base_url)
                .header("x-api-key", &self.api_key)
                .header("anthropic-version", ANTHROPIC_VERSION)
                .header("content-type", "application/json")
                .send(&body_bytes)
            {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    if !claude && matches!(status, 400 | 422) {
                        let text = resp.body_mut().read_to_string().unwrap_or_default();
                        let Some(field) = refused_field(&body, &text, req) else {
                            return Err(ProviderError::Api { status, body: text });
                        };
                        self.refused.lock().unwrap().push(field);
                        leave_out(&mut body, field, req);
                        body_bytes = serde_json::to_vec(&body).map_err(|e| ProviderError::Protocol(e.to_string()))?;
                        continue;
                    }
                    if is_retryable_status(status) && attempt < send_attempts(status) {
                        let wait = retry_after(&resp).unwrap_or_else(|| status_delay(status, attempt));
                        if interruptible_sleep(wait, req.cancel) {
                            return Err(ProviderError::Stream("cancelled".into()));
                        }
                        continue;
                    }
                    break resp;
                }
                Err(e) => {
                    // Transport-level failure (DNS, connection refused, offline).
                    if attempt < MAX_SEND_ATTEMPTS {
                        if interruptible_sleep(backoff_delay(attempt), req.cancel) {
                            return Err(ProviderError::Stream("cancelled".into()));
                        }
                        continue;
                    }
                    return Err(ProviderError::Http(e.to_string()));
                }
            }
        };

        let status_code = resp.status().as_u16();
        if status_code >= 400 {
            let mut body = resp.into_body();
            let body_text = body.read_to_string().unwrap_or_default();
            return Err(ProviderError::Api { status: status_code, body: body_text });
        }

        let reader = resp.into_body().into_reader();
        parse_sse_stream(reader, sink, req.cancel)
    }
}

const THINKING: &str = "thinking";
const OUTPUT_CONFIG: &str = "output_config";
const MAX_TOKENS: &str = "max_tokens";

/// The field of `body` that a compatible endpoint, which answered with `text`, does not take and
/// that the request can do without.
fn refused_field(body: &Value, text: &str, req: &TurnRequest) -> Option<&'static str> {
    let sent = |field: &str| body.get(field).is_some();
    if text.contains(MAX_TOKENS) && body[MAX_TOKENS] != json!(asked_tokens(req)) {
        Some(MAX_TOKENS)
    } else if sent(OUTPUT_CONFIG) && (text.contains(OUTPUT_CONFIG) || text.contains("effort")) {
        Some(OUTPUT_CONFIG)
    } else if sent(THINKING) && (req.no_thinking || text.contains(THINKING)) {
        // With --no-thinking the endpoint may be one that knows nothing of thinking and does not say so.
        Some(THINKING)
    } else {
        None
    }
}

fn leave_out(body: &mut Value, field: &str, req: &TurnRequest) {
    if field == MAX_TOKENS {
        body[MAX_TOKENS] = json!(asked_tokens(req));
    } else if let Some(body) = body.as_object_mut() {
        body.remove(field);
    }
}

fn asked_tokens(req: &TurnRequest) -> u32 {
    req.max_tokens.max(DEFAULT_MAX_TOKENS)
}

/// Build the JSON request body for the Anthropic Messages API.
pub(super) fn build_request_body(req: &TurnRequest, model: &str) -> Value {
    let mut body = serde_json::Map::new();
    let model = model_id(req.model.unwrap_or(model));
    let caps = capabilities(model);

    body.insert("model".into(), json!(model));
    let long = !caps.claude && !req.no_thinking && thinks_long(req.effort);
    body.insert(MAX_TOKENS.into(), json!(req.max_tokens.max(if long { REASONING_MAX_TOKENS } else { caps.max_tokens })));
    body.insert("stream".into(), json!(true));

    // Thinking config: left out of a request to Claude when `no_thinking` is set. Other models may
    // think on their own unless they are told not to, and an endpoint that does not know the field
    // is asked again without it.
    // `summarized` is the display that returns the reasoning as text for the user to read.
    if !req.no_thinking && caps.adaptive_thinking {
        body.insert("thinking".into(), json!({
            "type": "adaptive",
            "display": "summarized"
        }));
    } else if req.no_thinking && !caps.claude {
        body.insert(THINKING.into(), json!({ "type": "disabled" }));
    }

    // Output effort (Anthropic `output_config.effort`: low|medium|high|xhigh|max). It is always
    // sent to a model that takes it: without it some think until their output limit is reached, and
    // nothing of that is an answer. Another model that is told not to think gets none.
    let effort = if req.effort.is_empty() { DEFAULT_EFFORT } else { req.effort };
    if caps.effort && (caps.claude || !req.no_thinking) {
        body.insert("output_config".into(), json!({ "effort": effort }));
    }

    // System prompt with cache control.
    body.insert("system".into(), json!([
        {
            "type": "text",
            "text": req.system,
            "cache_control": { "type": "ephemeral" }
        }
    ]));

    // Tools: convert from generic JSON Schema to Anthropic's format; add cache control on the last.
    let mut tools: Vec<Value> = req.tools.iter().map(|t| {
        json!({
            "name": t["name"],
            "description": t.get("description").and_then(|d| d.as_str()).unwrap_or(""),
            "input_schema": t.get("input_schema").or_else(|| t.get("schema")).cloned().unwrap_or(json!({"type":"object","properties":{}}))
        })
    }).collect();
    if let Some(o) = tools.last_mut().and_then(Value::as_object_mut) {
        o.insert("cache_control".into(), json!({ "type": "ephemeral" }));
    }
    body.insert("tools".into(), json!(tools));

    // Messages: convert internal transcript to Anthropic format. The results of one round of tool
    // calls go into one user message. To a Claude model every other message goes as it is (the API
    // combines neighbouring user turns itself), so a message that was sent once never gains a
    // block later. Other endpoints may insist on alternating roles, so for them all neighbouring
    // user messages are merged.
    let mut messages: Vec<Value> = Vec::new();
    let mut last_role = "";
    for msg in req.messages.iter().filter(|m| m.role != "system") {
        let mut anthropic_msg = message_to_anthropic(msg);
        // A Claude model refuses thinking without its signature, which is what another provider
        // leaves in a saved history.
        if caps.claude
            && let Some(blocks) = anthropic_msg["content"].as_array_mut()
        {
            blocks.retain(|b| b["type"] != "thinking" || b.get("signature").is_some());
            if blocks.is_empty() {
                continue;
            }
        }
        let joins = if caps.claude {
            msg.role == "tool_result" && last_role == "tool_result"
        } else {
            anthropic_msg["role"] == "user"
                && messages.last().is_some_and(|last| last["role"] == "user")
        };
        last_role = &msg.role;
        if joins
            && let Some(last) = messages.last_mut()
            && let (Some(last_content), Some(new_content)) =
                (last["content"].as_array_mut(), anthropic_msg["content"].as_array())
        {
            last_content.extend(new_content.iter().cloned());
            continue;
        }
        messages.push(anthropic_msg);
    }
    // A cache breakpoint on the newest block lets the next request read the conversation so far.
    // Moving a `cache_control` marker does not count as an edit of the history.
    if caps.claude
        && let Some(block) = messages
            .last_mut()
            .filter(|m| m["role"] == "user")
            .and_then(|m| m["content"].as_array_mut())
            .and_then(|blocks| blocks.last_mut())
            .and_then(Value::as_object_mut)
    {
        block.insert("cache_control".into(), json!({ "type": "ephemeral" }));
    }
    body.insert("messages".into(), json!(messages));

    Value::Object(body)
}

/// Convert an internal Message to the Anthropic messages API wire format.
fn message_to_anthropic(msg: &Message) -> Value {
    let mut obj = serde_json::Map::new();

    match msg.role.as_str() {
        "tool_result" => {
            obj.insert("role".into(), json!("user"));
            let text = msg.content.iter().filter_map(|b| match b {
                ContentBlock::Text(t) => Some(t.as_str()),
                _ => None,
            }).collect::<Vec<_>>().join("\n");
            obj.insert("content".into(), json!([{
                "type": "tool_result",
                "tool_use_id": msg.tool_call_id,
                "content": text,
                "is_error": msg.is_error,
            }]));
        }
        "assistant" => {
            obj.insert("role".into(), json!("assistant"));
            // Thinking blocks must be echoed back verbatim — including the
            // `signature` — when they precede a `tool_use` block, or the API
            // rejects the turn with a 400. A signature-less thinking block (from
            // a non-Anthropic provider) is emitted without the field. Block order
            // is preserved exactly as received from the stream.
            let blocks: Vec<Value> = msg.content.iter().map(|b| match b {
                ContentBlock::Text(t) => json!({ "type": "text", "text": t }),
                ContentBlock::Thinking { text, signature } => {
                    let mut block = serde_json::Map::new();
                    block.insert("type".into(), json!("thinking"));
                    block.insert("thinking".into(), json!(text));
                    if !signature.is_empty() {
                        block.insert("signature".into(), json!(signature));
                    }
                    Value::Object(block)
                }
                ContentBlock::RedactedThinking { data } =>
                    json!({ "type": "redacted_thinking", "data": data }),
                ContentBlock::ToolUse { id, name, input } => json!({
                    "type": "tool_use",
                    "id": id,
                    "name": name,
                    "input": input,
                }),
            }).collect();
            obj.insert("content".into(), json!(blocks));
        }
        "user" => {
            obj.insert("role".into(), json!("user"));
            let text = msg.content.iter().filter_map(|b| match b {
                ContentBlock::Text(t) => Some(t.as_str()),
                _ => None,
            }).collect::<Vec<_>>().join("\n");
            obj.insert("content".into(), json!([{ "type": "text", "text": text }]));
        }
        _ => {
            obj.insert("role".into(), json!(msg.role));
            let text = msg.content.iter().filter_map(|b| match b {
                ContentBlock::Text(t) => Some(t.as_str()),
                _ => None,
            }).collect::<Vec<_>>().join("\n");
            obj.insert("content".into(), json!(text));
        }
    }

    Value::Object(obj)
}

// ---------------------------------------------------------------------------
// SSE stream parsing
// ---------------------------------------------------------------------------

/// SSE event types from the Anthropic Messages API.
enum SseEvent {
    MessageStart(Value),
    Error(String),
    ContentBlockStart { index: usize, block: Value },
    ContentBlockDelta { index: usize, delta: Value },
    ContentBlockStop { index: usize },
    MessageDelta(Value),
    MessageStop,
    Ping,
}

/// Parse a single SSE line (event: or data:) and extract structured events.
fn parse_sse_line(line: &str) -> Option<SseEvent> {
    if line.starts_with("event: ") {
        return None; // event type line; next line is data
    }
    if let Some(data) = line.strip_prefix("data: ") {
        if data.trim().is_empty() {
            return None;
        }
        let json: Value = serde_json::from_str(data).ok()?;
        match json["type"].as_str()? {
            "message_start" => Some(SseEvent::MessageStart(json["message"]["usage"].clone())),
            "error" => Some(SseEvent::Error(json["error"].to_string())),
            "content_block_start" => {
                let index = json["index"].as_u64().unwrap_or(0) as usize;
                let block = json["content_block"].clone();
                Some(SseEvent::ContentBlockStart { index, block })
            }
            "content_block_delta" => {
                let index = json["index"].as_u64().unwrap_or(0) as usize;
                let delta = json["delta"].clone();
                Some(SseEvent::ContentBlockDelta { index, delta })
            }
            "content_block_stop" => {
                let index = json["index"].as_u64().unwrap_or(0) as usize;
                Some(SseEvent::ContentBlockStop { index })
            }
            "message_delta" => Some(SseEvent::MessageDelta(json)),
            "message_stop" => Some(SseEvent::MessageStop),
            "ping" => Some(SseEvent::Ping),
            _ => None,
        }
    } else {
        None
    }
}

/// Token counts, which arrive in `message_start` and again, complete, in `message_delta`.
#[derive(Default)]
struct Counts {
    input: u32,
    output: u32,
    cache_read: Option<u32>,
    cache_creation: u32,
}

impl Counts {
    fn update(&mut self, usage: &Value) {
        let get = |key: &str| usage.get(key).and_then(Value::as_u64).map(|v| v as u32);
        self.input = get("input_tokens").unwrap_or(self.input);
        self.output = get("output_tokens").unwrap_or(self.output);
        self.cache_read = get("cache_read_input_tokens").or(self.cache_read);
        self.cache_creation = get("cache_creation_input_tokens").unwrap_or(self.cache_creation);
    }
}

/// Parse the full SSE stream from an HTTP response reader, accumulating content blocks and
/// emitting events to the sink. Returns the accumulated turn result.
fn parse_sse_stream<R: Read>(
    reader: R,
    sink: &mut dyn EventSink,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<TurnResult, ProviderError> {
    use std::sync::atomic::Ordering;
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();

    // During streaming, content blocks arrive by index. We accumulate them incrementally.
    // content_blocks[index] = (type, id, name, text_accumulator, json_accumulator)
    enum AccumBlock {
        Text(String),       // accumulating text
        /// Accumulating thinking text plus its signature. The signature arrives
        /// in `signature_delta` events (and occasionally on the start block) and
        /// must be preserved for replay — see [`ContentBlock::Thinking`].
        Thinking { text: String, signature: String },
        RedactedThinking { data: String },
        ToolUse { id: String, name: String, input: String }, // accumulating JSON string for input
    }

    let mut blocks: Vec<AccumBlock> = Vec::new();
    let mut stop_reason = String::from(INCOMPLETE_STREAM);
    let mut usage = None;
    let mut counts = Counts::default();

    loop {
        // Cooperative cancellation: bail before the next (blocking) read so the
        // UI's Esc/cancel aborts the turn promptly. Dropping `buf_reader` on
        // return closes the underlying connection.
        if cancel.load(Ordering::Relaxed) {
            return Err(ProviderError::Stream("cancelled".into()));
        }

        line.clear();
        let bytes_read = buf_reader.read_line(&mut line)
            .map_err(|e| ProviderError::Stream(e.to_string()))?;
        if bytes_read == 0 {
            break;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let Some(event) = parse_sse_line(trimmed) else {
            continue;
        };

        match event {
            SseEvent::ContentBlockStart { index, block } => {
                // Ensure blocks vector is large enough.
                while blocks.len() <= index {
                    blocks.push(AccumBlock::Text(String::new()));
                }
                match block["type"].as_str() {
                    Some("text") => {
                        let text = block["text"].as_str().unwrap_or("");
                        blocks[index] = AccumBlock::Text(text.to_string());
                    }
                    Some("thinking") => {
                        let thinking = block["thinking"].as_str().unwrap_or("");
                        let signature = block["signature"].as_str().unwrap_or("").to_string();
                        blocks[index] = AccumBlock::Thinking { text: thinking.to_string(), signature };
                    }
                    Some("redacted_thinking") => {
                        let data = block["data"].as_str().unwrap_or("").to_string();
                        blocks[index] = AccumBlock::RedactedThinking { data };
                    }
                    Some("tool_use") => {
                        let id = block["id"].as_str().unwrap_or("").to_string();
                        let name = block["name"].as_str().unwrap_or("").to_string();
                        // The start block's `input` is normally an empty object
                        // `{}` and the real arguments stream in via
                        // `input_json_delta`. Seed the accumulator EMPTY in that
                        // case — seeding with "{}" would corrupt the JSON once
                        // deltas are appended (`{}{"k":"v"}`). Only when the start
                        // block already carries a populated object (some
                        // proxies/non-streaming shapes) do we keep it verbatim,
                        // and emit the tool call immediately.
                        let input_val = &block["input"];
                        let prepopulated = input_val
                            .as_object()
                            .map(|o| !o.is_empty())
                            .unwrap_or(false);
                        let input = if prepopulated { input_val.to_string() } else { String::new() };
                        // The ToolCall event is emitted once, at content_block_stop,
                        // after the full input has been accumulated.
                        blocks[index] = AccumBlock::ToolUse { id, name, input };
                    }
                    _ => {}
                }
            }

            SseEvent::ContentBlockDelta { index, delta } => {
                while blocks.len() <= index {
                    blocks.push(AccumBlock::Text(String::new()));
                }
                match delta["type"].as_str() {
                    Some("text_delta") => {
                        let text = delta["text"].as_str().unwrap_or("");
                        if let AccumBlock::Text(acc) = &mut blocks[index] {
                            acc.push_str(text);
                        }
                        sink.emit(AgentEvent::TextDelta(text.to_string()));
                    }
                    Some("thinking_delta") => {
                        let thinking = delta["thinking"].as_str().unwrap_or("");
                        if let AccumBlock::Thinking { text, .. } = &mut blocks[index] {
                            text.push_str(thinking);
                        }
                        // Empty deltas only keep the connection open while the model thinks.
                        if !thinking.is_empty() {
                            sink.emit(AgentEvent::ThinkingDelta(thinking.to_string()));
                        }
                    }
                    Some("signature_delta") => {
                        // The signature is delivered as a delta and is required to
                        // replay the thinking block on the next turn.
                        let sig = delta["signature"].as_str().unwrap_or("");
                        if let AccumBlock::Thinking { signature, .. } = &mut blocks[index] {
                            signature.push_str(sig);
                        }
                    }
                    Some("input_json_delta") => {
                        let partial = delta["partial_json"].as_str().unwrap_or("");
                        if let AccumBlock::ToolUse { input, .. } = &mut blocks[index] {
                            input.push_str(partial);
                        }
                    }
                    _ => {}
                }
            }

            SseEvent::ContentBlockStop { index } => {
                // If this was a tool_use block, finalize and emit the tool call.
                // For tool_use, we send the event on start (not here) unless we're accumulating JSON.
                // Actually, we need to send the ToolCall event here after accumulating all deltas.
                if let Some(AccumBlock::ToolUse { id, name, input }) = &blocks.get(index)
                    && !id.is_empty() {
                        let parsed: Value = super::call_arguments(input);
                        sink.emit(AgentEvent::ToolCall {
                            id: id.clone(),
                            name: name.clone(),
                            input: parsed,
                        });
                    }
            }

            SseEvent::MessageDelta(delta) => {
                if let Some(reason) = delta["delta"]["stop_reason"].as_str() {
                    stop_reason = reason.to_string();
                    sink.emit(AgentEvent::StopReason(stop_reason.clone()));
                }
                if let Some(u) = delta.get("usage") {
                    counts.update(u);
                    // Tokens written to the cache are input like any other. The three input
                    // counts of the API do not overlap.
                    let input_tokens = counts.input.saturating_add(counts.cache_creation);
                    let output_tokens = counts.output;
                    usage = Some((input_tokens.saturating_add(counts.cache_read.unwrap_or(0)), output_tokens));
                    sink.emit(AgentEvent::Usage {
                        input_tokens,
                        output_tokens,
                        cache_read_tokens: counts.cache_read,
                    });
                }
            }

            SseEvent::MessageStart(u) => counts.update(&u),

            SseEvent::Error(error) => return Err(ProviderError::Stream(error)),

            SseEvent::MessageStop => {
                break;
            }

            SseEvent::Ping => {
                // Heartbeat; ignore.
            }
        }
    }

    // Convert accumulated blocks to TurnResult. The API does not accept an empty text block back.
    let content_blocks: Vec<ContentBlock> = blocks.into_iter().filter(|b| !matches!(b, AccumBlock::Text(t) if t.is_empty())).map(|b| match b {
        AccumBlock::Text(t) => ContentBlock::Text(t),
        AccumBlock::Thinking { text, signature } => ContentBlock::Thinking { text, signature },
        AccumBlock::RedactedThinking { data } => ContentBlock::RedactedThinking { data },
        AccumBlock::ToolUse { id, name, input } => {
            let parsed: Value = super::call_arguments(&input);
            ContentBlock::ToolUse { id, name, input: parsed }
        }
    }).collect();

    // A "refusal" is a *successful* HTTP 200 with empty/partial content. Return
    // it as a normal turn so the agent loop can end gracefully and keep the
    // session usable, rather than aborting with a hard error.
    Ok(TurnResult { content: content_blocks, stop_reason, usage })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Mock sink that collects events for testing.
    struct TestSink {
        events: Vec<AgentEvent>,
    }
    impl TestSink {
        fn new() -> Self { TestSink { events: Vec::new() } }
    }
    impl EventSink for TestSink {
        fn emit(&mut self, event: AgentEvent) {
            self.events.push(event);
        }
    }

    #[test]
    fn parse_sse_content_block_delta_text() {
        let event = parse_sse_line("data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello\"}}").unwrap();
        match event {
            SseEvent::ContentBlockDelta { index, delta } => {
                assert_eq!(index, 0);
                assert_eq!(delta["type"], "text_delta");
                assert_eq!(delta["text"], "Hello");
            }
            _ => panic!("wrong event type"),
        }
    }

    #[test]
    fn parse_sse_tool_use_start() {
        let event = parse_sse_line("data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_abc\",\"name\":\"atom_query\",\"input\":{\"kind\":\"files\"}}}").unwrap();
        match event {
            SseEvent::ContentBlockStart { index, block } => {
                assert_eq!(index, 0);
                assert_eq!(block["type"], "tool_use");
                assert_eq!(block["id"], "toolu_abc");
                assert_eq!(block["name"], "atom_query");
            }
            _ => panic!("wrong event type"),
        }
    }

    #[test]
    fn parse_sse_message_delta_with_usage() {
        let event = parse_sse_line("data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"input_tokens\":10,\"output_tokens\":25}}").unwrap();
        match event {
            SseEvent::MessageDelta(data) => {
                assert_eq!(data["delta"]["stop_reason"], "end_turn");
                assert_eq!(data["usage"]["input_tokens"], 10);
                assert_eq!(data["usage"]["output_tokens"], 25);
            }
            _ => panic!("wrong event type"),
        }
    }

    #[test]
    fn parse_sse_ignores_unknown_event_type() {
        assert!(parse_sse_line("data: {\"type\":\"unknown_event\"}").is_none());
    }

    #[test]
    fn parse_sse_message_stop() {
        let event = parse_sse_line("data: {\"type\":\"message_stop\"}").unwrap();
        assert!(matches!(event, SseEvent::MessageStop));
    }

    #[test]
    fn empty_line_returns_none() {
        assert!(parse_sse_line("").is_none());
    }

    #[test]
    fn non_data_line_returns_none() {
        assert!(parse_sse_line("event: ping").is_none());
    }

    use std::sync::atomic::AtomicBool;

    /// Build a minimal `TurnRequest` for body-shaping tests.
    fn req<'a>(
        system: &'a str,
        tools: &'a [Value],
        messages: &'a [Message],
        no_thinking: bool,
        effort: &'a str,
        cancel: &'a AtomicBool,
    ) -> TurnRequest<'a> {
        TurnRequest { system, tools, messages, max_tokens: 16000, no_thinking, effort, model: None, cancel }
    }

    #[test]
    fn request_body_has_thinking_effort_and_caching() {
        let cancel = AtomicBool::new(false);
        let tools = vec![
            json!({"name": "a", "description": "d", "input_schema": {"type": "object"}}),
            json!({"name": "b", "description": "d", "input_schema": {"type": "object"}}),
        ];
        let msgs = vec![Message::user("hello")];
        let body = build_request_body(
            &req("SYS", &tools, &msgs, false, "high", &cancel),
            "claude-opus-4-8",
        );

        assert_eq!(body["model"], "claude-opus-4-8");
        assert_eq!(body["max_tokens"], 64_000);
        assert_eq!(body["stream"], true);
        assert_eq!(body["thinking"]["type"], "adaptive");
        assert_eq!(body["thinking"]["display"], "summarized");
        // effort is the primary quality lever (§1.3).
        assert_eq!(body["output_config"]["effort"], "high");
        // System block is cached.
        assert_eq!(body["system"][0]["cache_control"]["type"], "ephemeral");
        // Cache breakpoint is on the LAST tool only.
        let tool_arr = body["tools"].as_array().unwrap();
        assert!(tool_arr[0].get("cache_control").is_none());
        assert_eq!(tool_arr[1]["cache_control"]["type"], "ephemeral");
    }

    #[test]
    fn another_model_is_told_not_to_think() {
        let cancel = AtomicBool::new(false);
        let msgs = vec![Message::user("hello")];
        let body = build_request_body(
            &req("SYS", &[], &msgs, true, "high", &cancel),
            "deepseek-chat",
        );
        assert_eq!(body["thinking"], json!({ "type": "disabled" }));
        assert!(body.get("output_config").is_none());
        assert_eq!(body["max_tokens"], 16_000);
    }

    #[test]
    fn another_model_gets_an_effort_and_room_for_its_thinking() {
        let cancel = AtomicBool::new(false);
        let msgs = vec![Message::user("hello")];
        for (effort, sent, max_tokens) in [("", "medium", 16_000), ("medium", "medium", 16_000), ("high", "high", 128_000), ("max", "max", 128_000)] {
            let body = build_request_body(&req("SYS", &[], &msgs, false, effort, &cancel), "glm-5.3[1m]");
            assert_eq!(body["model"], "glm-5.3");
            assert_eq!(body["output_config"]["effort"], sent);
            assert_eq!(body["max_tokens"], max_tokens, "{effort}");
        }
    }

    #[test]
    fn an_endpoint_is_asked_again_without_what_it_refuses() {
        use std::io::{BufRead, BufReader, Read, Write};
        // What is asked for, and which of the fields each request had: the long limit, the effort, thinking.
        let cases: [(&str, bool, &[(bool, bool, bool)]); 2] = [
            ("max", false, &[(true, true, true), (false, true, true), (false, false, true), (false, false, false), (false, false, false)]),
            ("max", true, &[(false, false, true), (false, false, false), (false, false, false)]),
        ];
        for (effort, no_thinking, expected) in cases {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = format!("http://{}", listener.local_addr().unwrap());
            let times = expected.len();
            let server = std::thread::spawn(move || {
                let mut asked = Vec::new();
                for _ in 0..times {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let (mut length, mut line) = (0, String::new());
                    while reader.read_line(&mut line).unwrap() > 2 {
                        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            length = n.trim().parse().unwrap();
                        }
                        line.clear();
                    }
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    let had = (body["max_tokens"] == 128_000, body.get("output_config").is_some(), body.get("thinking").is_some());
                    asked.push(had);
                    let (status, text) = match had {
                        (true, ..) => ("400 Bad Request", "max_tokens is illegal"),
                        (_, true, _) => ("400 Bad Request", "unknown field output_config"),
                        // This one does not name the field when it was told not to think.
                        (.., true) => ("422 Unprocessable Entity", if no_thinking { "bad request" } else { "unknown field thinking" }),
                        _ => ("200 OK", concat!(
                            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"hi\"}}\n\n",
                            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
                            "data: {\"type\":\"message_stop\"}\n\n",
                        )),
                    };
                    write!(stream, "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}", text.len()).unwrap();
                }
                asked
            });
            let provider = AnthropicProvider::with_base_url("key".into(), "m".into(), address);
            let cancel = AtomicBool::new(false);
            let msgs = vec![Message::user("hello")];
            for _ in 0..2 {
                let answer = provider.stream_turn(&req("SYS", &[], &msgs, no_thinking, effort, &cancel), &mut TestSink::new());
                assert!(answer.is_ok(), "{:?}", answer.err());
            }
            assert_eq!(server.join().unwrap(), expected);
        }
    }

    #[test]
    fn empty_effort_is_sent_as_medium() {
        let cancel = AtomicBool::new(false);
        let msgs = vec![Message::user("hello")];
        let body = build_request_body(&req("SYS", &[], &msgs, false, "", &cancel), "claude-opus-5-6");
        assert_eq!(body["output_config"]["effort"], "medium");
        assert_eq!(body["thinking"]["type"], "adaptive");
    }

    #[test]
    fn request_body_follows_the_model() {
        let cancel = AtomicBool::new(false);
        let msgs = vec![Message::user("hello")];
        let mut request = req("SYS", &[], &msgs, false, "medium", &cancel);
        request.max_tokens = 8192;
        for (model, thinking, effort, max_tokens) in [
            ("claude-opus-5-6", true, true, 128_000),
            ("claude-sonnet-5-6", true, true, 128_000),
            ("claude-opus-5-5", true, true, 64_000),
            ("claude-opus-4-8", true, true, 64_000),
            ("us.anthropic.claude-opus-5-6", true, true, 128_000),
            ("claude-opus-4-5", false, true, 64_000),
            ("claude-haiku-4-5", false, false, 64_000),
            ("claude-sonnet-4-5-20250929", false, false, 64_000),
            ("claude-opus-4-1-20250805", false, false, 32_000),
            ("deepseek-chat", true, true, 8192),
        ] {
            let body = build_request_body(&request, model);
            assert_eq!(body["model"], model);
            assert_eq!(body.get("thinking").is_some(), thinking, "{model}");
            assert_eq!(body.get("output_config").is_some(), effort, "{model}");
            assert_eq!(body["max_tokens"], max_tokens, "{model}");
            // Nothing that current models reject is ever sent.
            for field in ["temperature", "top_p", "top_k", "tool_choice"] {
                assert!(body.get(field).is_none(), "{model} {field}");
            }
        }
    }

    #[test]
    fn a_claude_model_keeps_effort_without_the_thinking_field() {
        let cancel = AtomicBool::new(false);
        let msgs = vec![Message::user("hello")];
        let body = build_request_body(&req("SYS", &[], &msgs, true, "low", &cancel), "claude-opus-5-6");
        assert!(body.get("thinking").is_none());
        assert_eq!(body["output_config"]["effort"], "low");
    }

    #[test]
    fn a_turn_can_name_its_own_model() {
        let cancel = AtomicBool::new(false);
        let msgs = vec![Message::user("hello")];
        let mut request = req("SYS", &[], &msgs, false, "medium", &cancel);
        request.model = Some("claude-sonnet-5-6");
        assert_eq!(build_request_body(&request, "claude-opus-5-6")["model"], "claude-sonnet-5-6");
    }

    #[test]
    fn assistant_thinking_block_roundtrips_with_signature() {
        // Regression for §1.1: a thinking block echoed before tool_use MUST keep
        // its signature, or the API 400s on the next turn.
        let cancel = AtomicBool::new(false);
        let msgs = vec![
            Message::user("trace a flow"),
            Message::assistant(vec![
                ContentBlock::Thinking { text: "let me think".into(), signature: "sig_abc".into() },
                ContentBlock::ToolUse {
                    id: "tu_1".into(),
                    name: "atom_flows".into(),
                    input: json!({"preset": "reachables"}),
                },
            ]),
            Message::tool_result("tu_1", "{\"total\":2}", false),
        ];
        let body = build_request_body(&req("SYS", &[], &msgs, false, "high", &cancel), "claude-opus-4-8");
        let assistant = &body["messages"][1];
        assert_eq!(assistant["role"], "assistant");
        let blocks = assistant["content"].as_array().unwrap();
        // Order preserved: thinking precedes tool_use.
        assert_eq!(blocks[0]["type"], "thinking");
        assert_eq!(blocks[0]["thinking"], "let me think");
        assert_eq!(blocks[0]["signature"], "sig_abc");
        assert_eq!(blocks[1]["type"], "tool_use");
        // Tool result merged into a following user message.
        assert_eq!(body["messages"][2]["content"][0]["type"], "tool_result");
    }

    #[test]
    fn tool_results_share_a_message_and_later_text_stays_apart() {
        let cancel = AtomicBool::new(false);
        let call = |id: &str| ContentBlock::ToolUse { id: id.into(), name: "atom_query".into(), input: json!({}) };
        let msgs = vec![
            Message::user("analyze"),
            Message::assistant(vec![call("tu_1"), call("tu_2")]),
            Message::tool_result("tu_1", "a", false),
            Message::tool_result("tu_2", "b", false),
            Message::user("## Process Note\n  - SQLi in search"),
        ];
        let body = build_request_body(&req("SYS", &[], &msgs, false, "high", &cancel), "claude-opus-5-6");
        let messages = body["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 4);
        let results = messages[2]["content"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|b| b["type"] == "tool_result"), "{results:?}");
        assert_eq!(messages[3]["content"][0]["type"], "text");
        // One breakpoint in the messages, on the newest block.
        assert_eq!(messages[3]["content"][0]["cache_control"]["type"], "ephemeral");
        assert!(results.iter().all(|b| b.get("cache_control").is_none()));

        // An endpoint that is not Claude's gets alternating roles.
        let body = build_request_body(&req("SYS", &[], &msgs, false, "high", &cancel), "deepseek-chat");
        let messages = body["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[2]["content"].as_array().unwrap().len(), 3);
        assert!(messages[2]["content"][2].get("cache_control").is_none());
    }

    #[test]
    fn thinking_without_a_signature_goes_to_other_models_only() {
        let cancel = AtomicBool::new(false);
        let thinking = || ContentBlock::Thinking { text: "t".into(), signature: String::new() };
        let msgs = vec![
            Message::assistant(vec![thinking()]),
            Message::assistant(vec![thinking(), ContentBlock::Text("a".into())]),
        ];
        let body = build_request_body(&req("SYS", &[], &msgs, false, "high", &cancel), "deepseek-chat");
        let block = &body["messages"][0]["content"][0];
        assert_eq!(block["type"], "thinking");
        assert!(block.get("signature").is_none());

        // A Claude model refuses it, and refuses a message without content.
        let body = build_request_body(&req("SYS", &[], &msgs, false, "high", &cancel), "claude-opus-5-6");
        let messages = body["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0]["content"], json!([{ "type": "text", "text": "a" }]));
    }

    #[test]
    fn sse_stream_captures_thinking_signature_and_tool_use() {
        // A full streamed turn: thinking text + signature_delta, then a tool_use.
        let stream = concat!(
            "data: {\"type\":\"message_start\",\"message\":{}}\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"reasoning\"}}\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig_xyz\"}}\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_9\",\"name\":\"atom_query\",\"input\":{}}}\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"kind\\\":\\\"files\\\"}\"}}\n",
            "data: {\"type\":\"content_block_stop\",\"index\":1}\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"input_tokens\":5,\"output_tokens\":7}}\n",
            "data: {\"type\":\"message_stop\"}\n",
        );
        let cancel = AtomicBool::new(false);
        let mut sink = TestSink::new();
        let result = parse_sse_stream(stream.as_bytes(), &mut sink, &cancel).unwrap();

        assert_eq!(result.stop_reason, "tool_use");
        match &result.content[0] {
            ContentBlock::Thinking { text, signature } => {
                assert_eq!(text, "reasoning");
                assert_eq!(signature, "sig_xyz");
            }
            other => panic!("expected thinking block, got {other:?}"),
        }
        match &result.content[1] {
            ContentBlock::ToolUse { id, name, input } => {
                assert_eq!(id, "tu_9");
                assert_eq!(name, "atom_query");
                assert_eq!(input["kind"], "files");
            }
            other => panic!("expected tool_use block, got {other:?}"),
        }
    }

    #[test]
    fn sse_stream_aborts_on_cancel() {
        let stream = "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n";
        let cancel = AtomicBool::new(true); // already cancelled
        let mut sink = TestSink::new();
        let err = parse_sse_stream(stream.as_bytes(), &mut sink, &cancel).unwrap_err();
        assert!(matches!(err, ProviderError::Stream(ref m) if m == "cancelled"));
    }

    #[test]
    fn sse_stream_counts_cached_input_once() {
        let stream = concat!(
            "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5,\"cache_creation_input_tokens\":100,\"cache_read_input_tokens\":1000,\"output_tokens\":1}}}\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":7}}\n",
            "data: {\"type\":\"message_stop\"}\n",
        );
        let mut sink = TestSink::new();
        let result = parse_sse_stream(stream.as_bytes(), &mut sink, &AtomicBool::new(false)).unwrap();
        assert_eq!(result.usage, Some((1105, 7)));
        assert!(sink.events.iter().any(|e| matches!(
            e,
            AgentEvent::Usage { input_tokens: 105, output_tokens: 7, cache_read_tokens: Some(1000) }
        )));
    }

    #[test]
    fn sse_stream_that_breaks_off_is_not_a_finished_turn() {
        let cancel = AtomicBool::new(false);
        let stream = "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n";
        let result = parse_sse_stream(stream.as_bytes(), &mut TestSink::new(), &cancel).unwrap();
        assert_eq!(result.stop_reason, INCOMPLETE_STREAM);

        let stream = "data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n";
        let error = parse_sse_stream(stream.as_bytes(), &mut TestSink::new(), &cancel).unwrap_err();
        assert!(error.to_string().contains("Overloaded"), "{error}");
    }

    #[test]
    fn normalize_url_various_inputs() {
        assert_eq!(normalize_anthropic_url("https://api.deepseek.com"), "https://api.deepseek.com/v1/messages");
        assert_eq!(normalize_anthropic_url("https://api.deepseek.com/anthropic"), "https://api.deepseek.com/anthropic/v1/messages");
        assert_eq!(normalize_anthropic_url("https://api.deepseek.com/anthropic/v1/messages"), "https://api.deepseek.com/anthropic/v1/messages");
        assert_eq!(normalize_anthropic_url("https://api.deepseek.com/v1"), "https://api.deepseek.com/v1/messages");
        assert_eq!(normalize_anthropic_url("https://api.anthropic.com/v1/messages"), "https://api.anthropic.com/v1/messages");
    }
}
