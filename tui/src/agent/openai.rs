//! OpenAI-compatible Chat Completions API provider.
//!
//! Supports any OpenAI-compatible endpoint (OpenAI, Azure, Ollama, vLLM, llama.cpp, OpenRouter).
//! The `base_url` is configurable; the path `/v1/chat/completions` is appended, without the `/v1`
//! where the URL ends in a version, unless it is there already.

use super::provider::{
    backoff_delay, interruptible_sleep, is_retryable_status, send_attempts, status_delay, AgentEvent, ContentBlock, EventSink,
    LlmProvider, Message, ModelSettings, ProviderError, TurnRequest, TurnResult, INCOMPLETE_STREAM,
    MAX_SEND_ATTEMPTS,
};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Parse a `Retry-After` header (delta-seconds form) into a duration.
fn retry_after<T>(resp: &ureq::http::Response<T>) -> Option<Duration> {
    let secs: u64 = resp.headers().get("retry-after")?.to_str().ok()?.trim().parse().ok()?;
    Some(Duration::from_secs(secs.min(60)))
}

const DEFAULT_MAX_TOKENS: u32 = 8192;
/// Generous hard backstop for a streamed turn; see the Anthropic provider's
/// `HTTP_TIMEOUT` for rationale. Prompt responsiveness comes from the per-chunk
/// cancel check in [`parse_sse_stream`], not this value.
const HTTP_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Provider for any OpenAI-compatible Chat Completions API.
pub struct OpenAIProvider {
    api_key: String,
    model: String,
    base_url: String,
    settings: ModelSettings,
    /// Set when the endpoint refused `reasoning_effort`, which not every model takes.
    without_effort: AtomicBool,
    /// Set when it refused [`REASONING_MAX_TOKENS`].
    short: AtomicBool,
}

impl OpenAIProvider {
    pub fn new(api_key: String, model: String, base_url: Option<String>) -> Self {
        let base_url = base_url.unwrap_or_else(|| "https://api.openai.com".into());
        let base_url = normalize_base_url(&base_url);
        let settings = ModelSettings { model: model.clone(), ..Default::default() };
        OpenAIProvider { api_key, model, base_url, settings, without_effort: AtomicBool::new(false), short: AtomicBool::new(false) }
    }

    pub fn with_settings(mut self, settings: ModelSettings) -> Self {
        self.settings = settings;
        self
    }
}

/// The address of the chat completions. A base that ends in a version, such as `/v1` or the `/v4` of
/// z.ai, gets no second one.
fn normalize_base_url(url: &str) -> String {
    let url = url.trim_end_matches('/');
    let last = url.rsplit('/').next().unwrap_or_default();
    let versioned = last.strip_prefix('v').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if url.ends_with("/chat/completions") {
        url.to_string()
    } else if versioned {
        format!("{url}/chat/completions")
    } else {
        format!("{url}/v1/chat/completions")
    }
}

impl LlmProvider for OpenAIProvider {
    fn settings(&self) -> &ModelSettings {
        &self.settings
    }

    fn stream_turn(&self, req: &TurnRequest, sink: &mut dyn EventSink) -> Result<TurnResult, ProviderError> {
        let mut body = build_request_body(req, &self.model);
        if self.without_effort.load(Ordering::Relaxed) {
            remove_effort(&mut body);
        }
        if self.short.load(Ordering::Relaxed) {
            body[MAX_TOKENS] = json!(asked_tokens(req));
        }
        let mut body_bytes = serde_json::to_vec(&body).map_err(|e| ProviderError::Protocol(e.to_string()))?;

        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(HTTP_TIMEOUT))
            .http_status_as_error(false)
            .build()
            .into();
        // Send with bounded retry on transient failures — see the Anthropic
        // provider for rationale.
        let mut attempt = 0;
        let resp = loop {
            attempt += 1;
            if req.cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(ProviderError::Stream("cancelled".into()));
            }
            match agent
                .post(&self.base_url)
                .header("authorization", &format!("Bearer {}", self.api_key))
                .header("content-type", "application/json")
                .send(&body_bytes)
            {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    if status == 400 {
                        let text = resp.body_mut().read_to_string().unwrap_or_default();
                        if text.contains("max_tokens") && body[MAX_TOKENS] != json!(asked_tokens(req)) {
                            self.short.store(true, Ordering::Relaxed);
                            body[MAX_TOKENS] = json!(asked_tokens(req));
                        } else if text.contains("reasoning") && body.get(EFFORT).is_some() {
                            self.without_effort.store(true, Ordering::Relaxed);
                            remove_effort(&mut body);
                        } else {
                            return Err(ProviderError::Api { status, body: text });
                        }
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

/// How much a model reasons before it answers.
const EFFORT: &str = "reasoning_effort";

const MAX_TOKENS: &str = "max_tokens";

/// The output limit from the effort `high` on. Reasoning counts as output, and at such an effort it can take more
/// than the answer is allowed to.
const REASONING_MAX_TOKENS: u32 = 128_000;

fn asked_tokens(req: &TurnRequest) -> u32 {
    req.max_tokens.max(DEFAULT_MAX_TOKENS)
}

fn remove_effort(body: &mut Value) {
    if let Some(body) = body.as_object_mut() {
        body.remove(EFFORT);
    }
}

/// Build the JSON request body for the OpenAI Chat Completions API.
pub(super) fn build_request_body(req: &TurnRequest, model: &str) -> Value {
    let mut body = serde_json::Map::new();

    body.insert("model".into(), json!(req.model.unwrap_or(model)));
    let reasons = !req.no_thinking && matches!(req.effort, "high" | "xhigh" | "max");
    body.insert(MAX_TOKENS.into(), json!(if reasons { asked_tokens(req).max(REASONING_MAX_TOKENS) } else { asked_tokens(req) }));
    body.insert("stream".into(), json!(true));
    // Without it some models reason until their output limit is reached, and nothing of that is an answer.
    let effort = if req.no_thinking { "none" } else if req.effort.is_empty() { "medium" } else { req.effort };
    body.insert(EFFORT.into(), json!(effort));

    // Tools: convert from generic JSON Schema to OpenAI's function format.
    let tools: Vec<Value> = req.tools.iter().map(|t| {
        json!({
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t.get("description").and_then(|d| d.as_str()).unwrap_or(""),
                "parameters": t.get("input_schema").or_else(|| t.get("schema")).cloned().unwrap_or(json!({"type":"object","properties":{}}))
            }
        })
    }).collect();
    if !tools.is_empty() {
        body.insert("tools".into(), json!(tools));
    }

    // Messages: convert internal transcript to OpenAI format. The system prompt
    // is delivered as the first `system`-role message (OpenAI's convention) —
    // without this the grounding rule, atom summary, and DSL cheat-sheet are
    // silently dropped on the OpenAI-compatible path.
    let mut messages: Vec<Value> = Vec::with_capacity(req.messages.len() + 1);
    if !req.system.is_empty() {
        messages.push(json!({ "role": "system", "content": req.system }));
    }
    messages.extend(req.messages.iter().map(message_to_openai));
    body.insert("messages".into(), json!(messages));

    Value::Object(body)
}

/// Convert an internal Message to the OpenAI Chat Completions wire format.
fn message_to_openai(msg: &Message) -> Value {
    let mut obj = serde_json::Map::new();

    match msg.role.as_str() {
        "system" => {
            obj.insert("role".into(), json!("system"));
            let text = msg.content.iter().filter_map(|b| match b {
                ContentBlock::Text(t) => Some(t.as_str()),
                _ => None,
            }).collect::<Vec<_>>().join("\n");
            obj.insert("content".into(), json!(text));
        }
        "assistant" => {
            obj.insert("role".into(), json!("assistant"));
            let text = msg.content.iter().filter_map(|b| match b {
                ContentBlock::Text(t) => Some(t.as_str()),
                _ => None,
            }).collect::<Vec<_>>().join("");
            obj.insert("content".into(), json!(if text.is_empty() { None::<String> } else { Some(text) }));

            let tool_calls: Vec<Value> = msg.content.iter().filter_map(|b| match b {
                ContentBlock::ToolUse { id, name, input } => Some(json!({
                    "id": id,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": input.to_string(),
                    }
                })),
                _ => None,
            }).collect();
            if !tool_calls.is_empty() {
                obj.insert("tool_calls".into(), json!(tool_calls));
                // A model that reasoned before a call goes on from there, and starts over without it. Only an
                // endpoint that sends reasoning gets any.
                let thought: String = msg.content.iter().filter_map(|b| match b {
                    ContentBlock::Thinking { text, .. } => Some(text.as_str()),
                    _ => None,
                }).collect();
                if !thought.is_empty() {
                    obj.insert("reasoning_content".into(), json!(thought));
                }
            }
        }
        "tool_result" => {
            obj.insert("role".into(), json!("tool"));
            let text = msg.content.iter().filter_map(|b| match b {
                ContentBlock::Text(t) => Some(t.as_str()),
                _ => None,
            }).collect::<Vec<_>>().join("\n");
            // OpenAI's tool role has no `is_error` field, so signal failures
            // in-band — otherwise the model can't tell a failed call from an
            // empty success and won't self-correct.
            let content = if msg.is_error { format!("ERROR: {text}") } else { text };
            obj.insert("content".into(), json!(content));
            obj.insert("tool_call_id".into(), json!(msg.tool_call_id));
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
// SSE stream parsing (OpenAI format)
// ---------------------------------------------------------------------------

// OpenAI sends lines like:
//   data: {"id":"...","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"Hello"},"finish_reason":null}]}
//   data: {"id":"...","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":" World"},"finish_reason":null}]}
//   data: {"id":"...","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_xxx","type":"function","function":{"name":"tool","arguments":""}}]},"finish_reason":null}]}
//   data: {"id":"...","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}
//   data: [DONE]

/// Accumulated state for building a tool call from streaming deltas.
#[derive(Debug, Default)]
struct ToolCallAccum {
    id: String,
    name: String,
    arguments: String,
}

/// Parse the SSE stream from an OpenAI-compatible streaming response.
fn parse_sse_stream<R: Read>(
    reader: R,
    sink: &mut dyn EventSink,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<TurnResult, ProviderError> {
    use std::sync::atomic::Ordering;
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();

    let (mut full_text, mut reasoning) = (String::new(), String::new());
    // Tool calls keyed by index (as returned by the API).
    let mut tool_calls: Vec<ToolCallAccum> = Vec::new();
    let mut stop_reason = String::new();
    let mut usage = None;
    let mut done = false;

    loop {
        // Cooperative cancellation — see the Anthropic provider for rationale.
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

        // End-of-stream marker.
        if trimmed == "data: [DONE]" {
            done = true;
            break;
        }

        let Some(data) = trimmed.strip_prefix("data: ") else {
            continue;
        };

        let chunk: Value = serde_json::from_str(data)
            .map_err(|e| ProviderError::Stream(format!("invalid JSON in SSE: {e}")))?;
        if let Some(error) = chunk.get("error").filter(|e| !e.is_null()) {
            return Err(ProviderError::Stream(error.to_string()));
        }

        let empty: Vec<Value> = Vec::new();
        let choices = chunk["choices"].as_array().unwrap_or(&empty);
        for choice in choices {
            let delta = &choice["delta"];
            let finish = choice["finish_reason"].as_str();

            // Reasoning, which endpoints name in two ways.
            if let Some(thought) = ["reasoning_content", "reasoning"].iter().find_map(|k| delta[*k].as_str()).filter(|t| !t.is_empty()) {
                reasoning.push_str(thought);
                sink.emit(AgentEvent::ThinkingDelta(thought.to_string()));
            }

            // Content delta.
            if let Some(content) = delta.get("content").and_then(Value::as_str) {
                full_text.push_str(content);
                sink.emit(AgentEvent::TextDelta(content.to_string()));
            }

            // Role announcement (first chunk of an assistant turn).
            if let Some(role) = delta.get("role").and_then(Value::as_str)
                && role == "assistant" {
                    // Role marker; no text content yet.
                }

            // Tool calls delta.
            if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                for tc in tcs {
                    let idx = tc.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                    while tool_calls.len() <= idx {
                        tool_calls.push(ToolCallAccum::default());
                    }
                    if let Some(id) = tc.get("id").and_then(Value::as_str) {
                        tool_calls[idx].id = id.to_string();
                    }
                    if let Some(func) = tc.get("function") {
                        if let Some(name) = func.get("name").and_then(Value::as_str) {
                            tool_calls[idx].name = name.to_string();
                        }
                        if let Some(args) = func.get("arguments").and_then(Value::as_str) {
                            tool_calls[idx].arguments.push_str(args);
                        }
                    }
                }
            }

            // Finish reason.
            if let Some(reason) = finish
                && !reason.is_empty() && reason != "null" {
                    stop_reason = reason.to_string();
                    sink.emit(AgentEvent::StopReason(stop_reason.clone()));
                }
        }

        // Usage info (may appear in the final chunk for some providers).
        if let Some(u) = chunk.get("usage").filter(|u| u.is_object()) {
            let prompt_tokens = u.get("prompt_tokens").and_then(Value::as_u64).unwrap_or(0) as u32;
            // The prompt count includes what came from the cache, which costs less.
            let cached = u.pointer("/prompt_tokens_details/cached_tokens").and_then(Value::as_u64);
            let cached = cached.map(|c| (c as u32).min(prompt_tokens));
            let output_tokens = u.get("completion_tokens").and_then(Value::as_u64).unwrap_or(0) as u32;
            usage = Some((prompt_tokens, output_tokens));
            sink.emit(AgentEvent::Usage {
                input_tokens: prompt_tokens - cached.unwrap_or(0),
                output_tokens,
                cache_read_tokens: cached,
            });
        }
    }

    // Build content blocks from accumulated text and tool calls.
    let mut content: Vec<ContentBlock> = Vec::new();

    if !reasoning.is_empty() {
        content.push(ContentBlock::Thinking { text: reasoning, signature: String::new() });
    }
    if !full_text.is_empty() {
        content.push(ContentBlock::Text(full_text));
    }

    for tc in &tool_calls {
        let parsed_input: Value = super::call_arguments(&tc.arguments);
        let input_for_event = parsed_input.clone();
        content.push(ContentBlock::ToolUse {
            id: tc.id.clone(),
            name: tc.name.clone(),
            input: parsed_input,
        });
        sink.emit(AgentEvent::ToolCall {
            id: tc.id.clone(),
            name: tc.name.clone(),
            input: input_for_event,
        });
    }

    // Some servers never send a finish reason. The end marker then says the reply is complete.
    if stop_reason.is_empty() {
        stop_reason = match (done, tool_calls.is_empty()) {
            (false, _) => INCOMPLETE_STREAM.into(),
            (true, true) => "stop".into(),
            (true, false) => "tool_calls".into(),
        };
    }

    Ok(TurnResult { content, stop_reason, usage })
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn request_body_prepends_system_prompt() {
        // Regression for §1.2: the OpenAI path previously dropped the system
        // prompt entirely.
        use super::super::provider::Message;
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let msgs = vec![Message::user("hello")];
        let req = TurnRequest {
            system: "GROUNDING RULES",
            tools: &[],
            messages: &msgs,
            max_tokens: 16000,
            no_thinking: false,
            effort: "high",
            model: None,
            cancel: &cancel,
        };
        let body = build_request_body(&req, "gpt-4o");
        let messages = body["messages"].as_array().unwrap();
        assert_eq!(body["reasoning_effort"], "high");
        assert_eq!(body["max_tokens"], 128_000);
        assert_eq!(messages[0]["role"], "system");
        assert_eq!(messages[0]["content"], "GROUNDING RULES");
        assert_eq!(messages[1]["role"], "user");
    }

    #[test]
    fn request_body_omits_empty_system_prompt() {
        use super::super::provider::Message;
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let msgs = vec![Message::user("hello")];
        let req = TurnRequest {
            system: "",
            tools: &[],
            messages: &msgs,
            max_tokens: 16000,
            no_thinking: false,
            effort: "",
            model: None,
            cancel: &cancel,
        };
        let body = build_request_body(&req, "gpt-4o");
        assert_eq!(body["messages"][0]["role"], "user");
        assert_eq!(body["reasoning_effort"], "medium");
        assert_eq!(body["max_tokens"], 16000);
        let body = build_request_body(&TurnRequest { no_thinking: true, ..req }, "gpt-4o");
        assert_eq!(body["reasoning_effort"], "none");
    }

    #[test]
    fn the_reasoning_before_a_call_is_kept_and_sent_back() {
        struct Thoughts(String);
        impl EventSink for Thoughts {
            fn emit(&mut self, event: AgentEvent) {
                if let AgentEvent::ThinkingDelta(t) = event {
                    self.0.push_str(&t);
                }
            }
        }
        let stream = [
            r#"data: {"choices":[{"index":0,"delta":{"reasoning_content":"first "}}]}"#,
            r#"data: {"choices":[{"index":0,"delta":{"reasoning_content":"look"}}]}"#,
            r#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","function":{"name":"read_file","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#,
            "data: [DONE]\n",
        ]
        .join("\n\n");
        let mut sink = Thoughts(String::new());
        let result = parse_sse_stream(stream.as_bytes(), &mut sink, &AtomicBool::new(false)).unwrap();
        assert_eq!(sink.0, "first look");
        let sent = message_to_openai(&Message::assistant(result.content));
        assert_eq!((sent["reasoning_content"].as_str(), sent["content"].is_null()), (Some("first look"), true));
        // An answer without a call ends the thought.
        let answer = vec![ContentBlock::Thinking { text: "t".into(), signature: String::new() }, ContentBlock::Text("a".into())];
        assert!(message_to_openai(&Message::assistant(answer)).get("reasoning_content").is_none());
    }

    #[test]
    fn an_endpoint_that_refuses_the_effort_or_the_length_is_asked_without_it() {
        use super::super::provider::Message;
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}/v1", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for _ in 0..4 {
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
                let (has, long) = (body.get("reasoning_effort").is_some(), body["max_tokens"] == 128_000);
                asked.push((long, has));
                let (status, text) = if long {
                    ("400 Bad Request", "{\"error\":\"max_tokens is too large\"}".to_string())
                } else if has {
                    ("400 Bad Request", "{\"error\":\"unknown parameter reasoning_effort\"}".to_string())
                } else {
                    ("200 OK", "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\n".to_string())
                };
                write!(stream, "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}", text.len()).unwrap();
            }
            asked
        });
        struct Silent;
        impl EventSink for Silent {
            fn emit(&mut self, _: AgentEvent) {}
        }
        let provider = OpenAIProvider::new("key".into(), "m".into(), Some(address));
        let cancel = AtomicBool::new(false);
        let messages = vec![Message::user("hello")];
        let req = TurnRequest { system: "", tools: &[], messages: &messages, max_tokens: 100, no_thinking: false, effort: "max", model: None, cancel: &cancel };
        for _ in 0..2 {
            assert!(provider.stream_turn(&req, &mut Silent).is_ok());
        }
        assert_eq!(server.join().unwrap(), [(true, true), (false, true), (false, false), (false, false)]);
    }

    #[test]
    fn normalize_base_url_handles_various_inputs() {
        assert_eq!(normalize_base_url("https://api.openai.com"), "https://api.openai.com/v1/chat/completions");
        assert_eq!(normalize_base_url("https://api.openai.com/v1"), "https://api.openai.com/v1/chat/completions");
        assert_eq!(normalize_base_url("https://api.openai.com/v1/"), "https://api.openai.com/v1/chat/completions");
        assert_eq!(normalize_base_url("https://api.openai.com/v1/chat/completions"), "https://api.openai.com/v1/chat/completions");
        assert_eq!(normalize_base_url("http://localhost:11434/v1"), "http://localhost:11434/v1/chat/completions");
        // Non-`/v1` gateways: an explicit completions path is respected as-is.
        assert_eq!(normalize_base_url("https://api.z.ai/api/coding/paas/v4/chat/completions"), "https://api.z.ai/api/coding/paas/v4/chat/completions");
        assert_eq!(normalize_base_url("https://example.com/vllm"), "https://example.com/vllm/v1/chat/completions");
        // So is a base with a version of its own, and a name that only begins with a v is none.
        assert_eq!(normalize_base_url("https://api.z.ai/api/coding/paas/v4"), "https://api.z.ai/api/coding/paas/v4/chat/completions");
    }

    #[test]
    fn parse_openai_sse_content_delta() {
        let data = "data: {\"id\":\"1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hello\"},\"finish_reason\":null}]}\n";
        let reader = data.as_bytes();
        let mut sink = TestSink::new();
        let result = parse_sse_stream(reader, &mut sink, &std::sync::atomic::AtomicBool::new(false)).unwrap();
        assert!(sink.events.iter().any(|e| matches!(e, AgentEvent::TextDelta(t) if t == "Hello")));
        assert_eq!(result.content.len(), 1);
        if let ContentBlock::Text(t) = &result.content[0] {
            assert_eq!(t, "Hello");
        } else {
            panic!("expected text block");
        }
    }

    #[test]
    fn parse_openai_sse_tool_call() {
        let stream = format!(
            "data: {}\ndata: {}\ndata: {}\n",
            r#"{"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":null,"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"atom_query","arguments":""}}]},"finish_reason":null}]}"#,
            r#"{"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"kind\":\"files\"}"}}]},"finish_reason":null}]}"#,
            r#"{"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#,
        );
        let reader = stream.as_bytes();
        let mut sink = TestSink::new();
        let result = parse_sse_stream(reader, &mut sink, &std::sync::atomic::AtomicBool::new(false)).unwrap();
        assert_eq!(result.stop_reason, "tool_calls");
        assert_eq!(result.content.len(), 1);
        if let ContentBlock::ToolUse { id, name, input } = &result.content[0] {
            assert_eq!(id, "call_1");
            assert_eq!(name, "atom_query");
            assert_eq!(input["kind"], "files");
        } else {
            panic!("expected tool_use block");
        }
    }

    #[test]
    fn cached_input_is_counted_apart() {
        let stream = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"}}],\"usage\":null}\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":7,\"prompt_tokens_details\":{\"cached_tokens\":80}}}\n",
            "data: [DONE]\n",
        );
        let mut sink = TestSink::new();
        let result =
            parse_sse_stream(stream.as_bytes(), &mut sink, &std::sync::atomic::AtomicBool::new(false)).unwrap();
        assert_eq!(result.usage, Some((100, 7)));
        let counts: Vec<_> = sink
            .events
            .iter()
            .filter_map(|e| match e {
                AgentEvent::Usage { input_tokens, output_tokens, cache_read_tokens } => {
                    Some((*input_tokens, *output_tokens, *cache_read_tokens))
                }
                _ => None,
            })
            .collect();
        assert_eq!(counts, [(20, 7, Some(80))]);
    }

    #[test]
    fn parse_openai_sse_done_marker_stops() {
        let data = "data: [DONE]\n";
        let reader = data.as_bytes();
        let mut sink = TestSink::new();
        let result = parse_sse_stream(reader, &mut sink, &std::sync::atomic::AtomicBool::new(false)).unwrap();
        assert!(result.content.is_empty());
    }

    #[test]
    fn parse_openai_sse_accumulates_text_across_chunks() {
        let stream = "data: {\"id\":\"1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"},\"finish_reason\":null}]}\n\
                       data: {\"id\":\"1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hello\"},\"finish_reason\":null}]}\n\
                       data: {\"id\":\"1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\" World\"},\"finish_reason\":null}]}\n\
                       data: {\"id\":\"1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n";
        let reader = stream.as_bytes();
        let mut sink = TestSink::new();
        let result = parse_sse_stream(reader, &mut sink, &std::sync::atomic::AtomicBool::new(false)).unwrap();
        assert_eq!(result.content.len(), 1);
        if let ContentBlock::Text(t) = &result.content[0] {
            assert_eq!(t, "Hello World");
        } else {
            panic!("expected text block");
        }
    }
}
