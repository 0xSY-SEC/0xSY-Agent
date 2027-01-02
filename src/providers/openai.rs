//! OpenAI-compatible Chat Completions provider (`POST {base}/v1/chat/completions`).
//!
//! Implements [`LlmProvider`] on top of `reqwest` (streaming via `Response::chunk()` +
//! incremental SSE decoding, no `reqwest/stream` feature needed) while producing the same
//! `anthropic::types::messages::Message` return type and streaming callbacks as
//! [`super::llm::LlmClient`], so `agent_loop`, compaction and subagents consume it unchanged.

use super::llm::{
    CANCELLED_REQUEST_ERROR, LlmError, LlmFactory, LlmProvider, LlmRetryConfig, LlmRetryNotice,
    LlmTurnRequest, LlmTurnResponse, MAX_RETRY_AFTER_MS, RETRY_PHASE_FALLBACK, RETRY_PHASE_RETRY,
    ReplayGuard, RetrySleepFn, TextCallback, ThinkingCallback, is_cancel_requested, record_success,
    sleep_with_cancel, wait_for_cancel,
};
use crate::config::Config;
use crate::prompts::SystemPrompt;
use anthropic::types::messages::{Message, MessageParam, ToolUnion};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Model id prefix that routes a model to OpenAI (stripped before calling OpenAI).
pub const OPENAI_MODEL_PREFIX: &str = "openai/";
/// Default OpenAI API base URL used when neither OpenAI settings nor `OPENAI_BASE_URL` is set.
pub const DEFAULT_OPENAI_BASE_URL: &str = "https://api.openai.com/v1";
/// Maximum response body bytes read for error previews.
const ERROR_BODY_READ_CAP: usize = 16 * 1024;
/// Maximum bytes accepted for a non-streaming JSON response body.
pub const MAX_JSON_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum bytes accepted for one streamed SSE response (protects against runaway gateways).
pub const MAX_SSE_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum characters of response body included in error messages.
const ERROR_BODY_DISPLAY_CHARS: usize = 500;
/// Connect timeout for OpenAI HTTP clients.
pub const OPENAI_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Legacy total-request timeout constant. Retained for API compatibility only: it is NOT
/// applied to OpenAI HTTP clients because a total request timeout would abort healthy long
/// streaming responses (A-02); liveness is enforced by connect timeout + per-chunk idle
/// timeouts instead.
pub const OPENAI_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Default idle timeout while waiting for response headers / the next streamed chunk.
pub const OPENAI_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

fn default_retry_sleep() -> RetrySleepFn {
    std::sync::Arc::new(|delay_ms| {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        })
    })
}

/// Resolve the OpenAI API key: non-blank `OPENAI_API_KEY` env value first, then the
/// OpenAI-specific settings value (`openai_api_key`). Never falls back to `cfg.api_key` /
/// `ANTHROPIC_API_KEY`. Returns `None` when neither is present.
pub fn resolve_openai_api_key(env_key: Option<&str>, cfg_key: Option<&str>) -> Option<String> {
    env_key
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .or_else(|| cfg_key.map(str::trim).filter(|k| !k.is_empty()))
        .map(str::to_string)
}

/// Strip an optional `openai/` routing prefix (and surrounding whitespace) from a model id.
pub fn strip_openai_prefix(model: &str) -> String {
    let trimmed = model.trim();
    trimmed
        .strip_prefix(OPENAI_MODEL_PREFIX)
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}

/// Resolve the OpenAI base URL (without trailing `/`) from OpenAI settings and
/// `OPENAI_BASE_URL`.
///
/// Non-empty env wins; OpenAI settings (`openai_base_url`) fills in; otherwise
/// [`DEFAULT_OPENAI_BASE_URL`]. Never reads the Anthropic `base_url` / `ANTHROPIC_BASE_URL`
/// channel.
pub fn resolve_openai_base_url(cfg_base_url: Option<&str>, env_base_url: Option<&str>) -> String {
    for candidate in [env_base_url, cfg_base_url].into_iter().flatten() {
        let trimmed = candidate.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    DEFAULT_OPENAI_BASE_URL.to_string()
}

/// Resolve the endpoint + API key for an OpenAI client. Only `OPENAI_BASE_URL` /
/// `OPENAI_API_KEY` (environment) and the OpenAI-specific `cfg.openai_base_url` /
/// `cfg.openai_api_key` settings are consulted; Anthropic credentials are never inherited.
/// A missing key is a clear configuration error instead of falling back to `ANTHROPIC_API_KEY`.
pub fn resolve_openai_config<F>(cfg: &Config, env: &F) -> Result<(String, String), LlmError>
where
    F: Fn(&str) -> Option<String>,
{
    let env_base = env("OPENAI_BASE_URL");
    let env_key = env("OPENAI_API_KEY");
    let base_url = resolve_openai_base_url(cfg.openai_base_url.as_deref(), env_base.as_deref());
    let api_key = resolve_openai_api_key(env_key.as_deref(), cfg.openai_api_key.as_deref())
        .ok_or_else(|| {
            LlmError::new(
                "OpenAI API key is not configured: set OPENAI_API_KEY or settings `openai_api_key`                  (the Anthropic API key is never used for OpenAI requests)",
            )
        })?;
    Ok((base_url, api_key))
}

fn build_openai_http_client() -> Result<reqwest::Client, LlmError> {
    // No total `.timeout()` here: it bounds the whole response body read and would abort a
    // healthy long-lived SSE stream (A-02). Connect timeout handles unreachable endpoints;
    // response headers, every stream chunk and error-body reads have their own idle timeouts
    // in `attempt_stream` / the response consumers.
    reqwest::Client::builder()
        .connect_timeout(OPENAI_CONNECT_TIMEOUT)
        .build()
        .map_err(|err| LlmError::new(format!("failed to initialize OpenAI HTTP client: {err}")))
}

/// Build the chat completions endpoint URL from a base URL.
///
/// * already ends with `/chat/completions` → unchanged;
/// * ends with `/v1` (trailing `/` tolerated) → `<base>/chat/completions`;
/// * non-empty custom path (e.g. `http://x/custom`) → `<base>/chat/completions`;
/// * bare origin (e.g. `http://x`) → `<base>/v1/chat/completions`.
pub fn chat_completions_url(base_url: &str) -> String {
    let base = base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return format!("{DEFAULT_OPENAI_BASE_URL}/chat/completions");
    }
    if base.ends_with("/chat/completions") {
        return base.to_string();
    }
    if base.ends_with("/v1") {
        return format!("{base}/chat/completions");
    }
    let after_authority = base
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(base);
    let has_custom_path = after_authority.contains('/');
    if has_custom_path {
        format!("{base}/chat/completions")
    } else {
        format!("{base}/v1/chat/completions")
    }
}

/// Map an agent reasoning effort (`none` / `minimal` / `low` / `medium` / `high` / `xhigh` /
/// `max` / custom) to OpenAI's `reasoning_effort` value. `None` and `"none"` yield `None`.
pub fn map_reasoning_effort(effort: Option<&str>) -> Option<String> {
    let raw = effort?.trim();
    if raw.is_empty() {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    match lower.as_str() {
        "none" => None,
        "minimal" | "low" => Some("low".to_string()),
        "medium" => Some("medium".to_string()),
        "high" | "xhigh" | "max" => Some("high".to_string()),
        other => Some(other.to_string()),
    }
}

/// Flatten [`SystemPrompt`] static + dynamic sections into plain text (skips the boundary
/// sentinel, matching `system_prompt_to_blocks` section order).
pub fn system_prompt_text(system: &SystemPrompt) -> String {
    let (static_sections, dynamic_sections) = system.split_at_boundary();
    let mut parts: Vec<&str> = Vec::with_capacity(static_sections.len() + dynamic_sections.len());
    for section in static_sections.iter().chain(dynamic_sections.iter()) {
        if !section.trim().is_empty() {
            parts.push(section.as_str());
        }
    }
    parts.join("\n\n")
}

/// Convert an Anthropic image block JSON (`{"type":"image","source":...}`) into an OpenAI
/// `image_url` content part when it carries a base64 payload or URL.
fn image_block_to_openai_part(block: &Value) -> Option<Value> {
    let source = block.get("source")?;
    let url = match source.get("type").and_then(Value::as_str) {
        Some("base64") => {
            let media_type = source
                .get("media_type")
                .and_then(Value::as_str)
                .unwrap_or("image/png");
            let data = source.get("data").and_then(Value::as_str)?;
            format!("data:{media_type};base64,{data}")
        }
        Some("url") => source.get("url").and_then(Value::as_str)?.to_string(),
        _ => return None,
    };
    Some(json!({"type": "image_url", "image_url": {"url": url}}))
}

/// Extract text from a string-or-blocks Anthropic `content` JSON value (ignores non-text).
fn collect_text_from_content(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(blocks)) => {
            let mut out = String::new();
            for block in blocks {
                if block.get("type").and_then(Value::as_str) == Some("text") {
                    if let Some(text) = block.get("text").and_then(Value::as_str) {
                        out.push_str(text);
                    }
                }
            }
            out
        }
        _ => String::new(),
    }
}

struct ToolResultParts {
    text: String,
    image_parts: Vec<Value>,
}

fn tool_result_parts(block: &Value) -> ToolResultParts {
    let text = collect_text_from_content(block.get("content"));
    let mut image_parts = Vec::new();
    if let Some(Value::Array(items)) = block.get("content") {
        for item in items {
            if item.get("type").and_then(Value::as_str) == Some("image") {
                if let Some(part) = image_block_to_openai_part(item) {
                    image_parts.push(part);
                }
            }
        }
    }
    ToolResultParts { text, image_parts }
}

/// Build a `role:"user"` message from non-tool text/image parts.
/// Pure text (no images) is merged into a plain string for maximum gateway compatibility.
fn build_user_content_message(text: &str, image_parts: &[Value]) -> Value {
    if image_parts.is_empty() {
        json!({"role": "user", "content": text})
    } else {
        let mut parts = Vec::with_capacity(image_parts.len() + 1);
        if !text.is_empty() {
            parts.push(json!({"type": "text", "text": text}));
        }
        parts.extend(image_parts.iter().cloned());
        json!({"role": "user", "content": parts})
    }
}

fn push_user_message(out: &mut Vec<Value>, blocks: &[Value]) {
    let mut text = String::new();
    let mut image_parts = Vec::new();
    for block in blocks {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(t) = block.get("text").and_then(Value::as_str) {
                    text.push_str(t);
                }
            }
            Some("image") => {
                if let Some(part) = image_block_to_openai_part(block) {
                    image_parts.push(part);
                }
            }
            _ => {}
        }
    }
    out.push(build_user_content_message(&text, &image_parts));
}

fn convert_user_message(content: Option<&Value>, out: &mut Vec<Value>) {
    match content {
        Some(Value::String(text)) => {
            out.push(json!({"role": "user", "content": text}));
        }
        Some(Value::Array(blocks)) => {
            // OpenAI requires tool messages to immediately follow the assistant tool_calls
            // turn: emit all `role:"tool"` messages contiguously first, then any tool-result
            // image follow-up messages, then remaining user text/images.
            let mut tool_messages: Vec<Value> = Vec::new();
            let mut tool_image_messages: Vec<Value> = Vec::new();
            let mut remaining_blocks: Vec<Value> = Vec::new();

            for block in blocks {
                match block.get("type").and_then(Value::as_str) {
                    Some("tool_result") => {
                        let tool_use_id = block
                            .get("tool_use_id")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let parts = tool_result_parts(block);
                        tool_messages.push(json!({
                            "role": "tool",
                            "tool_call_id": tool_use_id,
                            "content": parts.text,
                        }));
                        if !parts.image_parts.is_empty() {
                            let mut parts_content = Vec::with_capacity(parts.image_parts.len() + 1);
                            parts_content.push(json!({
                                "type": "text",
                                "text": format!("[Tool result image for {tool_use_id}]"),
                            }));
                            parts_content.extend(parts.image_parts);
                            tool_image_messages.push(json!({
                                "role": "user",
                                "content": parts_content,
                            }));
                        }
                    }
                    _ => remaining_blocks.push(block.clone()),
                }
            }

            out.extend(tool_messages);
            out.extend(tool_image_messages);

            if !remaining_blocks.is_empty() {
                push_user_message(out, &remaining_blocks);
            }
        }
        _ => {
            out.push(json!({"role": "user", "content": ""}));
        }
    }
}

fn convert_assistant_message(content: Option<&Value>, out: &mut Vec<Value>) {
    let mut text = String::new();
    let mut tool_calls = Vec::new();
    match content {
        Some(Value::String(s)) => text.push_str(s),
        Some(Value::Array(blocks)) => {
            for block in blocks {
                match block.get("type").and_then(Value::as_str) {
                    Some("text") => {
                        if let Some(t) = block.get("text").and_then(Value::as_str) {
                            text.push_str(t);
                        }
                    }
                    Some("tool_use") => {
                        let id = block.get("id").and_then(Value::as_str).unwrap_or("");
                        let name = block.get("name").and_then(Value::as_str).unwrap_or("");
                        let input = block.get("input").cloned().unwrap_or_else(|| json!({}));
                        let arguments = if input.is_null() {
                            "{}".to_string()
                        } else {
                            serde_json::to_string(&input).unwrap_or_else(|_| "{}".to_string())
                        };
                        tool_calls.push(json!({
                            "id": id,
                            "type": "function",
                            "function": {
                                "name": name,
                                "arguments": arguments,
                            },
                        }));
                    }
                    // thinking / redacted_thinking blocks are not replayed to OpenAI.
                    _ => {}
                }
            }
        }
        _ => {}
    }

    let content_value = if text.is_empty() && !tool_calls.is_empty() {
        Value::Null
    } else {
        Value::String(text)
    };
    let mut message = serde_json::Map::new();
    message.insert("role".to_string(), Value::String("assistant".to_string()));
    message.insert("content".to_string(), content_value);
    if !tool_calls.is_empty() {
        message.insert("tool_calls".to_string(), Value::Array(tool_calls));
    }
    out.push(Value::Object(message));
}

/// Convert Anthropic `system` + `MessageParam` history into OpenAI chat `messages`.
pub fn messages_to_openai(system: &SystemPrompt, messages: &[MessageParam]) -> Vec<Value> {
    let mut out = Vec::new();
    let system_text = system_prompt_text(system);
    if !system_text.trim().is_empty() {
        out.push(json!({"role": "system", "content": system_text}));
    }

    for message in messages {
        let value = serde_json::to_value(message).unwrap_or(Value::Null);
        let role = value.get("role").and_then(Value::as_str).unwrap_or("user");
        let content = value.get("content");
        match role {
            "assistant" => convert_assistant_message(content, &mut out),
            "system" => {
                let text = collect_text_from_content(content);
                out.push(json!({"role": "system", "content": text}));
            }
            // `user` and any unknown roles use user/tool conversion.
            _ => convert_user_message(content, &mut out),
        }
    }
    out
}

/// Convert Anthropic `ToolUnion` list into OpenAI `tools` entries (custom function tools).
pub fn tools_to_openai(tools: &[ToolUnion]) -> Vec<Value> {
    let mut out = Vec::new();
    for tool in tools {
        if let ToolUnion::Custom(custom) = tool {
            let mut function = serde_json::Map::new();
            function.insert("name".to_string(), Value::String(custom.name.clone()));
            if let Some(description) = custom.description.as_deref().filter(|d| !d.is_empty()) {
                function.insert("description".to_string(), Value::String(description.to_string()));
            }
            let parameters =
                serde_json::to_value(&custom.input_schema).unwrap_or_else(|_| json!({"type": "object"}));
            function.insert("parameters".to_string(), parameters);
            out.push(json!({"type": "function", "function": Value::Object(function)}));
        }
    }
    out
}

/// Build the OpenAI Chat Completions JSON request body (always `stream: true` with
/// `stream_options.include_usage: true`).
pub fn build_chat_request_body(
    model: &str,
    max_tokens: i64,
    system: &SystemPrompt,
    messages: &[MessageParam],
    tools: &[ToolUnion],
    reasoning_effort: Option<&str>,
) -> Value {
    let mut body = serde_json::Map::new();
    body.insert("model".to_string(), Value::String(strip_openai_prefix(model)));
    body.insert("max_tokens".to_string(), json!(max_tokens.max(1)));
    body.insert(
        "messages".to_string(),
        Value::Array(messages_to_openai(system, messages)),
    );
    body.insert("stream".to_string(), Value::Bool(true));
    body.insert("stream_options".to_string(), json!({"include_usage": true}));

    let openai_tools = tools_to_openai(tools);
    if !openai_tools.is_empty() {
        body.insert("tools".to_string(), Value::Array(openai_tools));
        body.insert("tool_choice".to_string(), Value::String("auto".to_string()));
    }
    if let Some(effort) = map_reasoning_effort(reasoning_effort) {
        body.insert("reasoning_effort".to_string(), Value::String(effort));
    }
    Value::Object(body)
}

// ---------------------------------------------------------------------------
// Incremental SSE decoding
// ---------------------------------------------------------------------------

/// Incremental SSE line/event framer.
///
/// Buffers partial lines across byte chunks, strips `\r\n`, ignores comments (`: ...`) and
/// field lines other than `data:`. Flushes accumulated `data:` fields on a blank line, at
/// end-of-stream, or before a new `data:` field when the already-accumulated data is already a
/// complete JSON value / `[DONE]` (tolerates gateways that omit blank lines between events).
#[derive(Default)]
pub struct SseDecoder {
    line_buf: Vec<u8>,
    data_lines: Vec<String>,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    fn flush_data(&mut self, out: &mut Vec<String>) {
        if !self.data_lines.is_empty() {
            out.push(self.data_lines.join("\n"));
            self.data_lines.clear();
        }
    }

    fn handle_line(&mut self, raw_line: &[u8], out: &mut Vec<String>) {
        let mut line = String::from_utf8_lossy(raw_line).into_owned();
        if line.ends_with('\r') {
            line.pop();
        }
        if line.is_empty() {
            self.flush_data(out);
            return;
        }
        if line.starts_with(':') {
            return;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let payload = rest.strip_prefix(' ').unwrap_or(rest);
            if !self.data_lines.is_empty() {
                let joined = self.data_lines.join("\n");
                let trimmed = joined.trim();
                if trimmed == "[DONE]" || serde_json::from_str::<Value>(trimmed).is_ok() {
                    self.flush_data(out);
                }
            }
            self.data_lines.push(payload.to_string());
        }
    }

    /// Feed bytes; returns complete `data:` payloads in arrival order.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        self.line_buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut consumed = 0usize;
        while let Some(offset) = self.line_buf[consumed..].iter().position(|b| *b == b'\n') {
            let end = consumed + offset;
            let line = self.line_buf[consumed..end].to_vec();
            consumed = end + 1;
            self.handle_line(&line, &mut out);
        }
        if consumed > 0 {
            self.line_buf.drain(..consumed);
        }
        out
    }

    /// Flush any trailing unterminated line and remaining `data:` payload at EOF.
    pub fn finish(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            let tail = std::mem::take(&mut self.line_buf);
            self.handle_line(&tail, &mut out);
        }
        self.flush_data(&mut out);
        out
    }
}

// ---------------------------------------------------------------------------
// Accumulating OpenAI chunks into an Anthropic `Message`
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Copy)]
struct StreamProgress {
    emitted_any_delta: bool,
    saw_tool_use: bool,
}

#[derive(Default)]
struct ToolCallAcc {
    id: Option<String>,
    name: String,
    arguments: String,
}

struct StreamAccumulator {
    id: Option<String>,
    model: String,
    text: String,
    thinking: String,
    tool_calls: BTreeMap<u64, ToolCallAcc>,
    /// Last slot targeted by a streamed tool-call delta. Used to keep appending shards that
    /// omit `index` to the same call while still opening new slots on a new id/function name.
    last_tool_call_slot: Option<u64>,
    finish_reason: Option<String>,
    /// Whether an SSE `[DONE]` sentinel was received.
    saw_done: bool,
    prompt_tokens: i64,
    cache_read_tokens: i64,
    output_tokens: i64,
}

impl StreamAccumulator {
    fn new(model: &str) -> Self {
        Self {
            id: None,
            model: model.to_string(),
            text: String::new(),
            thinking: String::new(),
            tool_calls: BTreeMap::new(),
            last_tool_call_slot: None,
            finish_reason: None,
            saw_done: false,
            prompt_tokens: 0,
            cache_read_tokens: 0,
            output_tokens: 0,
        }
    }

    fn next_free_tool_call_slot(&self) -> u64 {
        self.tool_calls.keys().next_back().map_or(0, |key| key.saturating_add(1))
    }

    /// Resolve the slot for a streamed tool-call delta that omitted `index` (A-15).
    ///
    /// Some OpenAI-compatible gateways omit `index` entirely. Falling back to the array
    /// position merges every parallel call into slot `0`. Instead: reuse an existing slot
    /// with the same `id`, continue the last slot for argument-only shards, and open a new
    /// slot when a new `id` appears or a different non-empty `function.name` is sent.
    fn implicit_tool_call_slot(&mut self, tc: &Value) -> u64 {
        let id = tc
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|id| !id.is_empty());
        let name = tc
            .get("function")
            .and_then(|function| function.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty());
        if let Some(id) = id
            && let Some((&slot, _)) = self
                .tool_calls
                .iter()
                .find(|(_, entry)| entry.id.as_deref() == Some(id))
        {
            return slot;
        }
        if let Some(last_slot) = self.last_tool_call_slot
            && let Some(entry) = self.tool_calls.get(&last_slot)
        {
            let continues_last = match (id, name) {
                // A late-arriving id attaches to the id-less slot it belongs to as long as
                // the function name is compatible.
                (Some(_), Some(name)) => {
                    entry.id.is_none()
                        && (entry.name.is_empty() || (entry.name == name && entry.arguments.is_empty()))
                }
                (Some(_), None) => entry.id.is_none(),
                // A non-empty `function.name` on the last slot already named means a new
                // tool call started (even when it reuses the same tool name).
                (None, Some(_)) => entry.name.is_empty(),
                (None, None) => true,
            };
            if continues_last {
                return last_slot;
            }
        }
        self.next_free_tool_call_slot()
    }

    fn apply_tool_call_delta(&mut self, position: usize, tc: &Value, streaming: bool) {
        let explicit_index = tc.get("index").and_then(Value::as_u64);
        let slot = match explicit_index {
            Some(index) => index,
            None if streaming => self.implicit_tool_call_slot(tc),
            // Non-streaming `tool_calls` entries are complete calls listed positionally.
            None => position as u64,
        };
        if streaming {
            self.last_tool_call_slot = Some(slot);
        }
        let entry = self.tool_calls.entry(slot).or_default();
        if let Some(id) = tc.get("id").and_then(Value::as_str).filter(|id| !id.is_empty()) {
            if entry.id.is_none() || !streaming {
                entry.id = Some(id.to_string());
            }
        }
        if let Some(function) = tc.get("function") {
            if let Some(name) =
                function.get("name").and_then(Value::as_str).filter(|name| !name.is_empty())
            {
                if entry.name.is_empty() || entry.name != name {
                    entry.name.push_str(name);
                }
            }
            if streaming {
                if let Some(arguments) = function.get("arguments").and_then(Value::as_str) {
                    entry.arguments.push_str(arguments);
                }
            } else {
                match function.get("arguments") {
                    Some(Value::String(arguments)) => entry.arguments.push_str(arguments),
                    Some(other) if !other.is_null() => entry.arguments = other.to_string(),
                    _ => {}
                }
            }
        }
    }

    fn apply_usage(&mut self, usage: &Value) {
        if !usage.is_object() {
            return;
        }
        if let Some(prompt) = usage
            .get("prompt_tokens")
            .and_then(Value::as_i64)
            .or_else(|| usage.get("input_tokens").and_then(Value::as_i64))
        {
            self.prompt_tokens = prompt;
        }
        if let Some(completion) = usage
            .get("completion_tokens")
            .and_then(Value::as_i64)
            .or_else(|| usage.get("output_tokens").and_then(Value::as_i64))
        {
            self.output_tokens = completion;
        }
        if let Some(cached) = usage
            .get("prompt_tokens_details")
            .and_then(|details| details.get("cached_tokens"))
            .and_then(Value::as_i64)
            .or_else(|| usage.get("cached_tokens").and_then(Value::as_i64))
        {
            self.cache_read_tokens = cached.max(0);
        }
    }

    /// Apply one SSE `data:` payload. Returns `Ok(true)` when `[DONE]` is received.
    fn apply_data(
        &mut self,
        data: &str,
        on_text: &mut (dyn FnMut(&str) + Send),
        on_thinking: &mut (dyn FnMut(&str) + Send),
        progress: &mut StreamProgress,
    ) -> Result<bool, ChunkError> {
        let trimmed = data.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        if trimmed == "[DONE]" {
            self.saw_done = true;
            return Ok(true);
        }
        if !trimmed.starts_with('{') {
            // Ignore non-JSON keep-alive / heartbeat payloads.
            return Ok(false);
        }
        let value: Value = serde_json::from_str(trimmed).map_err(|err| ChunkError {
            reason: format!("failed to decode OpenAI SSE chunk JSON: {err}"),
            retryable: false,
        })?;

        if value.get("choices").is_none() {
            if let Some(error) = value.get("error") {
                let msg = error
                    .get("message")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| error.to_string());
                let retryable = is_retryable_stream_error(error, &msg);
                return Err(ChunkError {
                    reason: format!(
                        "OpenAI stream returned an error event: {}",
                        truncate_for_error(&msg)
                    ),
                    retryable,
                });
            }
        }

        if let Some(meta_id) = value.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            self.id = Some(meta_id.to_string());
        }
        if let Some(meta_model) = value.get("model").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            self.model = meta_model.to_string();
        }

        if let Some(choices) = value.get("choices").and_then(Value::as_array) {
            if let Some(choice) = choices.first() {
                if let Some(delta) = choice.get("delta") {
                    let reasoning = delta
                        .get("reasoning_content")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            delta
                                .get("reasoning")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                        });
                    if let Some(reasoning) = reasoning {
                        on_thinking(reasoning);
                        self.thinking.push_str(reasoning);
                        progress.emitted_any_delta = true;
                    }

                    match delta.get("content") {
                        Some(Value::String(text)) if !text.is_empty() => {
                            on_text(text);
                            self.text.push_str(text);
                            progress.emitted_any_delta = true;
                        }
                        Some(Value::Array(parts)) => {
                            for part in parts {
                                if part.get("type").and_then(Value::as_str) == Some("text") {
                                    if let Some(text) =
                                        part.get("text").and_then(Value::as_str).filter(|s| !s.is_empty())
                                    {
                                        on_text(text);
                                        self.text.push_str(text);
                                        progress.emitted_any_delta = true;
                                    }
                                }
                            }
                        }
                        _ => {}
                    }

                    if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                        if !tool_calls.is_empty() {
                            progress.saw_tool_use = true;
                        }
                        for (position, tc) in tool_calls.iter().enumerate() {
                            self.apply_tool_call_delta(position, tc, true);
                        }
                    }
                }
                if let Some(reason) =
                    choice.get("finish_reason").and_then(Value::as_str).filter(|s| !s.is_empty())
                {
                    self.finish_reason = Some(reason.to_string());
                }
            }
        }

        if let Some(usage) = value.get("usage").filter(|u| u.is_object()) {
            self.apply_usage(usage);
        }

        Ok(false)
    }

    fn into_turn_response(self) -> Result<LlmTurnResponse, LlmError> {
        let mut blocks = Vec::new();
        if !self.thinking.is_empty() {
            blocks.push(json!({"type": "thinking", "thinking": self.thinking, "signature": ""}));
        }
        if !self.text.is_empty() {
            blocks.push(json!({"type": "text", "text": self.text}));
        }
        let mut malformed_tool_calls = std::collections::HashMap::new();
        for (index, call) in &self.tool_calls {
            let id = call
                .id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| synthesized_tool_call_id(*index));
            let raw_name = call.name.trim();
            let name = if raw_name.is_empty() {
                "invalid_tool_call".to_string()
            } else {
                raw_name.to_string()
            };
            if raw_name.is_empty() {
                malformed_tool_calls.insert(
                    id.clone(),
                    format!(
                        "model returned a tool call with an empty tool name (id `{id}`); the call was not executed"
                    ),
                );
            }
            let raw_args = call.arguments.trim();
            let input: Value = if raw_args.is_empty() {
                json!({})
            } else {
                match serde_json::from_str::<Value>(raw_args) {
                    Ok(parsed @ Value::Object(_)) => parsed,
                    Ok(other) => {
                        malformed_tool_calls.entry(id.clone()).or_insert_with(|| {
                            format!(
                                "malformed JSON arguments for tool `{name}` (id `{id}`): expected a JSON object but got {}; raw arguments: {}",
                                json_value_kind(&other),
                                truncate_for_error(raw_args)
                            )
                        });
                        json!({})
                    }
                    Err(err) => {
                        malformed_tool_calls.entry(id.clone()).or_insert_with(|| {
                            format!(
                                "malformed JSON arguments for tool `{name}` (id `{id}`): {err}; raw arguments: {}",
                                truncate_for_error(raw_args)
                            )
                        });
                        json!({})
                    }
                }
            };
            blocks.push(json!({"type": "tool_use", "id": id, "name": name, "input": input}));
        }

        // Decide the stop reason from finish_reason FIRST. A truncated/filtered/context-overflow
        // response may still contain partial tool_calls; those must not be presented as a normal
        // tool_use turn (the agent loop discards/refuses them instead of executing them).
        let stop_reason_str = match self.finish_reason.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some("length") => "max_tokens",
            Some("content_filter") | Some("refusal") => "refusal",
            Some("model_context_window_exceeded")
            | Some("context_length_exceeded")
            | Some("context_exceeded")
            | Some("prompt_too_long") => "model_context_window_exceeded",
            Some("tool_calls") | Some("function_call") => "tool_use",
            Some("stop") | Some("stop_sequence") | Some("end_turn") => "end_turn",
            Some(_) => {
                if self.tool_calls.is_empty() {
                    "end_turn"
                } else {
                    "tool_use"
                }
            }
            None => {
                // A stream that ended cleanly with `[DONE]` is complete even when the gateway
                // omitted finish_reason; derive the stop reason from what was received.
                if self.saw_done {
                    if self.tool_calls.is_empty() { "end_turn" } else { "tool_use" }
                } else {
                    return Err(LlmError::new(
                        "OpenAI response is incomplete: missing finish_reason (truncated stream)",
                    ));
                }
            }
        };
        let cache_read = self.cache_read_tokens.min(self.prompt_tokens).max(0);
        let input_tokens = (self.prompt_tokens - cache_read).max(0);
        let id = self.id.unwrap_or_else(default_message_id);

        let message_json = json!({
            "id": id,
            "type": "message",
            "role": "assistant",
            "model": self.model,
            "content": blocks,
            "stop_reason": stop_reason_str,
            "stop_sequence": null,
            "usage": {
                "input_tokens": input_tokens,
                "output_tokens": self.output_tokens,
                "cache_read_input_tokens": cache_read,
                "cache_creation_input_tokens": 0,
            },
        });
        let message: Message = serde_json::from_value(message_json)
            .map_err(|err| LlmError::new(format!("failed to build assistant Message: {err}")))?;
        let stop_reason = message.stop_reason.clone();
        Ok(LlmTurnResponse {
            message,
            stop_reason,
            malformed_tool_calls,
            effective_model: self.model,
            provider: "openai".to_string(),
        })
    }
}

fn default_message_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("msg_openai_{nanos}_{n}")
}

/// Synthesize a tool-call id when the upstream stream omitted one. The global counter makes ids
/// unique across turns as well as within one response (bare `call_{index}` repeats every turn).
fn synthesized_tool_call_id(index: u64) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("call_{index}_{n}")
}

fn json_value_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn truncate_for_error(text: &str) -> String {
    if text.chars().count() <= ERROR_BODY_DISPLAY_CHARS {
        text.to_string()
    } else {
        text.chars().take(ERROR_BODY_DISPLAY_CHARS).collect()
    }
}

/// Parse a non-streaming Chat Completions JSON body (fallback when a gateway ignores `stream`).
fn parse_non_streaming_value(
    value: &Value,
    model: &str,
    on_text: &mut (dyn FnMut(&str) + Send),
    on_thinking: &mut (dyn FnMut(&str) + Send),
) -> Result<LlmTurnResponse, String> {
    let choice = value
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
        .ok_or_else(|| {
            let detail = value
                .get("error")
                .map(|e| e.to_string())
                .unwrap_or_else(|| value.to_string());
            format!("OpenAI non-streaming response has no choices: {}", truncate_for_error(&detail))
        })?;

    let msg = choice.get("message").or_else(|| choice.get("delta"));
    let mut acc = StreamAccumulator::new(model);
    if let Some(id) = value.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        acc.id = Some(id.to_string());
    }
    if let Some(m) = value.get("model").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        acc.model = m.to_string();
    }
    if let Some(msg) = msg {
        if let Some(reasoning) = msg
            .get("reasoning_content")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| msg.get("reasoning").and_then(Value::as_str).filter(|s| !s.is_empty()))
        {
            acc.thinking.push_str(reasoning);
        }
        acc.text.push_str(&collect_text_from_content(msg.get("content")));
        if let Some(tool_calls) = msg.get("tool_calls").and_then(Value::as_array) {
            for (position, tc) in tool_calls.iter().enumerate() {
                acc.apply_tool_call_delta(position, tc, false);
            }
        }
    }
    acc.finish_reason = choice
        .get("finish_reason")
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(usage) = value.get("usage").filter(|u| u.is_object()) {
        acc.apply_usage(usage);
    }

    if !acc.thinking.is_empty() {
        on_thinking(&acc.thinking);
    }
    if !acc.text.is_empty() {
        on_text(&acc.text);
    }
    acc.into_turn_response().map_err(|err| err.message)
}

// ---------------------------------------------------------------------------
// Retry classification & backoff (aligned with `llm.rs`)
// ---------------------------------------------------------------------------

struct AttemptFailure {
    reason: String,
    retryable: bool,
    retry_after_ms: Option<u64>,
    progress: StreamProgress,
}

/// Error raised while decoding one SSE data payload (malformed JSON or an in-stream error).
#[derive(Debug)]
struct ChunkError {
    reason: String,
    retryable: bool,
}

/// Whether an in-stream `{"error": ...}` frame is worth retrying. Business errors such as
/// `invalid_request_error` / `authentication_error` returned with HTTP 200 must fail fast
/// instead of re-sending through every retry and fallback model.
fn is_retryable_stream_error(error: &Value, message: &str) -> bool {
    let kind = error
        .get("type")
        .and_then(Value::as_str)
        .or_else(|| error.get("code").and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match kind.as_str() {
        "invalid_request_error"
        | "authentication_error"
        | "permission_error"
        | "not_found_error"
        | "invalid_api_key"
        | "context_length_exceeded"
        | "content_policy_violation"
        | "bad_request" => false,
        "rate_limit_error" | "server_error" | "overloaded_error" | "api_error" | "timeout"
        | "temporarily_unavailable" => true,
        _ => {
            let lower = message.to_ascii_lowercase();
            lower.contains("overloaded")
                || lower.contains("rate limit")
                || lower.contains("temporarily")
                || lower.contains("timeout")
                || lower.contains("try again")
                || lower.contains("service unavailable")
        }
    }
}

fn is_retryable_status(status: u16, body_preview: &str) -> bool {
    match status {
        400 | 401 | 403 | 404 | 422 => false,
        429 | 500 | 502 | 503 | 504 | 529 => true,
        _ => body_preview.to_ascii_lowercase().contains("overloaded"),
    }
}

fn is_retryable_send_error(err: &reqwest::Error) -> bool {
    err.is_timeout() || err.is_connect() || err.is_request() || err.is_body()
}

fn parse_retry_after_ms(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    // Prefer the explicit millisecond header used by several OpenAI-compatible gateways.
    if let Some(raw) = headers.get("retry-after-ms").and_then(|value| value.to_str().ok()) {
        if let Ok(ms) = raw.trim().parse::<u64>() {
            return Some(ms.min(MAX_RETRY_AFTER_MS));
        }
    }
    let raw = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(seconds) = raw.parse::<u64>() {
        return Some(seconds.saturating_mul(1_000).min(MAX_RETRY_AFTER_MS));
    }
    // HTTP-date form (RFC 7231 IMF-fixdate, e.g. `Wed, 21 Oct 2015 07:28:00 GMT`).
    parse_http_date_ms(raw)
}

/// Parse an IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) into milliseconds from now, clamped
/// to [`MAX_RETRY_AFTER_MS`]. Returns `None` for malformed or already-past dates.
fn parse_http_date_ms(raw: &str) -> Option<u64> {
    // Strip the optional weekday prefix (`Wed,`).
    let rest = raw.split_once(',').map(|(_, rest)| rest).unwrap_or(raw).trim();
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 5 {
        return None;
    }
    let day: i64 = parts[0].parse().ok()?;
    let month = match parts[1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[2].parse().ok()?;
    let mut time_parts = parts[3].split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some()
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    // Days since 1970-01-01 (Howard Hinnant's civil-from-days inverse).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let target = days * 86_400 + hour * 3_600 + minute * 60 + second;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_millis() as i64;
    let delta_ms = target.saturating_mul(1_000).saturating_sub(now);
    if delta_ms <= 0 {
        return None;
    }
    Some((delta_ms as u64).min(MAX_RETRY_AFTER_MS))
}

fn compute_retry_delay_ms(
    retry: &LlmRetryConfig,
    retry_index: u32,
    retry_after_ms: Option<u64>,
    jitter_fraction: f64,
) -> u64 {
    if let Some(server_ms) = retry_after_ms.filter(|ms| *ms > 0) {
        return server_ms.min(MAX_RETRY_AFTER_MS);
    }
    let shift = retry_index.min(31);
    let exponential = retry
        .retry_base_ms
        .saturating_mul(1u64.checked_shl(shift).unwrap_or(u64::MAX));
    let capped = exponential.min(retry.retry_max_ms);
    if capped == 0 {
        return 0;
    }
    let jitter = 0.5 + 0.5 * jitter_fraction.clamp(0.0, 1.0);
    ((capped as f64) * jitter).round().clamp(1.0, capped as f64) as u64
}

fn pseudo_random_fraction() -> f64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos() as u64)
        .unwrap_or(0);
    let mut x = nanos ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 33;
    x = x.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    x ^= x >> 33;
    x = x.wrapping_mul(0xC4CE_B9FE_1A85_EC53);
    x ^= x >> 33;
    (x as f64) / (u64::MAX as f64)
}

// ---------------------------------------------------------------------------
// OpenAiClient
// ---------------------------------------------------------------------------

/// Streaming OpenAI-compatible Chat Completions client bound to one model (with retries and
/// fallback models). The configured model is never overwritten by a per-turn fallback or by an
/// upstream response, so a shared client cannot leak one session's fallback into another.
pub struct OpenAiClient {
    http: reqwest::Client,
    /// Base URL without trailing `/` (endpoint path is derived per `chat_completions_url`).
    base_url: String,
    api_key: Option<String>,
    model: Mutex<String>,
    max_tokens: i64,
    retry: LlmRetryConfig,
    sleep: RetrySleepFn,
    /// Idle timeout while waiting for the next stream chunk.
    stream_idle_timeout: Duration,
    /// Config snapshot used to route fallback candidates to their own protocol provider
    /// (`None` for manually constructed test clients without a config).
    base_cfg: Option<Config>,
    /// Builds a provider for one fallback candidate model (fallbacks disabled).
    router: Option<LlmFactory>,
}

impl OpenAiClient {
    /// Build a client from configuration (`cfg.model` `openai/` prefix stripped). Endpoint and
    /// credentials come only from `OPENAI_BASE_URL` / `OPENAI_API_KEY` or the OpenAI-specific
    /// settings (`cfg.openai_base_url` / `cfg.openai_api_key`); the Anthropic `cfg.base_url` /
    /// `cfg.api_key` values are never used. A missing OpenAI key is a clear error.
    pub fn from_config(cfg: &Config) -> Result<Self, LlmError> {
        Self::from_config_with_sleep(cfg, default_retry_sleep())
    }

    /// Like [`OpenAiClient::from_config`] with an injectable backoff sleep function (tests).
    pub fn from_config_with_sleep(cfg: &Config, sleep: RetrySleepFn) -> Result<Self, LlmError> {
        let (base_url, api_key) =
            resolve_openai_config(cfg, &|name| std::env::var(name).ok())?;
        let http = build_openai_http_client()?;
        let mut base_cfg = cfg.clone();
        base_cfg.llm_fallback_models.clear();
        let router_cfg = base_cfg.clone();
        Ok(Self {
            http,
            base_url,
            api_key: Some(api_key),
            model: Mutex::new(strip_openai_prefix(&cfg.model)),
            max_tokens: cfg.max_tokens,
            retry: LlmRetryConfig::from_config(cfg),
            sleep,
            stream_idle_timeout: OPENAI_STREAM_IDLE_TIMEOUT,
            base_cfg: Some(base_cfg),
            router: Some(Arc::new(move |model: &str| {
                crate::providers::routed_provider_for_model(&router_cfg, model)
            })),
        })
    }

    /// Build a client from explicit parts (tests / custom transports).
    pub fn new(
        base_url: impl Into<String>,
        api_key: Option<String>,
        model: impl Into<String>,
        max_tokens: i64,
        retry: LlmRetryConfig,
    ) -> Result<Self, LlmError> {
        let http = build_openai_http_client()?;
        Ok(Self::new_with_client(
            http,
            base_url,
            api_key,
            model,
            max_tokens,
            retry,
            default_retry_sleep(),
        ))
    }

    /// Build a client from an existing `reqwest::Client` (tests / custom transports).
    pub fn new_with_client(
        http: reqwest::Client,
        base_url: impl Into<String>,
        api_key: Option<String>,
        model: impl Into<String>,
        max_tokens: i64,
        retry: LlmRetryConfig,
        sleep: RetrySleepFn,
    ) -> Self {
        let base_url = base_url.into();
        Self {
            http,
            base_url: base_url.trim().trim_end_matches('/').to_string(),
            api_key: api_key.filter(|k| !k.trim().is_empty()),
            model: Mutex::new(strip_openai_prefix(&model.into())),
            max_tokens,
            retry,
            sleep,
            stream_idle_timeout: OPENAI_STREAM_IDLE_TIMEOUT,
            base_cfg: None,
            router: None,
        }
    }

    /// Override the idle timeout applied while waiting for stream chunks (tests).
    pub fn with_stream_idle_timeout(mut self, timeout: Duration) -> Self {
        self.stream_idle_timeout = timeout;
        self
    }

    /// Replace the retry / fallback configuration (builder style).
    pub fn with_retry_config(mut self, retry: LlmRetryConfig) -> Self {
        self.retry = retry;
        self
    }

    /// Replace the backoff sleep function (builder style; tests).
    pub fn with_sleep(mut self, sleep: RetrySleepFn) -> Self {
        self.sleep = sleep;
        self
    }

    /// Replace the API key explicitly (bypasses `OPENAI_API_KEY` env lookup).
    pub fn with_api_key(mut self, api_key: Option<String>) -> Self {
        self.api_key = api_key.filter(|k| !k.trim().is_empty());
        self
    }

    pub fn retry_config(&self) -> &LlmRetryConfig {
        &self.retry
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn endpoint_url(&self) -> String {
        chat_completions_url(&self.base_url)
    }

    pub fn current_model(&self) -> String {
        self.model
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn model(&self) -> String {
        self.current_model()
    }

    pub fn last_model(&self) -> String {
        self.current_model()
    }

    pub fn set_model(&self, model: impl Into<String>) {
        *self.model.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) =
            strip_openai_prefix(&model.into());
    }

    pub fn max_tokens(&self) -> i64 {
        self.max_tokens
    }

    /// Stream one model turn with retries, backoff and model fallbacks.
    pub async fn stream_turn(
        &self,
        req: LlmTurnRequest<'_>,
        on_text: TextCallback<'_>,
        on_thinking: ThinkingCallback<'_>,
    ) -> Result<LlmTurnResponse, LlmError> {
        self.stream_turn_inner(req, on_text, on_thinking, None).await
    }

    /// Cancellable variant of [`OpenAiClient::stream_turn`]: checks `cancel` before attempts,
    /// between stream chunks and while sleeping between retries.
    pub async fn stream_turn_cancellable(
        &self,
        req: LlmTurnRequest<'_>,
        on_text: TextCallback<'_>,
        on_thinking: ThinkingCallback<'_>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<LlmTurnResponse, LlmError> {
        self.stream_turn_inner(req, on_text, on_thinking, cancel).await
    }

    async fn stream_turn_inner(
        &self,
        req: LlmTurnRequest<'_>,
        on_text: TextCallback<'_>,
        on_thinking: ThinkingCallback<'_>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<LlmTurnResponse, LlmError> {
        let LlmTurnRequest { system, messages, tools, reasoning_effort, mut on_retry, usage } = req;
        let current = self.current_model();
        let mut model_chain = vec![current];
        for candidate in &self.retry.fallback_models {
            let candidate = candidate.trim();
            if candidate.is_empty() {
                continue;
            }
            let request_model = strip_openai_prefix(candidate);
            if request_model.is_empty() {
                continue;
            }
            // Keep the original candidate string so protocol routing sees the `openai/`
            // prefix; dedupe on the request model name actually sent to OpenAI.
            if !model_chain
                .iter()
                .any(|m| strip_openai_prefix(m) == request_model)
            {
                model_chain.push(candidate.to_string());
            }
        }
        let fallback_count = model_chain.len().saturating_sub(1);
        let mut last_error = LlmError::new("OpenAI LLM request failed without an attempt");
        let replay = ReplayGuard::new();

        for (model_index, model) in model_chain.iter().enumerate() {
            if is_cancel_requested(cancel.as_ref()) {
                return Err(LlmError::new(CANCELLED_REQUEST_ERROR));
            }
            let request_model = strip_openai_prefix(model);
            if model_index > 0 {
                let notice = LlmRetryNotice {
                    attempt: model_index as u32,
                    max_attempts: fallback_count as u32,
                    delay_ms: 0,
                    reason: last_error.message.clone(),
                    model: request_model.clone(),
                    phase: RETRY_PHASE_FALLBACK.to_string(),
                };
                tracing::warn!(
                    model = %request_model,
                    attempt = notice.attempt,
                    max_attempts = notice.max_attempts,
                    reason = %notice.reason,
                    "OpenAI LLM retries exhausted; switching to fallback model"
                );
                if let Some(callback) = on_retry.as_deref_mut() {
                    callback(&notice);
                }
            }

            // fallback candidate that belongs to another protocol (e.g. a Claude model
            // while this client talks OpenAI): build the routed provider and run the turn on it.
            if model_index > 0
                && let Some(routed) = self.routed_fallback_provider(model)
            {
                match routed {
                    Err(err) => {
                        last_error = LlmError::new(format!(
                            "cannot build provider for fallback model `{model}`: {err}"
                        ));
                        continue;
                    }
                    Ok(provider) => {
                        let routed_emitted = AtomicBool::new(false);
                        replay.begin_attempt();
                        let result = {
                            let provider_ref: &dyn LlmProvider = provider.as_ref();
                            let mut retry_forward = |notice: &LlmRetryNotice| {
                                if let Some(callback) = on_retry.as_deref_mut() {
                                    callback(notice);
                                }
                            };
                            let mut guarded_text = |delta: &str| {
                                let forwarded = replay.accept_text(delta);
                                if !forwarded.is_empty() {
                                    routed_emitted.store(true, Ordering::SeqCst);
                                    on_text(&forwarded);
                                }
                            };
                            let mut guarded_thinking = |delta: &str| {
                                let forwarded = replay.accept_thinking(delta);
                                if !forwarded.is_empty() {
                                    routed_emitted.store(true, Ordering::SeqCst);
                                    on_thinking(&forwarded);
                                }
                            };
                            let request = LlmTurnRequest {
                                system,
                                messages,
                                tools: tools.clone(),
                                reasoning_effort,
                                on_retry: Some(&mut retry_forward),
                                usage,
                            };
                            provider_ref
                                .stream_turn_cancellable(
                                    request,
                                    &mut guarded_text,
                                    &mut guarded_thinking,
                                    cancel.clone(),
                                )
                                .await
                        };
                        if is_cancel_requested(cancel.as_ref()) {
                            return Err(LlmError::new(CANCELLED_REQUEST_ERROR));
                        }
                        match result {
                            Ok(mut response) => {
                                response.effective_model = model.clone();
                                return Ok(response);
                            }
                            Err(err) => {
                                if routed_emitted.load(Ordering::SeqCst)
                                    && !self.retry.retry_mid_stream
                                {
                                    return Err(err);
                                }
                                last_error = err;
                                continue;
                            }
                        }
                    }
                }
            }

            let mut retries_done: u32 = 0;
            let mut empty_completion_retried = false;
            loop {
                if is_cancel_requested(cancel.as_ref()) {
                    return Err(LlmError::new(CANCELLED_REQUEST_ERROR));
                }
                let outcome = {
                    replay.begin_attempt();
                    let mut guarded_text = |delta: &str| {
                        let forwarded = replay.accept_text(delta);
                        if !forwarded.is_empty() {
                            on_text(&forwarded);
                        }
                    };
                    let mut guarded_thinking = |delta: &str| {
                        let forwarded = replay.accept_thinking(delta);
                        if !forwarded.is_empty() {
                            on_thinking(&forwarded);
                        }
                    };
                    self.attempt_stream(
                        &request_model,
                        system,
                        messages,
                        &tools,
                        reasoning_effort,
                        &mut guarded_text,
                        &mut guarded_thinking,
                        cancel.as_ref(),
                    )
                    .await
                };
                if is_cancel_requested(cancel.as_ref()) {
                    return Err(LlmError::new(CANCELLED_REQUEST_ERROR));
                }
                match outcome {
                    Ok(mut response) => {
                        if !empty_completion_retried
                            && crate::providers::llm::is_generic_empty_completion(&response)
                        {
                            empty_completion_retried = true;
                            let notice = LlmRetryNotice {
                                attempt: 1,
                                max_attempts: 1,
                                delay_ms: 0,
                                reason: "empty completion response".to_string(),
                                model: request_model.clone(),
                                phase: RETRY_PHASE_RETRY.to_string(),
                            };
                            tracing::warn!(
                                model = %request_model,
                                reason = %notice.reason,
                                "OpenAI LLM returned an empty completion; retrying once"
                            );
                            if let Some(callback) = on_retry.as_deref_mut() {
                                callback(&notice);
                            }
                            continue;
                        }
                        // Never write a fallback model (or upstream response metadata) back
                        // into `self.model`; the client may be shared across Web sessions.
                        response.effective_model = if model_index == 0 {
                            request_model.clone()
                        } else {
                            model.clone()
                        };
                        response.provider = "openai".to_string();
                        record_success(
                            usage,
                            &response.effective_model,
                            &response.provider,
                            &response.message,
                        );
                        return Ok(response);
                    }
                    Err(failure) => {
                        if is_cancel_requested(cancel.as_ref()) {
                            return Err(LlmError::new(CANCELLED_REQUEST_ERROR));
                        }
                        if !failure.retryable {
                            return Err(LlmError::new(failure.reason));
                        }
                        if failure.progress.emitted_any_delta
                            && (!self.retry.retry_mid_stream || failure.progress.saw_tool_use)
                        {
                            return Err(LlmError::new(failure.reason));
                        }
                        if retries_done as usize >= self.retry.max_retries {
                            last_error = LlmError::new(failure.reason);
                            break;
                        }
                        retries_done += 1;
                        let delay_ms = compute_retry_delay_ms(
                            &self.retry,
                            retries_done - 1,
                            failure.retry_after_ms,
                            pseudo_random_fraction(),
                        );
                        let notice = LlmRetryNotice {
                            attempt: retries_done,
                            max_attempts: self.retry.max_retries as u32,
                            delay_ms,
                            reason: failure.reason.clone(),
                            model: request_model.clone(),
                            phase: RETRY_PHASE_RETRY.to_string(),
                        };
                        tracing::warn!(
                            model = %request_model,
                            attempt = notice.attempt,
                            max_attempts = notice.max_attempts,
                            delay_ms,
                            reason = %notice.reason,
                            "OpenAI LLM request failed; retrying"
                        );
                        if let Some(callback) = on_retry.as_deref_mut() {
                            callback(&notice);
                        }
                        if !sleep_with_cancel(&self.sleep, delay_ms, cancel.as_ref()).await {
                            return Err(LlmError::new(CANCELLED_REQUEST_ERROR));
                        }
                    }
                }
            }
        }
        Err(last_error)
    }

    /// When `model` clearly belongs to another provider protocol than this OpenAI client
    /// (for example a Claude model while the configured main model uses OpenAI), return the
    /// routed provider for it. `openai/...` and plain OpenAI-style model ids keep using this
    /// client (`None`).
    fn routed_fallback_provider(
        &self,
        model: &str,
    ) -> Option<Result<Arc<dyn LlmProvider>, LlmError>> {
        if model.trim().starts_with(OPENAI_MODEL_PREFIX) {
            return None;
        }
        let cfg = self.base_cfg.as_ref()?;
        let mut scoped = cfg.clone();
        scoped.model = model.trim().to_string();
        if crate::providers::provider_kind_for_routed_model(cfg, model)
            != crate::providers::ProviderKind::Anthropic
        {
            return None;
        }
        let normalized = scoped.model.to_ascii_lowercase();
        let explicitly_anthropic = cfg.provider.as_deref() == Some("anthropic");
        let looks_anthropic = normalized.starts_with("claude") || normalized.contains("claude-");
        if !explicitly_anthropic && !looks_anthropic {
            // Plain OpenAI-compatible names (e.g. `gpt-4o-mini`) stay on the OpenAI client
            // when the main model was routed to OpenAI by its `openai/` prefix.
            return None;
        }
        let router = self.router.as_ref()?;
        Some(router(model))
    }

    async fn attempt_stream(
        &self,
        model: &str,
        system: &SystemPrompt,
        messages: &[MessageParam],
        tools: &[ToolUnion],
        reasoning_effort: Option<&str>,
        on_text: TextCallback<'_>,
        on_thinking: ThinkingCallback<'_>,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<LlmTurnResponse, AttemptFailure> {
        if is_cancel_requested(cancel) {
            return Err(cancelled_failure(StreamProgress::default()));
        }
        let url = self.endpoint_url();
        let body = build_chat_request_body(
            model,
            self.max_tokens,
            system,
            &crate::providers::normalize_request_messages(messages),
            tools,
            reasoning_effort,
        );

        let mut request = self
            .http
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .json(&body);
        if let Some(key) = self.api_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            request = request.bearer_auth(key);
        }

        let send_result = {
            let send_with_timeout = tokio::time::timeout(self.stream_idle_timeout, request.send());
            match cancel {
                Some(flag) => {
                    tokio::select! {
                        biased;
                        _ = wait_for_cancel(Arc::clone(flag)) => {
                            return Err(cancelled_failure(StreamProgress::default()));
                        }
                        result = send_with_timeout => result,
                    }
                }
                None => send_with_timeout.await,
            }
        };
        let mut response = match send_result {
            Ok(result) => result.map_err(|err| AttemptFailure {
                reason: format!("OpenAI request could not be sent: {err}"),
                retryable: is_retryable_send_error(&err),
                retry_after_ms: None,
                progress: StreamProgress::default(),
            })?,
            Err(_) => {
                return Err(AttemptFailure {
                    reason: format!(
                        "OpenAI request timed out after {} ms waiting for response headers (idle timeout)",
                        self.stream_idle_timeout.as_millis()
                    ),
                    retryable: true,
                    retry_after_ms: None,
                    progress: StreamProgress::default(),
                });
            }
        };
        if is_cancel_requested(cancel) {
            return Err(cancelled_failure(StreamProgress::default()));
        }

        let status = response.status();
        if !status.is_success() {
            let retry_after_ms = parse_retry_after_ms(response.headers());
            let mut bytes = Vec::new();
            while bytes.len() < ERROR_BODY_READ_CAP {
                if is_cancel_requested(cancel) {
                    return Err(cancelled_failure(StreamProgress::default()));
                }
                // Error bodies are best-effort previews: bound each read by the stream idle
                // timeout and observe cancellation instead of reading forever (A-02).
                let chunk_result = {
                    let chunk_future =
                        tokio::time::timeout(self.stream_idle_timeout, response.chunk());
                    match cancel {
                        Some(flag) => {
                            tokio::select! {
                                biased;
                                _ = wait_for_cancel(Arc::clone(flag)) => {
                                    return Err(cancelled_failure(StreamProgress::default()));
                                }
                                result = chunk_future => result,
                            }
                        }
                        None => chunk_future.await,
                    }
                };
                match chunk_result {
                    Ok(Ok(Some(chunk))) => {
                        let remaining = ERROR_BODY_READ_CAP - bytes.len();
                        bytes.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
                    }
                    // EOF, read error or idle timeout: keep the preview read so far.
                    _ => break,
                }
            }
            let mut preview = truncate_for_error(&String::from_utf8_lossy(&bytes));
            if let Some(key) = self.api_key.as_deref().filter(|k| !k.is_empty()) {
                if preview.contains(key) {
                    preview = preview.replace(key, "***");
                }
            }
            let reason = format!("OpenAI API HTTP {status}: {preview}");
            let retryable = is_retryable_status(status.as_u16(), &preview);
            return Err(AttemptFailure {
                reason,
                retryable,
                retry_after_ms,
                progress: StreamProgress::default(),
            });
        }

        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        if content_type.contains("application/json") && !content_type.contains("event-stream") {
            return self
                .consume_json_response(&mut response, model, on_text, on_thinking, cancel)
                .await;
        }

        self.consume_sse_response(&mut response, model, on_text, on_thinking, cancel).await
    }

    fn stream_timeout_failure(&self, progress: StreamProgress) -> AttemptFailure {
        AttemptFailure {
            reason: format!(
                "OpenAI stream read timed out after {} ms (idle timeout)",
                self.stream_idle_timeout.as_millis()
            ),
            retryable: true,
            retry_after_ms: None,
            progress,
        }
    }

    async fn consume_json_response(
        &self,
        response: &mut reqwest::Response,
        model: &str,
        on_text: TextCallback<'_>,
        on_thinking: ThinkingCallback<'_>,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<LlmTurnResponse, AttemptFailure> {
        let mut bytes = Vec::new();
        loop {
            if is_cancel_requested(cancel) {
                return Err(cancelled_failure(StreamProgress::default()));
            }
            let chunk = match cancel {
                Some(flag) => tokio::select! {
                    result = tokio::time::timeout(self.stream_idle_timeout, response.chunk()) => match result {
                        Ok(chunk) => chunk,
                        Err(_) => return Err(self.stream_timeout_failure(StreamProgress::default())),
                    },
                    _ = wait_for_cancel(Arc::clone(flag)) => {
                        return Err(cancelled_failure(StreamProgress::default()));
                    }
                },
                None => match tokio::time::timeout(self.stream_idle_timeout, response.chunk()).await {
                    Ok(chunk) => chunk,
                    Err(_) => return Err(self.stream_timeout_failure(StreamProgress::default())),
                },
            };
            match chunk {
                Ok(Some(chunk)) => {
                    if bytes.len().saturating_add(chunk.len()) > MAX_JSON_RESPONSE_BYTES {
                        return Err(AttemptFailure {
                            reason: format!(
                                "OpenAI JSON response exceeded the {MAX_JSON_RESPONSE_BYTES}-byte limit"
                            ),
                            retryable: false,
                            retry_after_ms: None,
                            progress: StreamProgress::default(),
                        });
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(err) => {
                    return Err(AttemptFailure {
                        reason: format!("failed reading OpenAI JSON response body: {err}"),
                        retryable: true,
                        retry_after_ms: None,
                        progress: StreamProgress::default(),
                    });
                }
            }
        }
        let value: Value = serde_json::from_slice(&bytes).map_err(|err| AttemptFailure {
            reason: format!("failed to decode OpenAI JSON response: {err}"),
            retryable: false,
            retry_after_ms: None,
            progress: StreamProgress::default(),
        })?;
        parse_non_streaming_value(&value, model, &mut *on_text, &mut *on_thinking).map_err(|reason| {
            let retryable = reason.contains("missing finish_reason");
            AttemptFailure {
                reason,
                retryable,
                retry_after_ms: None,
                progress: StreamProgress::default(),
            }
        })
    }

    async fn consume_sse_response(
        &self,
        response: &mut reqwest::Response,
        model: &str,
        on_text: TextCallback<'_>,
        on_thinking: ThinkingCallback<'_>,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<LlmTurnResponse, AttemptFailure> {
        let mut decoder = SseDecoder::new();
        let mut acc = StreamAccumulator::new(model);
        let mut progress = StreamProgress::default();
        let mut total_bytes: usize = 0;

        loop {
            if is_cancel_requested(cancel) {
                return Err(cancelled_failure(progress));
            }
            let chunk = match cancel {
                Some(flag) => tokio::select! {
                    result = tokio::time::timeout(self.stream_idle_timeout, response.chunk()) => match result {
                        Ok(chunk) => chunk,
                        Err(_) => return Err(self.stream_timeout_failure(progress)),
                    },
                    _ = wait_for_cancel(Arc::clone(flag)) => {
                        return Err(cancelled_failure(progress));
                    }
                },
                None => match tokio::time::timeout(self.stream_idle_timeout, response.chunk()).await {
                    Ok(chunk) => chunk,
                    Err(_) => return Err(self.stream_timeout_failure(progress)),
                },
            };
            let chunk = match chunk {
                Ok(Some(chunk)) => chunk,
                Ok(None) => {
                    for data in decoder.finish() {
                        match acc.apply_data(&data, &mut *on_text, &mut *on_thinking, &mut progress) {
                            Ok(true) => return finish_sse_accumulator(acc, progress),
                            Ok(false) => {}
                            Err(err) => {
                                return Err(AttemptFailure {
                                    reason: err.reason,
                                    retryable: err.retryable,
                                    retry_after_ms: None,
                                    progress,
                                });
                            }
                        }
                    }
                    return finish_sse_accumulator(acc, progress);
                }
                Err(err) => {
                    return Err(AttemptFailure {
                        reason: format!("OpenAI stream read failed: {err}"),
                        retryable: true,
                        retry_after_ms: None,
                        progress,
                    });
                }
            };
            total_bytes = total_bytes.saturating_add(chunk.len());
            if total_bytes > MAX_SSE_RESPONSE_BYTES {
                return Err(AttemptFailure {
                    reason: format!(
                        "OpenAI streamed response exceeded the {MAX_SSE_RESPONSE_BYTES}-byte limit"
                    ),
                    retryable: false,
                    retry_after_ms: None,
                    progress,
                });
            }

            for data in decoder.push(&chunk) {
                if is_cancel_requested(cancel) {
                    return Err(cancelled_failure(progress));
                }
                match acc.apply_data(&data, &mut *on_text, &mut *on_thinking, &mut progress) {
                    Ok(true) => return finish_sse_accumulator(acc, progress),
                    Ok(false) => {}
                    Err(err) => {
                        return Err(AttemptFailure {
                            reason: err.reason,
                            retryable: err.retryable,
                            retry_after_ms: None,
                            progress,
                        });
                    }
                }
            }
        }
    }
}

fn cancelled_failure(progress: StreamProgress) -> AttemptFailure {
    AttemptFailure {
        reason: CANCELLED_REQUEST_ERROR.to_string(),
        retryable: false,
        retry_after_ms: None,
        progress,
    }
}

/// Build the turn response from a finished SSE accumulator. A stream that ended without any
/// `finish_reason` is treated as truncated (retryable) rather than accepted as `end_turn`.
fn finish_sse_accumulator(
    acc: StreamAccumulator,
    progress: StreamProgress,
) -> Result<LlmTurnResponse, AttemptFailure> {
    let missing_finish_reason = acc.finish_reason.is_none();
    acc.into_turn_response().map_err(|err| AttemptFailure {
        reason: err.message,
        retryable: missing_finish_reason,
        retry_after_ms: None,
        progress,
    })
}

#[async_trait]
impl LlmProvider for OpenAiClient {
    async fn stream_turn<'a>(
        &'a self,
        req: LlmTurnRequest<'a>,
        on_text: TextCallback<'a>,
        on_thinking: ThinkingCallback<'a>,
    ) -> Result<LlmTurnResponse, LlmError> {
        OpenAiClient::stream_turn(self, req, on_text, on_thinking).await
    }

    async fn stream_turn_cancellable<'a>(
        &'a self,
        req: LlmTurnRequest<'a>,
        on_text: TextCallback<'a>,
        on_thinking: ThinkingCallback<'a>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<LlmTurnResponse, LlmError> {
        OpenAiClient::stream_turn_cancellable(self, req, on_text, on_thinking, cancel).await
    }

    fn supports_hot_settings(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prompts::SYSTEM_PROMPT_DYNAMIC_BOUNDARY;
    use anthropic::types::messages::{
        ContentBlock, MessageParam, StopReason, Tool, ToolInputSchema, ToolUnion,
    };
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // -----------------------------------------------------------------------
    // Pure function tests
    // -----------------------------------------------------------------------

    #[test]
    fn chat_completions_url_shapes() {
        assert_eq!(chat_completions_url("http://x"), "http://x/v1/chat/completions");
        assert_eq!(chat_completions_url("http://x/"), "http://x/v1/chat/completions");
        assert_eq!(chat_completions_url("http://x/v1"), "http://x/v1/chat/completions");
        assert_eq!(chat_completions_url("http://x/v1/"), "http://x/v1/chat/completions");
        assert_eq!(
            chat_completions_url("http://x/v1/chat/completions"),
            "http://x/v1/chat/completions"
        );
        assert_eq!(
            chat_completions_url("http://x/v1/chat/completions/"),
            "http://x/v1/chat/completions"
        );
        assert_eq!(chat_completions_url("http://x/custom"), "http://x/custom/chat/completions");
        assert_eq!(
            chat_completions_url("https://api.deepseek.com"),
            "https://api.deepseek.com/v1/chat/completions"
        );
        assert_eq!(
            chat_completions_url("https://gateway.example.com/openai/v1"),
            "https://gateway.example.com/openai/v1/chat/completions"
        );
        assert_eq!(
            chat_completions_url(DEFAULT_OPENAI_BASE_URL),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            chat_completions_url(""),
            "https://api.openai.com/v1/chat/completions"
        );
    }

    #[test]
    fn base_url_api_key_and_prefix_resolution() {
        // OPENAI_BASE_URL env wins over the OpenAI settings field.
        assert_eq!(
            resolve_openai_base_url(Some("http://settings/v1/"), Some("http://env")),
            "http://env"
        );
        assert_eq!(
            resolve_openai_base_url(Some("http://settings/v1/"), Some("  ")),
            "http://settings/v1"
        );
        assert_eq!(
            resolve_openai_base_url(Some("   "), Some("http://env/v1/")),
            "http://env/v1"
        );
        assert_eq!(resolve_openai_base_url(None, Some("  ")), DEFAULT_OPENAI_BASE_URL);
        assert_eq!(resolve_openai_base_url(None, None), DEFAULT_OPENAI_BASE_URL);

        assert_eq!(
            resolve_openai_api_key(Some(" sk-env "), Some("sk-settings")).as_deref(),
            Some("sk-env")
        );
        assert_eq!(
            resolve_openai_api_key(Some("   "), Some(" sk-settings ")).as_deref(),
            Some("sk-settings")
        );
        assert_eq!(resolve_openai_api_key(None, Some("")), None);

        assert_eq!(strip_openai_prefix("openai/gpt-4.1"), "gpt-4.1");
        assert_eq!(strip_openai_prefix("deepseek-chat"), "deepseek-chat");
        assert_eq!(strip_openai_prefix(" openai/vendor/model "), "vendor/model");
    }

    #[test]
    fn openai_config_resolution_isolated_from_anthropic_and_env_precedence() {
        let anthropic_only = Config {
            model: "openai/gpt-test".into(),
            base_url: Some("http://anthropic-gw/v1".into()),
            api_key: Some("sk-ant-settings".into()),
            ..Config::default()
        };
        let anthropic_env = |name: &str| match name {
            "ANTHROPIC_BASE_URL" => Some("http://anthropic-env/v1".into()),
            "ANTHROPIC_API_KEY" => Some("sk-ant-env".into()),
            _ => None,
        };

        // Only Anthropic credentials configured: the OpenAI key is missing and reported clearly;
        // the Anthropic base URL / key are never used as a fallback.
        let err = resolve_openai_config(&anthropic_only, &anthropic_env).unwrap_err();
        assert!(err.message.contains("OPENAI_API_KEY"), "{}", err.message);
        assert!(err.message.contains("never used"), "{}", err.message);
        assert!(!err.message.contains("sk-ant"), "{}", err.message);

        // OPENAI_* env wins and the two channels do not cross.
        let openai_env = |name: &str| match name {
            "ANTHROPIC_BASE_URL" => Some("http://anthropic-env/v1".into()),
            "ANTHROPIC_API_KEY" => Some("sk-ant-env".into()),
            "OPENAI_BASE_URL" => Some(" http://openai-env/v1/ ".into()),
            "OPENAI_API_KEY" => Some(" sk-openai-env ".into()),
            _ => None,
        };
        let (base, key) = resolve_openai_config(&anthropic_only, &openai_env).unwrap();
        assert_eq!(base, "http://openai-env/v1");
        assert_eq!(key, "sk-openai-env");

        // OpenAI settings (`openai_base_url` / `openai_api_key`) work without env.
        let openai_settings = Config {
            model: "openai/gpt-test".into(),
            base_url: Some("http://anthropic-gw/v1".into()),
            api_key: Some("sk-ant-settings".into()),
            openai_base_url: Some("http://openai-settings/v1/".into()),
            openai_api_key: Some("sk-openai-settings".into()),
            ..Config::default()
        };
        let (base, key) =
            resolve_openai_config(&openai_settings, &(|_: &str| None::<String>)).unwrap();
        assert_eq!(base, "http://openai-settings/v1");
        assert_eq!(key, "sk-openai-settings");

        // OpenAI env still beats OpenAI settings.
        let (base, key) = resolve_openai_config(&openai_settings, &openai_env).unwrap();
        assert_eq!(base, "http://openai-env/v1");
        assert_eq!(key, "sk-openai-env");

        // Default endpoint when only the key is configured.
        let key_only = Config {
            openai_api_key: Some("sk-only".into()),
            ..Config::default()
        };
        let (base, key) =
            resolve_openai_config(&key_only, &(|_: &str| None::<String>)).unwrap();
        assert_eq!(base, DEFAULT_OPENAI_BASE_URL);
        assert_eq!(key, "sk-only");

        assert!(OPENAI_CONNECT_TIMEOUT >= Duration::from_secs(5));
        assert!(OPENAI_CONNECT_TIMEOUT <= Duration::from_secs(15));
        assert!(OPENAI_REQUEST_TIMEOUT >= Duration::from_secs(60));
        assert!(OPENAI_REQUEST_TIMEOUT <= Duration::from_secs(120));
        assert!(OPENAI_STREAM_IDLE_TIMEOUT >= Duration::from_secs(60));
        assert!(OPENAI_STREAM_IDLE_TIMEOUT <= Duration::from_secs(120));
    }

    #[test]
    fn reasoning_effort_mapping_table() {
        assert_eq!(map_reasoning_effort(None), None);
        assert_eq!(map_reasoning_effort(Some("none")), None);
        assert_eq!(map_reasoning_effort(Some("NONE")), None);
        assert_eq!(map_reasoning_effort(Some("minimal")), Some("low".into()));
        assert_eq!(map_reasoning_effort(Some("low")), Some("low".into()));
        assert_eq!(map_reasoning_effort(Some("medium")), Some("medium".into()));
        assert_eq!(map_reasoning_effort(Some("high")), Some("high".into()));
        assert_eq!(map_reasoning_effort(Some("xhigh")), Some("high".into()));
        assert_eq!(map_reasoning_effort(Some("max")), Some("high".into()));
        assert_eq!(map_reasoning_effort(Some("CustomLevel")), Some("customlevel".into()));
    }

    #[test]
    fn messages_system_prompt_and_plain_text_merging() {
        let mut system = SystemPrompt::new();
        system.push_static("static part");
        system.push_dynamic("dynamic part");
        let messages = vec![
            MessageParam::user("hello"),
            MessageParam::from_raw(json!({
                "role": "user",
                "content": [{"type": "text", "text": "part A "}, {"type": "text", "text": "part B"}]
            })),
        ];
        let out = messages_to_openai(&system, &messages);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0]["role"], "system");
        assert_eq!(out[0]["content"], "static part\n\ndynamic part");
        assert!(!out[0]["content"].as_str().unwrap().contains(SYSTEM_PROMPT_DYNAMIC_BOUNDARY));
        assert_eq!(out[1], json!({"role": "user", "content": "hello"}));
        assert_eq!(out[2], json!({"role": "user", "content": "part A part B"}));

        // Empty system prompt omits the system message.
        let out_empty = messages_to_openai(&SystemPrompt::new(), &messages[..1]);
        assert_eq!(out_empty.len(), 1);
        assert_eq!(out_empty[0]["role"], "user");
    }

    #[test]
    fn messages_user_images_become_openai_content_parts() {
        let messages = vec![MessageParam::from_raw(json!({
            "role": "user",
            "content": [
                {"type": "text", "text": "What is in this screenshot?"},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}},
                {"type": "image", "source": {"type": "url", "url": "https://img.example/x.jpg"}}
            ]
        }))];
        let out = messages_to_openai(&SystemPrompt::new(), &messages);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["role"], "user");
        let parts = out[0]["content"].as_array().expect("image user content is array");
        assert_eq!(parts[0], json!({"type": "text", "text": "What is in this screenshot?"}));
        assert_eq!(
            parts[1],
            json!({"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}})
        );
        assert_eq!(
            parts[2],
            json!({"type": "image_url", "image_url": {"url": "https://img.example/x.jpg"}})
        );
    }

    #[test]
    fn messages_assistant_tool_calls_serialize_arguments_and_skip_thinking() {
        let messages = vec![
            MessageParam::from_raw(json!({
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": "secret chain", "signature": "sig"},
                    {"type": "text", "text": "Let me check. "},
                    {"type": "text", "text": "Running bash."},
                    {"type": "tool_use", "id": "toolu_1", "name": "bash", "input": {"command": "ls -la", "timeout": 30}}
                ]
            })),
            MessageParam::from_raw(json!({
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "toolu_2", "name": "glob", "input": {"pattern": "*.rs"}}
                ]
            })),
        ];
        let out = messages_to_openai(&SystemPrompt::new(), &messages);
        assert_eq!(out.len(), 2);

        assert_eq!(out[0]["role"], "assistant");
        assert_eq!(out[0]["content"], "Let me check. Running bash.");
        assert!(out[0].get("thinking").is_none());
        let tc = &out[0]["tool_calls"][0];
        assert_eq!(tc["id"], "toolu_1");
        assert_eq!(tc["type"], "function");
        assert_eq!(tc["function"]["name"], "bash");
        let args_str = tc["function"]["arguments"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(args_str).unwrap();
        assert_eq!(parsed, json!({"command": "ls -la", "timeout": 30}));
        assert_eq!(args_str, serde_json::to_string(&parsed).unwrap());

        assert!(out[1]["content"].is_null(), "assistant content with only tool_calls is null: {}", out[1]);
        assert_eq!(out[1]["tool_calls"][0]["function"]["name"], "glob");
    }

    #[test]
    fn messages_tool_results_expand_and_emit_tool_images_separately() {
        let messages = vec![
            MessageParam::from_raw(json!({
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "t1", "name": "bash", "input": {}},
                    {"type": "tool_use", "id": "t2", "name": "browser", "input": {}}
                ]
            })),
            MessageParam::from_raw(json!({
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": "exit 0"},
                    {
                        "type": "tool_result",
                        "tool_use_id": "t2",
                        "content": [
                            {"type": "text", "text": "screenshot captured"},
                            {"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": "JPEGDATA"}}
                        ]
                    },
                    {"type": "text", "text": "Continue please"}
                ]
            })),
        ];
        let out = messages_to_openai(&SystemPrompt::new(), &messages);
        // [assistant tool_calls, tool t1, tool t2, user(tool image), user(remaining text)] = 5 messages.
        assert_eq!(out.len(), 5, "{out:#?}");
        assert_eq!(out[0]["role"], "assistant");
        assert_eq!(out[0]["tool_calls"].as_array().unwrap().len(), 2);

        assert_eq!(out[1], json!({"role": "tool", "tool_call_id": "t1", "content": "exit 0"}));
        assert_eq!(
            out[2],
            json!({"role": "tool", "tool_call_id": "t2", "content": "screenshot captured"})
        );
        assert_eq!(out[3]["role"], "user");
        assert_eq!(
            out[3]["content"],
            json!([
                {"type": "text", "text": "[Tool result image for t2]"},
                {"type": "image_url", "image_url": {"url": "data:image/jpeg;base64,JPEGDATA"}}
            ])
        );
        assert_eq!(out[4], json!({"role": "user", "content": "Continue please"}));

        // Consecutive tool results without other user blocks produce only role:"tool" messages.
        let only_tools = vec![MessageParam::from_raw(json!({
            "role": "user",
            "content": [
                {"type": "tool_result", "tool_use_id": "a", "content": "r1"},
                {"type": "tool_result", "tool_use_id": "b", "content": [{"type": "text", "text": "r2"}]}
            ]
        }))];
        let out2 = messages_to_openai(&SystemPrompt::new(), &only_tools);
        assert_eq!(
            out2,
            vec![
                json!({"role": "tool", "tool_call_id": "a", "content": "r1"}),
                json!({"role": "tool", "tool_call_id": "b", "content": "r2"}),
            ]
        );
    }

    #[test]
    fn sse_decoder_handles_all_split_offsets_crlf_comments_and_batched_data() {
        let s = "data: {\"n\":1}\r\n\r\n: keep-alive comment\r\n\r\nevent: message\ndata: {\"n\":2}\n\ndata: {\"n\":3}\n\n";
        let expected: Vec<String> =
            vec!["{\"n\":1}".into(), "{\"n\":2}".into(), "{\"n\":3}".into()];
        let bytes = s.as_bytes();
        for split in 0..=bytes.len() {
            let mut dec = SseDecoder::new();
            let mut got = dec.push(&bytes[..split]);
            got.extend(dec.push(&bytes[split..]));
            got.extend(dec.finish());
            assert_eq!(got, expected, "split at byte {split}");
        }
        // 1-byte-at-a-time feeding.
        let mut dec = SseDecoder::new();
        let mut got = Vec::new();
        for b in bytes {
            got.extend(dec.push(&[*b]));
        }
        got.extend(dec.finish());
        assert_eq!(got, expected);

        // Multiple data: lines without blank separator are separated when each is complete JSON.
        let mut dec2 = SseDecoder::new();
        let mut got2 = dec2.push(b"data: {\"a\":1}\ndata: {\"b\":2}\n");
        got2.extend(dec2.finish());
        assert_eq!(got2, vec!["{\"a\":1}".to_string(), "{\"b\":2}".to_string()]);

        // Multi-line JSON split across two data: fields of one SSE event joins with newline.
        let mut dec3 = SseDecoder::new();
        let mut got3 = dec3.push(b"data: {\ndata: \"text\": \"hello\"\ndata: }\n\n");
        got3.extend(dec3.finish());
        assert_eq!(got3.len(), 1);
        let v: Value = serde_json::from_str(&got3[0]).unwrap();
        assert_eq!(v["text"], "hello");
    }

    #[test]
    fn accumulator_orders_tool_calls_synthesizes_ids_and_validates_json() {
        let mut acc = StreamAccumulator::new("test-model");
        let mut texts = String::new();
        let mut thinkings = String::new();
        let mut progress = StreamProgress::default();
        let mut on_text = |s: &str| texts.push_str(s);
        let mut on_thinking = |s: &str| thinkings.push_str(s);

        let events = [
            json!({"choices":[{"delta":{"tool_calls":[{"index":1,"function":{"arguments":"{\"b\":"}}]}}]})
                .to_string(),
            json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_zero","function":{"name":"first","arguments":"{\"a\":1}"}}]}}]})
                .to_string(),
            json!({"choices":[{"delta":{"tool_calls":[{"index":1,"function":{"name":"second","arguments":"2}"}}]}}]})
                .to_string(),
            json!({"choices":[{"delta":{"tool_calls":[{"index":2,"id":"call_empty","function":{"name":"third","arguments":""}}]}}]})
                .to_string(),
            json!({"choices":[{"delta":{},"finish_reason":"tool_calls"}]}).to_string(),
        ];
        for e in events {
            assert!(!acc.apply_data(&e, &mut on_text, &mut on_thinking, &mut progress).unwrap());
        }
        assert!(progress.saw_tool_use);
        assert!(!progress.emitted_any_delta);

        let resp = acc.into_turn_response().unwrap();
        assert_eq!(resp.stop_reason, Some(StopReason::ToolUse));
        let tools: Vec<_> = resp.message.tool_uses().collect();
        assert_eq!(tools.len(), 3);
        assert_eq!(tools[0].name, "first");
        assert_eq!(tools[0].input, json!({"a": 1}));
        assert!(tools[1].id.starts_with("call_1_"), "missing id synthesized from index: {}", tools[1].id);
        assert_eq!(tools[1].name, "second");
        assert_eq!(tools[1].input, json!({"b": 2}));
        assert_eq!(tools[2].name, "third");
        assert_eq!(tools[2].input, json!({}), "empty arguments default to {{}}");

        // Missing ids stay unique across turns as well as within one response.
        let mut next_turn = StreamAccumulator::new("m");
        let mut p_next = StreamProgress::default();
        next_turn
            .apply_data(
                r#"{"choices":[{"delta":{"tool_calls":[{"index":1,"function":{"name":"second","arguments":"{}"}}]}}]}"#,
                &mut on_text,
                &mut on_thinking,
                &mut p_next,
            )
            .unwrap();
        next_turn
            .apply_data(
                r#"{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#,
                &mut on_text,
                &mut on_thinking,
                &mut p_next,
            )
            .unwrap();
        let next_resp = next_turn.into_turn_response().unwrap();
        let next_id = next_resp.message.tool_uses().next().unwrap().id.clone();
        assert!(next_id.starts_with("call_1_"), "{next_id}");
        assert_ne!(next_id, tools[1].id, "synthesized ids must be unique across turns");

        // Invalid JSON arguments are recovered as a normal tool_use block with an empty
        // object plus an entry in `malformed_tool_calls` (the loop returns an error result).
        let mut bad = StreamAccumulator::new("m");
        let mut p2 = StreamProgress::default();
        bad.apply_data(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"x","function":{"name":"f","arguments":"{bad"}}]}}]}"#,
            &mut on_text,
            &mut on_thinking,
            &mut p2,
        )
        .unwrap();
        bad.apply_data(
            r#"{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#,
            &mut on_text,
            &mut on_thinking,
            &mut p2,
        )
        .unwrap();
        let bad_resp = bad.into_turn_response().expect("malformed args must not fail the turn");
        assert!(bad_resp.malformed_tool_calls.contains_key("x"));
        assert!(bad_resp.malformed_tool_calls["x"].contains("malformed JSON arguments"));
        let bad_tools: Vec<_> = bad_resp.message.tool_uses().collect();
        assert_eq!(bad_tools.len(), 1);
        assert_eq!(bad_tools[0].name, "f");
        assert_eq!(bad_tools[0].input, json!({}));

        // Legal JSON that is not an object (array/string/number/bool/null) is also malformed.
        for (raw, kind) in [("[1,2]", "array"), ("\"text\"", "string"), ("42", "number"), ("true", "boolean"), ("null", "null")] {
            let mut nonobj = StreamAccumulator::new("m");
            let mut p_nonobj = StreamProgress::default();
            nonobj
                .apply_data(
                    &format!(r#"{{"choices":[{{"delta":{{"tool_calls":[{{"index":0,"id":"n","function":{{"name":"f","arguments":{}}}}}]}}}}]}}"#, json!(raw)),
                    &mut on_text,
                    &mut on_thinking,
                    &mut p_nonobj,
                )
                .unwrap();
            nonobj
                .apply_data(
                    r#"{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#,
                    &mut on_text,
                    &mut on_thinking,
                    &mut p_nonobj,
                )
                .unwrap();
            let resp = nonobj.into_turn_response().expect("non-object args must not fail the turn");
            let msg = &resp.malformed_tool_calls["n"];
            assert!(msg.contains("malformed JSON arguments"), "{kind}: {msg}");
            assert!(msg.contains("JSON object"), "{kind}: {msg}");
            assert!(msg.contains(kind), "{kind}: {msg}");
            let tool = resp.message.tool_uses().next().unwrap();
            assert_eq!(tool.input, json!({}), "{kind}");
        }

        // An empty tool name is also recovered with a safe placeholder name and error entry.
        let mut empty_name = StreamAccumulator::new("m");
        let mut p2b = StreamProgress::default();
        empty_name
            .apply_data(
                r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"y","function":{"name":"","arguments":"{}"}}]}}]}"#,
                &mut on_text,
                &mut on_thinking,
                &mut p2b,
            )
            .unwrap();
        empty_name
            .apply_data(
                r#"{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#,
                &mut on_text,
                &mut on_thinking,
                &mut p2b,
            )
            .unwrap();
        let empty_resp = empty_name.into_turn_response().unwrap();
        assert!(empty_resp.malformed_tool_calls.contains_key("y"));
        assert_eq!(empty_resp.message.tool_uses().next().unwrap().name, "invalid_tool_call");

        // `reasoning` alias and `length` stop reason.
        let mut r = StreamAccumulator::new("m");
        let mut p3 = StreamProgress::default();
        r.apply_data(
            r#"{"choices":[{"delta":{"reasoning":"thinking..."}}]}"#,
            &mut on_text,
            &mut on_thinking,
            &mut p3,
        )
        .unwrap();
        r.apply_data(
            r#"{"choices":[{"delta":{"content":"answer"},"finish_reason":"length"}]}"#,
            &mut on_text,
            &mut on_thinking,
            &mut p3,
        )
        .unwrap();
        assert!(r.apply_data("[DONE]", &mut on_text, &mut on_thinking, &mut p3).unwrap());
        assert_eq!(thinkings, "thinking...");
        assert_eq!(texts, "answer");
        let r_resp = r.into_turn_response().unwrap();
        assert_eq!(r_resp.stop_reason, Some(StopReason::MaxTokens));
        assert!(matches!(r_resp.message.content[0], ContentBlock::Thinking(_)));
        assert!(matches!(r_resp.message.content[1], ContentBlock::Text(_)));
    }

    #[test]
    fn accumulator_missing_tool_call_index_opens_new_slots_by_id_and_function_name() {
        let mut on_text = |_s: &str| {};
        let mut on_thinking = |_s: &str| {};
        let mut progress = StreamProgress::default();

        // 1) Argument shards without index continue slot 0; a new id starts slot 1.
        let mut acc = StreamAccumulator::new("m");
        let chunks = [
            json!({"choices":[{"delta":{"tool_calls":[{"id":"call_A","type":"function","function":{"name":"bash","arguments":"{\"command\":"}}]}}]}),
            json!({"choices":[{"delta":{"tool_calls":[{"function":{"arguments":"\"echo hi\"}"}}]}}]}),
            json!({"choices":[{"delta":{"tool_calls":[{"id":"call_B","type":"function","function":{"name":"read","arguments":"{\"path\":\"a.txt\"}"}}]}}]}),
            json!({"choices":[{"delta":{},"finish_reason":"tool_calls"}]}),
        ];
        for chunk in chunks {
            acc.apply_data(&chunk.to_string(), &mut on_text, &mut on_thinking, &mut progress)
                .unwrap();
        }
        let resp = acc.into_turn_response().unwrap();
        assert_eq!(resp.stop_reason, Some(StopReason::ToolUse));
        let tools: Vec<_> = resp.message.tool_uses().collect();
        assert_eq!(tools.len(), 2, "missing-index parallel calls must not merge: {tools:?}");
        assert_eq!(tools[0].id, "call_A");
        assert_eq!(tools[0].name, "bash");
        assert_eq!(tools[0].input, json!({"command": "echo hi"}));
        assert_eq!(tools[1].id, "call_B");
        assert_eq!(tools[1].name, "read");
        assert_eq!(tools[1].input, json!({"path": "a.txt"}));

        // 2) A repeated id + repeated name is a continuation of the same slot (name is not
        //    duplicated).
        let mut repeated = StreamAccumulator::new("m");
        for chunk in [
            json!({"choices":[{"delta":{"tool_calls":[{"id":"call_C","function":{"name":"bash","arguments":"{\"command\":"}}]}}]}),
            json!({"choices":[{"delta":{"tool_calls":[{"id":"call_C","function":{"name":"bash","arguments":"\"pwd\"}"}}]}}]}),
            json!({"choices":[{"delta":{},"finish_reason":"tool_calls"}]}),
        ] {
            repeated
                .apply_data(&chunk.to_string(), &mut on_text, &mut on_thinking, &mut progress)
                .unwrap();
        }
        let repeated_tools: Vec<_> = repeated.into_turn_response().unwrap().message.tool_uses().cloned().collect();
        assert_eq!(repeated_tools.len(), 1);
        assert_eq!(repeated_tools[0].name, "bash");
        assert_eq!(repeated_tools[0].input, json!({"command": "pwd"}));

        // 3) Two calls without index or id but with new function.name values open two slots
        //    (even when the same tool name is used twice).
        let mut by_name = StreamAccumulator::new("m");
        for chunk in [
            json!({"choices":[{"delta":{"tool_calls":[{"function":{"name":"bash","arguments":"{\"command\":\"ls\"}"}}]}}]}),
            json!({"choices":[{"delta":{"tool_calls":[{"function":{"name":"bash","arguments":"{\"command\":\"pwd\"}"}}]}}]}),
            json!({"choices":[{"delta":{},"finish_reason":"tool_calls"}]}),
        ] {
            by_name
                .apply_data(&chunk.to_string(), &mut on_text, &mut on_thinking, &mut progress)
                .unwrap();
        }
        let named_tools: Vec<_> = by_name.into_turn_response().unwrap().message.tool_uses().cloned().collect();
        assert_eq!(named_tools.len(), 2, "new function.name must open a new slot: {named_tools:?}");
        assert_eq!(named_tools[0].input, json!({"command": "ls"}));
        assert_eq!(named_tools[1].input, json!({"command": "pwd"}));
        assert_ne!(named_tools[0].id, named_tools[1].id);

        // 4) Non-streaming responses missing index still split positionally.
        let value = json!({
            "id": "chatcmpl-ns",
            "model": "m",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [
                        {"id": "call_1", "type": "function", "function": {"name": "bash", "arguments": "{\"command\":\"ls\"}"}},
                        {"id": "call_2", "type": "function", "function": {"name": "read", "arguments": "{\"path\":\"x\"}"}}
                    ]
                },
                "finish_reason": "tool_calls"
            }]
        });
        let ns = parse_non_streaming_value(&value, "m", &mut on_text, &mut on_thinking).unwrap();
        let ns_tools: Vec<_> = ns.message.tool_uses().collect();
        assert_eq!(ns_tools.len(), 2, "non-streaming tool_calls without index must split");
        assert_eq!(ns_tools[0].id, "call_1");
        assert_eq!(ns_tools[0].input, json!({"command": "ls"}));
        assert_eq!(ns_tools[1].id, "call_2");
        assert_eq!(ns_tools[1].input, json!({"path": "x"}));
    }

    #[test]
    fn request_body_includes_function_tools_and_reasoning_effort() {
        let schema = ToolInputSchema::from_raw(json!({
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"]
        }));
        let tool: ToolUnion = Tool::new("bash", schema).description("Run a shell command").into();
        let system = SystemPrompt::from_text("sys");
        let messages = vec![MessageParam::user("run ls")];

        let body =
            build_chat_request_body("openai/gpt-4.1", 8192, &system, &messages, &[tool], Some("xhigh"));
        assert_eq!(body["model"], "gpt-4.1");
        assert_eq!(body["max_tokens"], 8192);
        assert_eq!(body["stream"], true);
        assert_eq!(body["stream_options"]["include_usage"], true);
        assert_eq!(body["tool_choice"], "auto");
        assert_eq!(body["reasoning_effort"], "high");
        assert_eq!(body["tools"][0]["type"], "function");
        assert_eq!(body["tools"][0]["function"]["name"], "bash");
        assert_eq!(body["tools"][0]["function"]["description"], "Run a shell command");
        assert_eq!(body["tools"][0]["function"]["parameters"]["type"], "object");
        assert_eq!(
            body["tools"][0]["function"]["parameters"]["properties"]["command"]["type"],
            "string"
        );

        let no_tools = build_chat_request_body("m", 100, &system, &messages, &[], Some("none"));
        assert!(no_tools.get("tools").is_none());
        assert!(no_tools.get("tool_choice").is_none());
        assert!(no_tools.get("reasoning_effort").is_none());
    }

    // -----------------------------------------------------------------------
    // Local TCP mock HTTP server for offline integration tests
    // -----------------------------------------------------------------------

    #[derive(Clone)]
    struct RecordedRequest {
        path: String,
        headers_lower: String,
        body: Value,
    }

    #[derive(Clone)]
    struct MockResponse {
        status: u16,
        content_type: String,
        extra_headers: Vec<(String, String)>,
        body: String,
        splits: Vec<usize>,
        truncated: bool,
        delay_before_headers: Duration,
        delay_before_body: Duration,
    }

    impl MockResponse {
        fn sse(body: String) -> Self {
            Self {
                status: 200,
                content_type: "text/event-stream".into(),
                extra_headers: Vec::new(),
                body,
                splits: Vec::new(),
                truncated: false,
                delay_before_headers: Duration::ZERO,
                delay_before_body: Duration::ZERO,
            }
        }

        fn json(status: u16, body: Value) -> Self {
            Self {
                status,
                content_type: "application/json".into(),
                extra_headers: Vec::new(),
                body: body.to_string(),
                splits: Vec::new(),
                truncated: false,
                delay_before_headers: Duration::ZERO,
                delay_before_body: Duration::ZERO,
            }
        }

        fn with_retry_after(mut self, seconds: &str) -> Self {
            self.extra_headers.push(("Retry-After".into(), seconds.to_string()));
            self
        }

        fn with_splits(mut self, splits: Vec<usize>) -> Self {
            self.splits = splits;
            self
        }

        fn truncated(mut self) -> Self {
            self.truncated = true;
            self
        }

        fn with_delay_before_body(mut self, delay: Duration) -> Self {
            self.delay_before_body = delay;
            self
        }

        fn with_delay_before_headers(mut self, delay: Duration) -> Self {
            self.delay_before_headers = delay;
            self
        }
    }

    struct MockServer {
        base_url: String,
        requests: Arc<std::sync::Mutex<Vec<RecordedRequest>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    type ReplyHandler = dyn Fn(usize, &Value) -> MockResponse + Send + Sync;

    fn find_header_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
    }

    async fn read_http_request(socket: &mut TcpStream) -> Option<(String, String, Value)> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = socket.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(end) = find_header_end(&buf) {
                break end;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
        let content_length = head
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_length {
            let n = socket.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let end = (header_end + content_length).min(buf.len());
        let body = serde_json::from_slice(&buf[header_end..end]).unwrap_or(Value::Null);
        Some((path, head.to_ascii_lowercase(), body))
    }

    fn status_reason(status: u16) -> &'static str {
        match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            529 => "Overloaded",
            _ => "Error",
        }
    }

    async fn write_mock_response(socket: &mut TcpStream, reply: MockResponse) {
        let body_bytes = reply.body.as_bytes();
        let delay_before_headers = reply.delay_before_headers;
        let delay_before_body = reply.delay_before_body;
        if !delay_before_headers.is_zero() {
            tokio::time::sleep(delay_before_headers).await;
        }
        let declared =
            if reply.truncated { body_bytes.len() + 100_000 } else { body_bytes.len() };
        let mut head = format!(
            "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {declared}\r\nconnection: close\r\n",
            reply.status,
            status_reason(reply.status),
            reply.content_type
        );
        for (k, v) in &reply.extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        if socket.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        let _ = socket.flush().await;
        if !delay_before_body.is_zero() {
            tokio::time::sleep(delay_before_body).await;
        }

        let mut offsets: Vec<usize> =
            reply.splits.into_iter().filter(|s| *s > 0 && *s < body_bytes.len()).collect();
        offsets.sort_unstable();
        offsets.dedup();
        let mut start = 0usize;
        let mut positions = offsets;
        positions.push(body_bytes.len());
        for end in positions {
            if socket.write_all(&body_bytes[start..end]).await.is_err() {
                return;
            }
            start = end;
            if end != body_bytes.len() {
                tokio::time::sleep(Duration::from_millis(4)).await;
            }
        }
        let _ = socket.flush().await;
        let _ = socket.shutdown().await;
    }

    async fn spawn_mock_server<F>(handler: F) -> MockServer
    where
        F: Fn(usize, &Value) -> MockResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests: Arc<std::sync::Mutex<Vec<RecordedRequest>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let handler: Arc<ReplyHandler> = Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else { break };
                let handler = Arc::clone(&handler);
                let recorded = Arc::clone(&recorded);
                tokio::spawn(async move {
                    if let Some((path, headers_lower, body)) = read_http_request(&mut socket).await {
                        let reply = {
                            let mut guard = recorded.lock().unwrap();
                            let index = guard.len();
                            guard.push(RecordedRequest { path, headers_lower, body: body.clone() });
                            drop(guard);
                            handler(index, &body)
                        };
                        write_mock_response(&mut socket, reply).await;
                    }
                });
            }
        });
        MockServer { base_url: format!("http://{addr}"), requests, task }
    }

    fn instant_sleep() -> (RetrySleepFn, Arc<std::sync::Mutex<Vec<u64>>>) {
        let delays = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&delays);
        let sleep: RetrySleepFn = Arc::new(move |ms| {
            recorded.lock().unwrap().push(ms);
            Box::pin(async {})
        });
        (sleep, delays)
    }

    fn sse_data(value: Value) -> String {
        format!("data: {value}\n\n")
    }

    fn text_sse_string(parts: &[&str], prompt_tokens: i64, completion_tokens: i64) -> String {
        let mut s = String::new();
        for part in parts {
            s.push_str(&sse_data(json!({
                "id": "chatcmpl-test",
                "object": "chat.completion.chunk",
                "model": "mock-model",
                "choices": [{"index": 0, "delta": {"content": part}, "finish_reason": null}]
            })));
        }
        s.push_str(&sse_data(json!({
            "id": "chatcmpl-test",
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
        })));
        s.push_str(&sse_data(json!({
            "id": "chatcmpl-test",
            "choices": [],
            "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens, "total_tokens": prompt_tokens + completion_tokens}
        })));
        s.push_str("data: [DONE]\n\n");
        s
    }

    fn test_openai_client(
        server: &MockServer,
        model: &str,
        key: &str,
        max_retries: usize,
        fallback: Vec<&str>,
        sleep: RetrySleepFn,
    ) -> OpenAiClient {
        let retry = LlmRetryConfig {
            max_retries,
            retry_base_ms: 50,
            retry_max_ms: 200,
            fallback_models: fallback.into_iter().map(str::to_string).collect(),
            retry_mid_stream: false,
        };
        OpenAiClient::new(
            server.base_url.clone(),
            Some(key.to_string()),
            model.to_string(),
            4096,
            retry,
        )
        .unwrap()
        .with_sleep(sleep)
    }

    async fn run_turn(
        client: &OpenAiClient,
        messages: &[MessageParam],
        tools: Vec<ToolUnion>,
        effort: Option<&str>,
    ) -> (Result<LlmTurnResponse, LlmError>, String, String, Vec<LlmRetryNotice>) {
        let system = SystemPrompt::from_text("You are a helpful assistant.");
        let mut text = String::new();
        let mut thinking = String::new();
        let mut notices = Vec::new();
        let mut on_text = |s: &str| text.push_str(s);
        let mut on_thinking = |s: &str| thinking.push_str(s);
        let mut on_retry = |n: &LlmRetryNotice| notices.push(n.clone());
        let result = {
            let req = LlmTurnRequest {
                system: &system,
                messages,
                tools,
                reasoning_effort: effort,
                on_retry: Some(&mut on_retry),
                usage: None,
            };
            client.stream_turn(req, &mut on_text, &mut on_thinking).await
        };
        (result, text, thinking, notices)
    }

    // -----------------------------------------------------------------------
    // HTTP integration tests (all offline)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn http_basic_text_streaming_auth_usage_and_request_shape() {
        let raw = text_sse_string(&["Hello", ", ", "world!"], 42, 7);
        // Also test \r\n line endings, keep-alive comments, and multiple events in one write.
        let raw_crlf =
            raw.replace('\n', "\r\n").replace("data: [DONE]", ": ping\r\n\r\ndata: [DONE]");
        let splits = vec![13, 27, 44, 59, 90, 120, 133, 210, raw_crlf.len() / 2];

        let server = spawn_mock_server(move |_idx, _body| {
            MockResponse::sse(raw_crlf.clone()).with_splits(splits.clone())
        })
        .await;

        let (sleep, delays) = instant_sleep();
        let client =
            test_openai_client(&server, "openai/mock-main", "sk-openai-fake-key-123", 2, vec![], sleep);
        assert_eq!(client.model(), "mock-main", "openai/ prefix stripped from effective model");

        let messages = vec![MessageParam::user("Hi there")];
        let (result, text, _thinking, notices) =
            run_turn(&client, &messages, Vec::new(), Some("xhigh")).await;
        let resp = result.expect("text stream succeeds");
        assert_eq!(text, "Hello, world!");
        assert_eq!(resp.message.text(), "Hello, world!");
        assert_eq!(resp.stop_reason, Some(StopReason::EndTurn));
        assert_eq!(resp.message.stop_reason, Some(StopReason::EndTurn));
        assert_eq!(resp.message.usage.input_tokens, 42);
        assert_eq!(resp.message.usage.output_tokens, 7);
        assert!(notices.is_empty());
        assert!(delays.lock().unwrap().is_empty());
        assert_eq!(
            client.model(),
            "mock-main",
            "upstream response model field must not overwrite the client model"
        );

        let reqs = server.requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].path, "/v1/chat/completions");
        assert!(
            reqs[0].headers_lower.contains("authorization: bearer sk-openai-fake-key-123"),
            "Authorization header sent: {}",
            reqs[0].headers_lower
        );
        assert_eq!(reqs[0].body["stream"], true);
        assert_eq!(reqs[0].body["stream_options"]["include_usage"], true);
        assert_eq!(reqs[0].body["model"], "mock-main");
        assert_eq!(reqs[0].body["reasoning_effort"], "high");
        assert!(reqs[0].body.get("tools").is_none());
        assert_eq!(reqs[0].body["messages"][0]["role"], "system");
        assert_eq!(reqs[0].body["messages"][1]["role"], "user");
    }

    #[tokio::test]
    async fn http_tool_calls_two_indices_three_argument_shards() {
        let mut s = String::new();
        // index 1 arrives first, then index 0, each arguments in multiple shards.
        let tc_deltas = vec![
            json!({"tool_calls":[{"index":1,"id":"call_B","type":"function","function":{"name":"write_file","arguments":"{\"path\":"}}]}),
            json!({"tool_calls":[{"index":0,"id":"call_A","type":"function","function":{"name":"bash","arguments":"{\"command\":"}}]}),
            json!({"tool_calls":[{"index":1,"function":{"arguments":"\"/tmp/a.txt\","}}]}),
            json!({"tool_calls":[{"index":0,"function":{"arguments":"\"echo "}}]}),
            json!({"tool_calls":[{"index":1,"function":{"arguments":"\"content\":\"hi\"}"}}]}),
            json!({"tool_calls":[{"index":0,"function":{"arguments":"hi"}}]}),
            json!({"tool_calls":[{"index":0,"function":{"arguments":"\""}}]}),
            json!({"tool_calls":[{"index":0,"function":{"arguments":",\"cwd\":\"/tmp\"}"}}]}),
        ];
        for d in tc_deltas {
            s.push_str(&sse_data(json!({"choices":[{"index":0,"delta":d,"finish_reason":null}]})));
        }
        s.push_str(&sse_data(json!({
            "choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],
            "usage":{"prompt_tokens":20,"completion_tokens":15}
        })));
        s.push_str("data: [DONE]\n\n");

        let mut cuts: Vec<usize> = (1..s.len()).step_by(17).collect();
        cuts.push(s.len() - 1);
        let server = spawn_mock_server(move |_idx, _body| {
            MockResponse::sse(s.clone()).with_splits(cuts.clone())
        })
        .await;

        let (sleep, _delays) = instant_sleep();
        let client = test_openai_client(&server, "openai/tool-model", "sk-tools-key", 2, vec![], sleep);
        let schema = ToolInputSchema::from_raw(
            json!({"type":"object","properties":{"command":{"type":"string"}}}),
        );
        let tools = vec![
            Tool::new("bash", schema).description("Run bash").into(),
            Tool::new("write_file", ToolInputSchema::new()).into(),
        ];
        let messages = vec![MessageParam::user("use tools")];
        let (result, text, _thinking, notices) = run_turn(&client, &messages, tools, None).await;
        let resp = result.expect("tool calls stream succeeds");
        assert_eq!(text, "");
        assert!(notices.is_empty());
        assert_eq!(resp.stop_reason, Some(StopReason::ToolUse));

        let tool_blocks: Vec<_> = resp
            .message
            .content
            .iter()
            .filter_map(|b| match b {
                ContentBlock::ToolUse(t) => Some(t),
                _ => None,
            })
            .collect();
        assert_eq!(tool_blocks.len(), 2, "two tool_use blocks, sorted by index");
        assert_eq!(resp.message.content.len(), 2);
        assert_eq!(tool_blocks[0].id, "call_A");
        assert_eq!(tool_blocks[0].name, "bash");
        assert_eq!(tool_blocks[0].input, json!({"command": "echo hi", "cwd": "/tmp"}));
        assert_eq!(tool_blocks[1].id, "call_B");
        assert_eq!(tool_blocks[1].name, "write_file");
        assert_eq!(tool_blocks[1].input, json!({"path": "/tmp/a.txt", "content": "hi"}));

        let reqs = server.requests.lock().unwrap();
        assert_eq!(reqs[0].body["tool_choice"], "auto");
        assert_eq!(reqs[0].body["tools"][0]["type"], "function");
        assert_eq!(reqs[0].body["tools"][0]["function"]["name"], "bash");
        assert_eq!(reqs[0].body["tools"][1]["function"]["name"], "write_file");
    }

    #[tokio::test]
    async fn http_429_retry_after_zero_twice_then_200_and_two_retry_notices() {
        let server = spawn_mock_server(|index, _body| {
            if index < 2 {
                MockResponse::json(
                    429,
                    json!({"error": {"message": "rate limit exceeded", "type": "rate_limit_error"}}),
                )
                .with_retry_after("0")
            } else {
                MockResponse::sse(text_sse_string(&["Recovered", " fine"], 5, 3))
            }
        })
        .await;

        let (sleep, delays) = instant_sleep();
        let client = test_openai_client(&server, "openai/retry-model", "sk-retry-key", 4, vec![], sleep);
        let messages = vec![MessageParam::user("ping")];
        let (result, text, _thinking, notices) = run_turn(&client, &messages, Vec::new(), None).await;

        assert_eq!(result.expect("retry recovers").message.text(), "Recovered fine");
        assert_eq!(text, "Recovered fine");
        assert_eq!(notices.len(), 2, "{notices:?}");
        assert_eq!(notices[0].phase, crate::providers::llm::RETRY_PHASE_RETRY);
        assert_eq!(notices[0].phase, "retry");
        assert_eq!(notices[1].phase, "retry");
        assert_eq!(notices[0].attempt, 1);
        assert_eq!(notices[1].attempt, 2);
        assert_eq!(notices[0].max_attempts, 4);
        assert!(notices[0].reason.contains("429"), "{}", notices[0].reason);
        assert_eq!(notices[0].model, "retry-model");
        assert_eq!(server.requests.lock().unwrap().len(), 3, "exactly 3 HTTP requests");
        assert_eq!(delays.lock().unwrap().len(), 2, "two sleeps via injected sleep fn");
        assert_eq!(client.model(), "retry-model");
    }

    #[tokio::test]
    async fn http_400_not_retried_and_key_never_leaks() {
        let secret_marker = "sk-test-sensitive-marker-778899";
        let server = spawn_mock_server(move |_index, _body| {
            MockResponse::json(
                400,
                json!({"error": {"message": "bad request from mock gateway", "detail": secret_marker}}),
            )
        })
        .await;

        let (sleep, delays) = instant_sleep();
        let client = test_openai_client(&server, "openai/bad-req-model", secret_marker, 5, vec![], sleep);
        let messages = vec![MessageParam::user("hi")];
        let (result, text, _thinking, notices) = run_turn(&client, &messages, Vec::new(), None).await;

        let err = match result {
            Ok(_) => panic!("400 must fail"),
            Err(err) => err,
        };
        assert_eq!(server.requests.lock().unwrap().len(), 1, "400 is never retried");
        assert!(notices.is_empty());
        assert!(delays.lock().unwrap().is_empty());
        assert!(text.is_empty());
        assert!(err.message.contains("400"), "error includes HTTP status: {}", err.message);
        assert!(
            !err.message.contains(secret_marker),
            "API key redacted from error body: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn http_fallback_switches_model_per_turn_without_polluting_client_model() {
        let server = spawn_mock_server(|_index, body| {
            let model = body.get("model").and_then(Value::as_str).unwrap_or("");
            match model {
                "bad-model" => {
                    MockResponse::json(500, json!({"error": {"message": "internal failure"}}))
                }
                "good-model" | "plain-backup" => {
                    MockResponse::sse(text_sse_string(&["MOCK_OK"], 3, 2))
                }
                other => MockResponse::json(
                    404,
                    json!({"error": {"message": format!("unexpected model {other}")}}),
                ),
            }
        })
        .await;

        let (sleep, _delays) = instant_sleep();
        let client = test_openai_client(
            &server,
            "openai/bad-model",
            "sk-fb-key",
            1, // max_retries = 1 -> 1 initial + 1 retry = 2 bad-model attempts before fallback
            vec!["openai/good-model"],
            sleep,
        );

        let messages = vec![MessageParam::user("turn 1")];
        let (result, text, _t, notices) = run_turn(&client, &messages, Vec::new(), None).await;
        assert_eq!(result.expect("fallback succeeds").message.text(), "MOCK_OK");
        assert_eq!(text, "MOCK_OK");
        let phases: Vec<&str> = notices.iter().map(|n| n.phase.as_str()).collect();
        assert_eq!(
            phases,
            vec!["retry", crate::providers::llm::RETRY_PHASE_FALLBACK],
            "{notices:?}"
        );
        assert_eq!(notices[0].model, "bad-model");
        assert_eq!(notices[1].model, "good-model");
        // The fallback is per-turn; the shared client (and its model) stays at the configured value,
        // and the upstream response `model` field ("mock-model" in the SSE chunks) does not
        // overwrite the client model either.
        assert_eq!(client.model(), "bad-model");

        {
            let reqs = server.requests.lock().unwrap();
            assert_eq!(reqs.len(), 3, "2 bad-model attempts + 1 good-model");
            assert_eq!(reqs[0].body["model"], "bad-model");
            assert_eq!(reqs[1].body["model"], "bad-model");
            assert_eq!(reqs[2].body["model"], "good-model");
        }

        // Next request on the same shared client starts from bad-model again (same retry +
        // fallback sequence), proving the first session's fallback did not leak.
        let messages2 = vec![MessageParam::user("turn 2")];
        let (result2, text2, _t2, notices2) = run_turn(&client, &messages2, Vec::new(), None).await;
        assert!(result2.is_ok());
        assert_eq!(text2, "MOCK_OK");
        assert_eq!(notices2.len(), 2, "{notices2:?}");
        assert_eq!(notices2[0].model, "bad-model");
        assert_eq!(notices2[1].model, "good-model");
        assert_eq!(client.model(), "bad-model");
        {
            let reqs = server.requests.lock().unwrap();
            assert_eq!(reqs.len(), 6);
            assert_eq!(reqs[3].body["model"], "bad-model");
            assert_eq!(reqs[4].body["model"], "bad-model");
            assert_eq!(reqs[5].body["model"], "good-model");
        }

        // Unprefixed fallback model id is sent verbatim to the OpenAI endpoint.
        let (sleep2, _d2) = instant_sleep();
        let client2 =
            test_openai_client(&server, "bad-model", "sk-fb-key", 0, vec!["plain-backup"], sleep2);
        let messages3 = vec![MessageParam::user("turn 3")];
        let (result3, _t3, _th3, notices3) = run_turn(&client2, &messages3, Vec::new(), None).await;
        assert!(result3.is_ok());
        assert_eq!(notices3.len(), 1);
        assert_eq!(notices3[0].phase, crate::providers::llm::RETRY_PHASE_FALLBACK);
        let reqs = server.requests.lock().unwrap();
        let last = reqs.last().unwrap();
        assert_eq!(last.body["model"], "plain-backup");
    }

    #[tokio::test]
    async fn http_reasoning_content_emits_thinking_before_text_and_callbacks() {
        let mut s = String::new();
        s.push_str(&sse_data(json!({"choices":[{"delta":{"reasoning_content":"Let me "},"finish_reason":null}]})));
        s.push_str(&sse_data(json!({"choices":[{"delta":{"reasoning_content":"think."},"finish_reason":null}]})));
        s.push_str(&sse_data(json!({"choices":[{"delta":{"content":"Final "},"finish_reason":null}]})));
        s.push_str(&sse_data(json!({"choices":[{"delta":{"content":"answer"},"finish_reason":null}]})));
        s.push_str(&sse_data(json!({"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":9}})));
        s.push_str("data: [DONE]\n\n");
        let body_s = s.clone();

        let server = spawn_mock_server(move |_idx, _body| MockResponse::sse(body_s.clone())).await;
        let (sleep, _d) = instant_sleep();
        let client = test_openai_client(&server, "openai/reasoner", "sk-r", 1, vec![], sleep);
        let messages = vec![MessageParam::user("think please")];
        let (result, text, thinking, _n) = run_turn(&client, &messages, Vec::new(), Some("medium")).await;

        let resp = result.unwrap();
        assert_eq!(thinking, "Let me think.");
        assert_eq!(text, "Final answer");
        assert_eq!(resp.message.content.len(), 2, "{:?}", resp.message.content);
        match &resp.message.content[0] {
            ContentBlock::Thinking(t) => assert_eq!(t.thinking, "Let me think."),
            other => panic!("expected thinking block first, got {other:?}"),
        }
        match &resp.message.content[1] {
            ContentBlock::Text(t) => assert_eq!(t.text, "Final answer"),
            other => panic!("expected text block second, got {other:?}"),
        }
        assert_eq!(resp.message.text(), "Final answer");
        assert_eq!(resp.stop_reason, Some(StopReason::EndTurn));
        assert_eq!(resp.message.usage.input_tokens, 12);
        assert_eq!(resp.message.usage.output_tokens, 9);
        assert_eq!(server.requests.lock().unwrap()[0].body["reasoning_effort"], "medium");
    }

    #[tokio::test]
    async fn http_non_streaming_json_fallback_text_and_tool_calls() {
        let server = spawn_mock_server(|_idx, body| {
            if body.get("messages").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0) > 2 {
                MockResponse::json(
                    200,
                    json!({
                        "id": "chatcmpl-ns2",
                        "object": "chat.completion",
                        "model": "ns-model",
                        "choices": [{
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_ns1",
                                    "type": "function",
                                    "function": {"name": "bash", "arguments": "{\"command\":\"pwd\"}"}
                                }]
                            },
                            "finish_reason": "tool_calls"
                        }],
                        "usage": {"prompt_tokens": 15, "completion_tokens": 6}
                    }),
                )
            } else {
                MockResponse::json(
                    200,
                    json!({
                        "id": "chatcmpl-ns1",
                        "object": "chat.completion",
                        "model": "ns-model",
                        "choices": [{
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "NON_STREAM_OK",
                                "reasoning_content": "brief thought"
                            },
                            "finish_reason": "stop"
                        }],
                        "usage": {"prompt_tokens": 11, "completion_tokens": 5}
                    }),
                )
            }
        })
        .await;

        let (sleep, _d) = instant_sleep();
        let client = test_openai_client(&server, "ns-model", "sk-ns", 1, vec![], sleep);

        let m1 = vec![MessageParam::user("hi")];
        let (r1, text1, think1, _n1) = run_turn(&client, &m1, Vec::new(), None).await;
        let resp1 = r1.expect("non-streaming text fallback works");
        assert_eq!(text1, "NON_STREAM_OK");
        assert_eq!(think1, "brief thought");
        assert_eq!(resp1.message.text(), "NON_STREAM_OK");
        assert_eq!(resp1.stop_reason, Some(StopReason::EndTurn));
        assert_eq!(resp1.message.usage.input_tokens, 11);
        assert_eq!(resp1.message.usage.output_tokens, 5);
        assert!(matches!(resp1.message.content[0], ContentBlock::Thinking(_)));
        assert!(matches!(resp1.message.content[1], ContentBlock::Text(_)));

        let m2 = vec![
            MessageParam::user("first"),
            MessageParam::assistant("reply"),
            MessageParam::user("now call tool"),
        ];
        let (r2, _t2, _th2, _n2) = run_turn(&client, &m2, Vec::new(), None).await;
        let resp2 = r2.expect("non-streaming tool_calls fallback works");
        assert_eq!(resp2.stop_reason, Some(StopReason::ToolUse));
        let tools: Vec<_> = resp2.message.tool_uses().collect();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].id, "call_ns1");
        assert_eq!(tools[0].name, "bash");
        assert_eq!(tools[0].input, json!({"command": "pwd"}));
    }

    #[tokio::test]
    async fn http_mid_stream_disconnect_respects_retry_mid_stream_and_tool_use_gates() {
        // Partial SSE (text delta emitted, no finish_reason), with Content-Length larger than body.
        let partial_text = sse_data(json!({
            "choices":[{"index":0,"delta":{"content":"partial"},"finish_reason":null}]
        }));

        // Case A: retry_mid_stream = false -> error after 1 request, text already emitted.
        let s_a = partial_text.clone();
        let server_a = spawn_mock_server(move |_idx, _b| MockResponse::sse(s_a.clone()).truncated()).await;
        let (sleep_a, _da) = instant_sleep();
        let client_a = test_openai_client(&server_a, "m", "k", 3, vec![], sleep_a);
        let msgs = vec![MessageParam::user("hi")];
        let (res_a, text_a, _th, notices_a) = run_turn(&client_a, &msgs, Vec::new(), None).await;
        assert!(res_a.is_err());
        assert_eq!(text_a, "partial");
        assert!(notices_a.is_empty());
        assert_eq!(server_a.requests.lock().unwrap().len(), 1);

        // Case B: retry_mid_stream = true and NO tool_use -> retries and succeeds.
        let server_b = spawn_mock_server(move |index, _b| {
            if index == 0 {
                MockResponse::sse(partial_text.clone()).truncated()
            } else {
                MockResponse::sse(text_sse_string(&["Complete answer"], 4, 3))
            }
        })
        .await;
        let (sleep_b, _db) = instant_sleep();
        let mut retry_b = LlmRetryConfig::default();
        retry_b.max_retries = 2;
        retry_b.retry_mid_stream = true;
        let client_b = OpenAiClient::new(
            server_b.base_url.clone(),
            Some("k".to_string()),
            "m".to_string(),
            1024,
            retry_b,
        )
        .unwrap()
        .with_sleep(sleep_b);
        let (res_b, text_b, _thb, notices_b) = run_turn(&client_b, &msgs, Vec::new(), None).await;
        assert_eq!(
            res_b.expect("mid-stream retry allowed").message.text(),
            "Complete answer"
        );
        assert_eq!(text_b, "partialComplete answer");
        assert_eq!(notices_b.len(), 1);
        assert_eq!(server_b.requests.lock().unwrap().len(), 2);

        // Case C: retry_mid_stream = true BUT text + tool_calls deltas were seen -> never replayed
        // (matches llm.rs gate `emitted_any_delta && (!retry_mid_stream || saw_tool_use)`).
        let partial_tool = format!(
            "{}{}",
            sse_data(json!({
                "choices":[{"index":0,"delta":{"content":"Running a tool"},"finish_reason":null}]
            })),
            sse_data(json!({
                "choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_t","function":{"name":"bash","arguments":"{\"cmd\":"}}]},"finish_reason":null}]
            }))
        );
        let server_c =
            spawn_mock_server(move |_idx, _b| MockResponse::sse(partial_tool.clone()).truncated()).await;
        let (sleep_c, _dc) = instant_sleep();
        let mut retry_c = LlmRetryConfig::default();
        retry_c.max_retries = 3;
        retry_c.retry_mid_stream = true;
        let client_c = OpenAiClient::new(
            server_c.base_url.clone(),
            Some("k".to_string()),
            "m".to_string(),
            1024,
            retry_c,
        )
        .unwrap()
        .with_sleep(sleep_c);
        let (res_c, _tc, _thc, notices_c) = run_turn(&client_c, &msgs, Vec::new(), None).await;
        assert!(res_c.is_err(), "tool_use streams are never replayed on disconnect");
        assert!(notices_c.is_empty());
        assert_eq!(server_c.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn retry_backoff_delay_computation_matches_llm_semantics() {
        let retry = LlmRetryConfig {
            max_retries: 3,
            retry_base_ms: 500,
            retry_max_ms: 4_000,
            fallback_models: Vec::new(),
            retry_mid_stream: false,
        };
        assert_eq!(compute_retry_delay_ms(&retry, 0, Some(5_000), 0.0), 5_000);
        assert_eq!(compute_retry_delay_ms(&retry, 0, Some(120_000), 1.0), 60_000);
        assert_eq!(compute_retry_delay_ms(&retry, 0, None, 1.0), 500);
        assert_eq!(compute_retry_delay_ms(&retry, 1, None, 1.0), 1_000);
        assert_eq!(compute_retry_delay_ms(&retry, 5, None, 1.0), 4_000);
        assert!((0.0..1.0).contains(&pseudo_random_fraction()));
    }

    #[tokio::test]
    async fn http_done_without_finish_reason_accepts_text_and_tool_calls() {
        // Text-only stream: no finish_reason anywhere, but [DONE] proves the stream completed.
        let mut text_stream = String::new();
        text_stream.push_str(&sse_data(json!({
            "id": "chatcmpl-done-text",
            "choices": [{"index": 0, "delta": {"content": "done via marker"}, "finish_reason": null}]
        })));
        text_stream.push_str(&sse_data(json!({
            "id": "chatcmpl-done-text",
            "choices": [],
            "usage": {"prompt_tokens": 4, "completion_tokens": 3}
        })));
        text_stream.push_str("data: [DONE]\n\n");
        let server = spawn_mock_server(move |_idx, _b| MockResponse::sse(text_stream.clone())).await;
        let (sleep, _d) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 0, vec![], sleep);
        let messages = vec![MessageParam::user("hi")];
        let (result, text, _thinking, _notices) =
            run_turn(&client, &messages, Vec::new(), None).await;
        let resp = result.expect("[DONE] without finish_reason should be accepted");
        assert_eq!(text, "done via marker");
        assert_eq!(resp.stop_reason, Some(StopReason::EndTurn));
        assert_eq!(resp.message.usage.input_tokens, 4);
        assert_eq!(resp.message.usage.output_tokens, 3);

        // Tool-call stream without finish_reason but with [DONE] is accepted as tool_use.
        let mut tool_stream = String::new();
        tool_stream.push_str(&sse_data(json!({
            "id": "chatcmpl-done-tool",
            "choices": [{
                "index": 0,
                "delta": {"tool_calls": [{
                    "index": 0,
                    "id": "call_done",
                    "type": "function",
                    "function": {"name": "bash", "arguments": "{\"command\":\"pwd\"}"}
                }]},
                "finish_reason": null
            }]
        })));
        tool_stream.push_str("data: [DONE]\n\n");
        let server = spawn_mock_server(move |_idx, _b| MockResponse::sse(tool_stream.clone())).await;
        let (sleep, _d) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 0, vec![], sleep);
        let (result, _text, _thinking, _notices) =
            run_turn(&client, &messages, Vec::new(), None).await;
        let resp = result.expect("[DONE] tool_calls without finish_reason should be accepted");
        assert_eq!(resp.stop_reason, Some(StopReason::ToolUse));
        let tool = resp.message.tool_uses().next().expect("tool_use block");
        assert_eq!(tool.id, "call_done");
        assert_eq!(tool.name, "bash");
        assert_eq!(tool.input, json!({"command": "pwd"}));
    }

    #[tokio::test]
    async fn http_stream_idle_timeout_is_retryable() {
        let server = spawn_mock_server(|index, _body| {
            if index == 0 {
                MockResponse::sse(text_sse_string(&["too late"], 1, 1))
                    .with_delay_before_body(Duration::from_millis(400))
            } else {
                MockResponse::sse(text_sse_string(&["recovered"], 1, 1))
            }
        })
        .await;
        let (sleep, _delays) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 1, vec![], sleep)
            .with_stream_idle_timeout(Duration::from_millis(60));
        let messages = vec![MessageParam::user("hi")];
        let (result, text, _thinking, notices) =
            run_turn(&client, &messages, Vec::new(), None).await;
        let resp = result.expect("idle timeout must be retryable");
        assert_eq!(resp.message.text(), "recovered");
        assert_eq!(text, "recovered");
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].reason.contains("timed out"), "{}", notices[0].reason);
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn http_response_headers_wait_is_bounded_by_idle_timeout() {
        let ok_sse = text_sse_string(&["recovered"], 1, 1);
        let first = ok_sse.clone();
        let server = spawn_mock_server(move |index, _body| {
            if index == 0 {
                MockResponse::sse(first.clone())
                    .with_delay_before_headers(Duration::from_millis(400))
            } else {
                MockResponse::sse(ok_sse.clone())
            }
        })
        .await;
        let (sleep, _delays) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 1, vec![], sleep)
            .with_stream_idle_timeout(Duration::from_millis(60));
        let messages = vec![MessageParam::user("hi")];
        let started = std::time::Instant::now();
        let (result, text, _thinking, notices) =
            run_turn(&client, &messages, Vec::new(), None).await;
        let resp = result.expect("header idle timeout must be retryable");
        assert_eq!(resp.message.text(), "recovered");
        assert_eq!(text, "recovered");
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].reason.contains("timed out"), "{}", notices[0].reason);
        assert!(
            started.elapsed() < Duration::from_millis(380),
            "stalled headers must time out at the idle timeout, took {:?}",
            started.elapsed()
        );
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn http_error_body_read_observes_cancel_promptly() {
        let server = spawn_mock_server(|_index, _body| {
            MockResponse::json(500, json!({"error": {"message": "internal failure"}}))
                .with_delay_before_body(Duration::from_millis(500))
        })
        .await;
        let (sleep, _delays) = instant_sleep();
        // max_retries = 0 so the turn fails immediately after this single request.
        let client = test_openai_client(&server, "openai/mock-main", "k", 0, vec![], sleep);
        let flag = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&flag);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            trigger.store(true, Ordering::SeqCst);
        });
        let system = SystemPrompt::from_text("sys");
        let messages = vec![MessageParam::user("hi")];
        let mut text = String::new();
        let mut on_text = |delta: &str| text.push_str(delta);
        let mut on_thinking = |_delta: &str| {};
        let started = std::time::Instant::now();
        let result = client
            .stream_turn_cancellable(
                LlmTurnRequest {
                    system: &system,
                    messages: &messages,
                    tools: Vec::new(),
                    reasoning_effort: None,
                    on_retry: None,
                    usage: None,
                },
                &mut on_text,
                &mut on_thinking,
                Some(flag),
            )
            .await;
        let err = match result {
            Ok(_) => panic!("cancelled error-body read must fail"),
            Err(err) => err,
        };
        assert!(err.message.contains("cancelled"), "{}", err.message);
        assert!(
            started.elapsed() < Duration::from_millis(450),
            "error body read must observe cancel promptly, took {:?}",
            started.elapsed()
        );
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn http_error_body_read_is_bounded_by_idle_timeout() {
        let server = spawn_mock_server(|_index, _body| {
            MockResponse::json(500, json!({"error": {"message": "internal failure"}}))
                .with_delay_before_body(Duration::from_millis(500))
        })
        .await;
        let (sleep, _delays) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 0, vec![], sleep)
            .with_stream_idle_timeout(Duration::from_millis(60));
        let messages = vec![MessageParam::user("hi")];
        let started = std::time::Instant::now();
        let (result, _text, _thinking, _notices) =
            run_turn(&client, &messages, Vec::new(), None).await;
        let err = match result {
            Ok(_) => panic!("HTTP 500 must fail"),
            Err(err) => err,
        };
        assert!(err.message.contains("500"), "{}", err.message);
        assert!(
            started.elapsed() < Duration::from_millis(450),
            "stalled error body must not block past the idle timeout, took {:?}",
            started.elapsed()
        );
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn from_config_requires_openai_key_and_ignores_anthropic_credentials() {
        let _guard = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;
        struct RestoreEnv {
            base: Option<String>,
            key: Option<String>,
        }
        impl Drop for RestoreEnv {
            fn drop(&mut self) {
                // SAFETY: guarded by OXSY_HOME_ENV_LOCK and restores the previous values.
                unsafe {
                    match &self.base {
                        Some(v) => std::env::set_var("OPENAI_BASE_URL", v),
                        None => std::env::remove_var("OPENAI_BASE_URL"),
                    }
                    match &self.key {
                        Some(v) => std::env::set_var("OPENAI_API_KEY", v),
                        None => std::env::remove_var("OPENAI_API_KEY"),
                    }
                }
            }
        }
        let _restore = RestoreEnv {
            base: std::env::var("OPENAI_BASE_URL").ok(),
            key: std::env::var("OPENAI_API_KEY").ok(),
        };
        // SAFETY: guarded by OXSY_HOME_ENV_LOCK above; restored by RestoreEnv::drop.
        unsafe {
            std::env::remove_var("OPENAI_BASE_URL");
            std::env::remove_var("OPENAI_API_KEY");
        }

        let anthropic_only = Config {
            model: "openai/gpt-test".into(),
            base_url: Some("http://127.0.0.1:1/v1".into()),
            api_key: Some("sk-ant-only".into()),
            ..Config::default()
        };
        let err = OpenAiClient::from_config(&anthropic_only)
            .err()
            .expect("Anthropic credentials must not satisfy the OpenAI client");
        assert!(err.message.contains("OPENAI_API_KEY"), "{}", err.message);
        assert!(!err.message.contains("sk-ant-only"), "{}", err.message);

        // OPENAI_* env is used and wins over the Anthropic base_url / api_key fields.
        // SAFETY: guarded by OXSY_HOME_ENV_LOCK above; restored by RestoreEnv::drop.
        unsafe {
            std::env::set_var("OPENAI_BASE_URL", "http://127.0.0.1:9/v1/");
            std::env::set_var("OPENAI_API_KEY", "sk-openai-env");
        }
        let client = OpenAiClient::from_config(&anthropic_only).unwrap();
        assert_eq!(client.base_url(), "http://127.0.0.1:9/v1");
        assert_eq!(client.endpoint_url(), "http://127.0.0.1:9/v1/chat/completions");

        // Without env, the OpenAI-specific settings fields are used (still not Anthropic fields).
        unsafe {
            std::env::remove_var("OPENAI_BASE_URL");
            std::env::remove_var("OPENAI_API_KEY");
        }
        let settings_cfg = Config {
            model: "openai/gpt-test".into(),
            base_url: Some("http://127.0.0.1:1/v1".into()),
            api_key: Some("sk-ant-only".into()),
            openai_base_url: Some("http://settings-openai/v1".into()),
            openai_api_key: Some("sk-openai-settings".into()),
            ..Config::default()
        };
        let client = OpenAiClient::from_config(&settings_cfg).unwrap();
        assert_eq!(client.base_url(), "http://settings-openai/v1");
    }

    fn empty_sse_string() -> String {
        let mut s = String::new();
        s.push_str(&sse_data(json!({
            "id": "chatcmpl-empty",
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
        })));
        s.push_str(&sse_data(json!({
            "id": "chatcmpl-empty",
            "choices": [],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        })));
        s.push_str("data: [DONE]\n\n");
        s
    }

    #[tokio::test]
    async fn empty_completion_is_retried_once_then_succeeds() {
        let empty = empty_sse_string();
        let text = text_sse_string(&["recovered"], 0, 0);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let server = spawn_mock_server(move |_idx, _body| {
            let n = calls_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                MockResponse::sse(empty.clone())
            } else {
                MockResponse::sse(text.clone())
            }
        })
        .await;
        let (sleep, delays) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 2, vec![], sleep);
        let messages = vec![MessageParam::user("hi")];
        let (result, streamed, _thinking, notices) =
            run_turn(&client, &messages, Vec::new(), None).await;
        let response = result.expect("empty completion should retry once");
        assert_eq!(streamed, "recovered");
        assert_eq!(response.message.text(), "recovered");
        assert_eq!(server.requests.lock().unwrap().len(), 2);
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(notices[0].reason, "empty completion response");
        assert_eq!(notices[0].attempt, 1);
        assert_eq!(notices[0].max_attempts, 1);
        assert!(delays.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn malformed_tool_arguments_are_recovered_instead_of_failing_turn() {
        let mut s = String::new();
        s.push_str(&sse_data(json!({
            "choices": [{
                "index": 0,
                "delta": {"tool_calls": [{"index": 0, "id": "call_bad", "function": {"name": "bash", "arguments": "{not-json"}}]},
                "finish_reason": null
            }]
        })));
        s.push_str(&sse_data(json!({
            "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]
        })));
        s.push_str("data: [DONE]\n\n");
        let server = spawn_mock_server(move |_idx, _b| MockResponse::sse(s.clone())).await;
        let (sleep, _delays) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 0, vec![], sleep);
        let messages = vec![MessageParam::user("hi")];
        let (result, _text, _thinking, notices) =
            run_turn(&client, &messages, Vec::new(), None).await;
        let response = result.expect("malformed arguments must not fail the turn");
        assert!(response.malformed_tool_calls.contains_key("call_bad"));
        assert_eq!(server.requests.lock().unwrap().len(), 1, "malformed call is not retried");
        assert!(notices.is_empty());
        let tool = response.message.tool_uses().next().expect("tool_use block");
        assert_eq!(tool.name, "bash");
        assert_eq!(tool.input, json!({}));
    }

    #[test]
    fn finish_reason_takes_precedence_over_tool_calls() {
        for (finish_reason, expected) in [
            ("length", StopReason::MaxTokens),
            ("content_filter", StopReason::Refusal),
            ("refusal", StopReason::Refusal),
            ("model_context_window_exceeded", StopReason::ModelContextWindowExceeded),
            ("context_length_exceeded", StopReason::ModelContextWindowExceeded),
            ("prompt_too_long", StopReason::ModelContextWindowExceeded),
        ] {
            let mut acc = StreamAccumulator::new("m");
            let mut progress = StreamProgress::default();
            let mut on_text = |_s: &str| {};
            let mut on_thinking = |_s: &str| {};
            acc.apply_data(
                r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_partial","function":{"name":"bash","arguments":"{\"command\":"}}]}}]}"#,
                &mut on_text,
                &mut on_thinking,
                &mut progress,
            )
            .unwrap();
            acc.apply_data(
                &json!({"choices":[{"delta":{},"finish_reason":finish_reason}]}).to_string(),
                &mut on_text,
                &mut on_thinking,
                &mut progress,
            )
            .unwrap();
            let resp = acc.into_turn_response().unwrap();
            assert_eq!(resp.stop_reason, Some(expected.clone()), "finish_reason={finish_reason}");
        }

        // Non-streaming fallback uses the same precedence.
        let value = json!({
            "id": "chatcmpl-ns-length",
            "model": "m",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{"id": "call_x", "type": "function", "function": {"name": "bash", "arguments": "{\"command\":"}}]
                },
                "finish_reason": "length"
            }],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1}
        });
        let mut on_text = |_s: &str| {};
        let mut on_thinking = |_s: &str| {};
        let resp = parse_non_streaming_value(&value, "m", &mut on_text, &mut on_thinking).unwrap();
        assert_eq!(resp.stop_reason, Some(StopReason::MaxTokens));
    }

    #[tokio::test]
    async fn http_missing_finish_reason_is_not_accepted_as_end_turn() {
        // Clean EOF (Content-Length matches) but the stream omitted finish_reason and [DONE].
        let mut s = String::new();
        s.push_str(&sse_data(json!({
            "choices": [{"index": 0, "delta": {"content": "partial"}, "finish_reason": null}]
        })));
        let server = spawn_mock_server(move |_idx, _b| MockResponse::sse(s.clone())).await;
        let (sleep, _delays) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 0, vec![], sleep);
        let messages = vec![MessageParam::user("hi")];
        let (result, text, _thinking, _notices) =
            run_turn(&client, &messages, Vec::new(), None).await;
        let err = match result {
            Ok(resp) => panic!("truncated stream must not be accepted: stop={:?}", resp.stop_reason),
            Err(err) => err,
        };
        assert!(err.message.contains("finish_reason"), "{}", err.message);
        assert!(err.message.contains("truncated"), "{}", err.message);
        assert_eq!(text, "partial", "streamed text still reached the caller");
        assert_eq!(server.requests.lock().unwrap().len(), 1);

        // Same for a stream with only a partial tool call and no finish_reason: never ToolUse.
        let mut tool_s = String::new();
        tool_s.push_str(&sse_data(json!({
            "choices": [{
                "index": 0,
                "delta": {"tool_calls": [{"index": 0, "id": "call_t", "function": {"name": "bash", "arguments": "{\"command\":"}}]},
                "finish_reason": null
            }]
        })));
        let server = spawn_mock_server(move |_idx, _b| MockResponse::sse(tool_s.clone())).await;
        let (sleep, _delays) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 0, vec![], sleep);
        let (result, _text, _thinking, _notices) =
            run_turn(&client, &messages, Vec::new(), None).await;
        let err = match result {
            Ok(_) => panic!("partial tool stream without finish_reason must fail"),
            Err(err) => err,
        };
        assert!(err.message.contains("finish_reason"), "{}", err.message);
    }

    #[tokio::test]
    async fn http_finish_reason_without_done_marker_is_still_accepted() {
        // Gateways often omit `[DONE]` but still report finish_reason: keep accepting those.
        let mut s = text_sse_string(&["complete"], 2, 1);
        s = s.replace("data: [DONE]\n\n", "");
        let server = spawn_mock_server(move |_idx, _b| MockResponse::sse(s.clone())).await;
        let (sleep, _delays) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 0, vec![], sleep);
        let messages = vec![MessageParam::user("hi")];
        let (result, text, _thinking, _notices) =
            run_turn(&client, &messages, Vec::new(), None).await;
        let resp = result.expect("finish_reason is authoritative even without [DONE]");
        assert_eq!(resp.stop_reason, Some(StopReason::EndTurn));
        assert_eq!(text, "complete");
    }

    #[tokio::test]
    async fn http_mid_stream_retry_does_not_re_emit_already_sent_prefix() {
        let partial = sse_data(json!({
            "choices": [{"index": 0, "delta": {"content": "partial"}, "finish_reason": null}]
        }));
        let server = spawn_mock_server(move |index, _body| {
            if index == 0 {
                MockResponse::sse(partial.clone()).truncated()
            } else {
                MockResponse::sse(text_sse_string(&["partial", " recovered"], 1, 1))
            }
        })
        .await;
        let (sleep, _d) = instant_sleep();
        let mut retry = LlmRetryConfig::default();
        retry.max_retries = 2;
        retry.retry_mid_stream = true;
        let client = OpenAiClient::new(
            server.base_url.clone(),
            Some("k".to_string()),
            "m".to_string(),
            1024,
            retry,
        )
        .unwrap()
        .with_sleep(sleep);
        let messages = vec![MessageParam::user("hi")];
        let (result, text, _thinking, notices) = run_turn(&client, &messages, Vec::new(), None).await;
        let resp = result.expect("mid-stream retry should recover");
        assert_eq!(resp.message.text(), "partial recovered");
        assert_eq!(text, "partial recovered", "already-sent prefix must not be duplicated");
        assert_eq!(notices.len(), 1);
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn http_cancellation_during_retry_backoff_returns_promptly() {
        let server = spawn_mock_server(|_idx, _b| {
            MockResponse::json(500, json!({"error": {"message": "internal failure"}}))
        })
        .await;
        let mut retry = LlmRetryConfig::default();
        retry.max_retries = 3;
        retry.retry_base_ms = 10_000;
        retry.retry_max_ms = 10_000;
        let client = OpenAiClient::new(
            server.base_url.clone(),
            Some("k".to_string()),
            "m".to_string(),
            1024,
            retry,
        )
        .unwrap();
        let flag = Arc::new(AtomicBool::new(false));
        let setter = {
            let flag = Arc::clone(&flag);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(40)).await;
                flag.store(true, Ordering::SeqCst);
            })
        };
        let system = SystemPrompt::from_text("sys");
        let messages = vec![MessageParam::user("hi")];
        let mut text = String::new();
        let mut on_text = |delta: &str| text.push_str(delta);
        let mut on_thinking = |_delta: &str| {};
        let started = SystemTime::now();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            client.stream_turn_cancellable(
                LlmTurnRequest {
                    system: &system,
                    messages: &messages,
                    tools: Vec::new(),
                    reasoning_effort: None,
                    on_retry: None,
                    usage: None,
                },
                &mut on_text,
                &mut on_thinking,
                Some(Arc::clone(&flag)),
            ),
        )
        .await
        .expect("backoff must observe cancellation instead of sleeping 10s");
        setter.abort();
        let err = match result {
            Ok(_) => panic!("cancelled request must fail"),
            Err(err) => err,
        };
        assert!(err.message.contains("cancelled"), "{}", err.message);
        assert!(started.elapsed().unwrap() < Duration::from_secs(1));
        assert!(text.is_empty());
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    fn test_usage_meta(store: &Arc<crate::usage::UsageStore>) -> crate::usage::UsageMeta {
        crate::usage::UsageMeta {
            store: Arc::clone(store),
            source: crate::usage::UsageSource::ChatMain,
            actor_id: None,
            project_id: Some("proj-1".into()),
            project_name: Some("Project One".into()),
            session_id: Some("sess-1".into()),
            session_title: Some("Session One".into()),
            run_id: Some("run-7".into()),
            agent_id: Some("main".into()),
            agent_type: Some("main".into()),
            parent_agent_id: None,
            task_id: None,
            turn: Some(3),
            requested_model: "openai/mock-main".into(),
            provider_hint: Some("openai".into()),
        }
    }

    async fn run_turn_with_usage(
        client: &OpenAiClient,
        messages: &[MessageParam],
        usage: Option<&crate::usage::UsageMeta>,
    ) -> (Result<LlmTurnResponse, LlmError>, String) {
        let system = SystemPrompt::from_text("You are a helpful assistant.");
        let mut text = String::new();
        let mut on_text = |s: &str| text.push_str(s);
        let mut on_thinking = |_s: &str| {};
        let result = {
            let req = LlmTurnRequest {
                system: &system,
                messages,
                tools: Vec::new(),
                reasoning_effort: None,
                on_retry: None,
                usage,
            };
            client.stream_turn(req, &mut on_text, &mut on_thinking).await
        };
        (result, text)
    }

    #[tokio::test]
    async fn usage_meta_records_openai_success_once_and_none_is_noop() {
        let server = spawn_mock_server(|_idx, _body| {
            MockResponse::sse(text_sse_string(&["OK"], 42, 7))
        })
        .await;
        let (sleep, _) = instant_sleep();
        let client = test_openai_client(
            &server,
            "openai/mock-main",
            "sk-openai-fake-key-123",
            2,
            vec![],
            sleep,
        );
        let dir = crate::agents::testing::TempDir::new("openai-usage-record");
        let store = crate::usage::UsageStore::open(dir.path().join("usage.jsonl"));
        let meta = test_usage_meta(&store);
        let messages = vec![MessageParam::user("hi")];

        let (result, text) = run_turn_with_usage(&client, &messages, Some(&meta)).await;
        let response = result.expect("stream succeeds");
        assert_eq!(text, "OK");
        assert_eq!(response.effective_model, "mock-main");
        assert_eq!(response.provider, "openai");

        let records = store.query_all(&crate::usage::UsageFilter::default());
        assert_eq!(records.len(), 1, "exactly one record per successful turn");
        let record = &records[0];
        assert_eq!(record.source, crate::usage::UsageSource::ChatMain);
        assert_eq!(record.model, "mock-main");
        assert_eq!(record.requested_model, "openai/mock-main");
        assert_eq!(record.provider, "openai");
        assert_eq!(record.project_id.as_deref(), Some("proj-1"));
        assert_eq!(record.session_id.as_deref(), Some("sess-1"));
        assert_eq!(record.agent_id.as_deref(), Some("main"));
        assert_eq!(record.turn, Some(3));
        assert_eq!(record.input_tokens, 42);
        assert_eq!(record.output_tokens, 7);
        assert_eq!(record.cache_read_input_tokens, 0);
        assert_eq!(record.cache_creation_input_tokens, 0);
        assert_eq!(record.total_tokens(), 49);

        // `usage: None` is a no-op.
        let (result, _) = run_turn_with_usage(&client, &messages, None).await;
        assert_eq!(result.expect("stream succeeds without usage").effective_model, "mock-main");
        assert_eq!(store.query_all(&crate::usage::UsageFilter::default()).len(), 1);
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn usage_records_openai_fallback_model_and_skips_failed_turns() {
        let server = spawn_mock_server(|index, _body| match index {
            0 => MockResponse::json(500, json!({"error": {"message": "internal failure"}})),
            1 => MockResponse::sse(text_sse_string(&["BACKUP_OK"], 3, 2)),
            _ => MockResponse::json(400, json!({"error": {"message": "bad request"}})),
        })
        .await;
        let (sleep, _) = instant_sleep();
        let client = test_openai_client(
            &server,
            "openai/bad-model",
            "sk-openai-fake-key-123",
            0,
            vec!["good-model"],
            sleep,
        );
        let dir = crate::agents::testing::TempDir::new("openai-usage-fallback");
        let store = crate::usage::UsageStore::open(dir.path().join("usage.jsonl"));
        let mut meta = test_usage_meta(&store);
        meta.requested_model = "openai/bad-model".into();
        let messages = vec![MessageParam::user("hi")];

        let (result, text) = run_turn_with_usage(&client, &messages, Some(&meta)).await;
        let response = result.expect("fallback succeeds");
        assert_eq!(text, "BACKUP_OK");
        assert_eq!(response.effective_model, "good-model");
        assert_eq!(response.provider, "openai");
        let records = store.query_all(&crate::usage::UsageFilter::default());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].model, "good-model", "effective model after fallback");
        assert_eq!(records[0].requested_model, "openai/bad-model");
        assert_eq!(records[0].provider, "openai");
        assert_eq!(records[0].input_tokens, 3);
        assert_eq!(records[0].output_tokens, 2);

        // A failed turn (non-retryable 400) records nothing.
        assert!(run_turn_with_usage(&client, &messages, Some(&meta)).await.0.is_err());
        assert_eq!(store.query_all(&crate::usage::UsageFilter::default()).len(), 1);
    }

    #[test]
    fn retry_after_supports_ms_header_and_http_date() {
        use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};

        let mut headers = HeaderMap::new();
        headers.insert("retry-after-ms", HeaderValue::from_static("1500"));
        assert_eq!(parse_retry_after_ms(&headers), Some(1_500));

        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("2"));
        assert_eq!(parse_retry_after_ms(&headers), Some(2_000));

        // HTTP-date far in the future is clamped to MAX_RETRY_AFTER_MS.
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("Wed, 21 Oct 2099 07:28:00 GMT"));
        assert_eq!(parse_retry_after_ms(&headers), Some(MAX_RETRY_AFTER_MS));

        // Past HTTP-date / malformed / unknown values are ignored.
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"));
        assert_eq!(parse_retry_after_ms(&headers), None);
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("not a date"));
        assert_eq!(parse_retry_after_ms(&headers), None);
    }

    #[tokio::test]
    async fn http_stream_error_frame_business_error_is_not_retried() {
        let error_sse = format!(
            "data: {}\n\n",
            json!({"error": {"type": "invalid_request_error", "message": "bad model"}})
        );
        let server = spawn_mock_server(move |_idx, _b| MockResponse::sse(error_sse.clone())).await;
        let (sleep, delays) = instant_sleep();
        let client = test_openai_client(
            &server,
            "openai/mock-main",
            "k",
            3,
            vec!["openai/backup"],
            sleep,
        );
        let messages = vec![MessageParam::user("hi")];
        let (result, _t, _th, notices) = run_turn(&client, &messages, Vec::new(), None).await;
        let err = match result {
            Ok(_) => panic!("invalid_request_error frame must fail"),
            Err(err) => err,
        };
        assert!(err.message.contains("error event"), "{}", err.message);
        assert!(err.message.contains("bad model"), "{}", err.message);
        assert!(notices.is_empty(), "business error must not retry or fallback: {notices:?}");
        assert!(delays.lock().unwrap().is_empty());
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn http_stream_error_frame_transient_error_is_retried() {
        let error_sse = format!(
            "data: {}\n\n",
            json!({"error": {"type": "rate_limit_error", "message": "slow down"}})
        );
        let ok_sse = text_sse_string(&["recovered"], 2, 1);
        let server = spawn_mock_server(move |idx, _b| {
            if idx == 0 {
                MockResponse::sse(error_sse.clone())
            } else {
                MockResponse::sse(ok_sse.clone())
            }
        })
        .await;
        let (sleep, _) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 1, vec![], sleep);
        let messages = vec![MessageParam::user("hi")];
        let (result, text, _th, notices) = run_turn(&client, &messages, Vec::new(), None).await;
        assert_eq!(text, "recovered");
        assert!(result.is_ok());
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(notices[0].phase, RETRY_PHASE_RETRY);
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn http_malformed_sse_chunk_and_json_body_fail_without_retrying() {
        // Malformed SSE JSON chunk: non-retryable.
        let server = spawn_mock_server(|_idx, _b| MockResponse::sse("data: {not json}\n\n".into())).await;
        let (sleep, _) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 2, vec!["openai/backup"], sleep);
        let messages = vec![MessageParam::user("hi")];
        let (result, _t, _th, notices) = run_turn(&client, &messages, Vec::new(), None).await;
        assert!(result.is_err());
        assert!(notices.is_empty(), "{notices:?}");
        assert_eq!(server.requests.lock().unwrap().len(), 1);

        // Malformed non-streaming JSON body: non-retryable.
        let server = spawn_mock_server(|_idx, _b| MockResponse {
            status: 200,
            content_type: "application/json".into(),
            extra_headers: Vec::new(),
            body: "{broken json".into(),
            splits: Vec::new(),
            truncated: false,
            delay_before_headers: Duration::ZERO,
            delay_before_body: Duration::ZERO,
        })
        .await;
        let (sleep, _) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 2, vec![], sleep);
        let (result, _t, _th, notices) = run_turn(&client, &messages, Vec::new(), None).await;
        let err = match result {
            Ok(_) => panic!("broken JSON body must fail"),
            Err(err) => err,
        };
        assert!(err.message.contains("failed to decode OpenAI JSON response"), "{}", err.message);
        assert!(notices.is_empty(), "{notices:?}");
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn http_json_response_body_cap_is_enforced() {
        let big_body = format!("{{\"pad\":\"{}\"}}", "a".repeat(MAX_JSON_RESPONSE_BYTES));
        let server = spawn_mock_server(move |_idx, _b| MockResponse {
            status: 200,
            content_type: "application/json".into(),
            extra_headers: Vec::new(),
            body: big_body.clone(),
            splits: Vec::new(),
            truncated: false,
            delay_before_headers: Duration::ZERO,
            delay_before_body: Duration::ZERO,
        })
        .await;
        let (sleep, _) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 0, vec![], sleep);
        let messages = vec![MessageParam::user("hi")];
        let (result, _t, _th, _notices) = run_turn(&client, &messages, Vec::new(), None).await;
        let err = match result {
            Ok(_) => panic!("oversized JSON response must be rejected"),
            Err(err) => err,
        };
        assert!(err.message.contains("exceeded"), "{}", err.message);
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn wire_request_moves_user_context_meta_to_trailing_user_message() {
        use crate::context::user_context::UserContext;
        let server = spawn_mock_server(move |_idx, _b| {
            MockResponse::sse(text_sse_string(&["ok"], 1, 1))
        })
        .await;
        let (sleep, _) = instant_sleep();
        let client = test_openai_client(&server, "openai/mock-main", "k", 0, vec![], sleep);
        let meta = UserContext::date_only("2026-12-21").meta_message();
        let messages = vec![meta, MessageParam::user("hello")];
        let (result, _t, _th, _notices) = run_turn(&client, &messages, Vec::new(), None).await;
        assert!(result.is_ok());
        let reqs = server.requests.lock().unwrap();
        let body_messages = reqs[0].body["messages"].as_array().unwrap();
        // system + one user (no consecutive user messages, no leading meta message).
        assert_eq!(body_messages.len(), 2, "{body_messages:?}");
        assert_eq!(body_messages[0]["role"], "system");
        assert_eq!(body_messages[1]["role"], "user");
        let user_text = body_messages[1]["content"].as_str().unwrap_or_default();
        assert!(user_text.starts_with("hello"), "{user_text}");
        assert!(user_text.contains("# currentDate"), "{user_text}");
    }

    #[tokio::test]
    async fn routed_fallback_provider_routes_claude_models_to_anthropic() {
        let cfg = Config {
            model: "openai/main".into(),
            base_url: Some("http://127.0.0.1:1".into()),
            api_key: Some("sk-ant-test".into()),
            openai_base_url: Some("http://127.0.0.1:9/v1".into()),
            openai_api_key: Some("sk-openai-test".into()),
            ..Config::default()
        };
        let client = OpenAiClient::from_config_with_sleep(&cfg, instant_sleep().0).unwrap();
        // A plain Claude model resolves to Anthropic → routed provider is built.
        let routed = client.routed_fallback_provider("claude-sonnet-5");
        assert!(matches!(routed, Some(Ok(_))), "claude fallback must route to Anthropic");
        // openai/ and plain OpenAI-style candidates stay on this OpenAI client.
        assert!(client.routed_fallback_provider("openai/gpt-4o").is_none());
        assert!(client.routed_fallback_provider("gpt-4o-mini").is_none());
    }
}
