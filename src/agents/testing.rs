//! Shared test helpers for the agents / agent-tool unit tests (compiled only under `cfg(test)`).

use crate::agents::registry::AgentRegistry;
use crate::config::Config;
use crate::context::user_context::UserContext;
use crate::core::AgentContext;
use crate::providers::{
    LlmError, LlmProvider, LlmTurnRequest, LlmTurnResponse, TextCallback, ThinkingCallback,
};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::registry::ToolRegistry;
use anthropic::types::messages::{Message, MessageParam};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Temporary directory that removes itself on drop.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("oxsy-agents-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One scripted model reply.
#[derive(Clone)]
pub(crate) enum ScriptedReply {
    Message { deltas: Vec<String>, message: Value },
    MessageWithThinking { thinking: Vec<String>, deltas: Vec<String>, message: Value },
    Fail(String),
}

/// What the scripted provider saw for one request.
#[derive(Debug, Clone)]
pub(crate) struct SeenRequest {
    pub system: String,
    pub messages: Value,
    pub tool_names: Vec<String>,
    /// Reasoning effort sent with the request (`LlmTurnRequest::reasoning_effort`).
    pub reasoning_effort: Option<String>,
}

/// Scripted [`LlmProvider`]: pops replies from a queue and records every request.
#[derive(Clone)]
pub(crate) struct ScriptedProvider {
    replies: Arc<Mutex<VecDeque<ScriptedReply>>>,
    seen: Arc<Mutex<Vec<SeenRequest>>>,
}

impl ScriptedProvider {
    pub(crate) fn new(replies: Vec<ScriptedReply>) -> Self {
        Self {
            replies: Arc::new(Mutex::new(replies.into())),
            seen: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(crate) fn seen(&self) -> Vec<SeenRequest> {
        self.seen.lock().unwrap().clone()
    }
}

#[async_trait]
impl LlmProvider for ScriptedProvider {
    async fn stream_turn<'a>(
        &'a self,
        req: LlmTurnRequest<'a>,
        on_text: TextCallback<'a>,
        on_thinking: ThinkingCallback<'a>,
    ) -> Result<LlmTurnResponse, LlmError> {
        let tool_names = req
            .tools
            .iter()
            .filter_map(|tool| {
                serde_json::to_value(tool)
                    .ok()
                    .and_then(|value| value.get("name").and_then(Value::as_str).map(str::to_string))
            })
            .collect();
        self.seen.lock().unwrap().push(SeenRequest {
            system: req.system.to_string(),
            messages: serde_json::to_value(req.messages).unwrap(),
            tool_names,
            reasoning_effort: req.reasoning_effort.map(str::to_string),
        });
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| LlmError::new("scripted replies exhausted"))?;
        match reply {
            ScriptedReply::Fail(message) => Err(LlmError::new(message)),
            ScriptedReply::Message { deltas, message } => {
                for delta in &deltas {
                    on_text(delta);
                }
                let message: Message = serde_json::from_value(message)
                    .map_err(|e| LlmError::new(format!("bad scripted message: {e}")))?;
                let stop_reason = message.stop_reason.clone();
                crate::providers::llm::record_success(
                    req.usage,
                    "test-model",
                    "anthropic",
                    &message,
                );
                Ok(LlmTurnResponse {
                    message,
                    stop_reason,
                    malformed_tool_calls: Default::default(),
                    effective_model: "test-model".into(),
                    provider: "anthropic".into(),
                })
            }
            ScriptedReply::MessageWithThinking { thinking, deltas, message } => {
                for delta in &thinking {
                    on_thinking(delta);
                }
                for delta in &deltas {
                    on_text(delta);
                }
                let message: Message = serde_json::from_value(message)
                    .map_err(|e| LlmError::new(format!("bad scripted message: {e}")))?;
                let stop_reason = message.stop_reason.clone();
                crate::providers::llm::record_success(
                    req.usage,
                    "test-model",
                    "anthropic",
                    &message,
                );
                Ok(LlmTurnResponse {
                    message,
                    stop_reason,
                    malformed_tool_calls: Default::default(),
                    effective_model: "test-model".into(),
                    provider: "anthropic".into(),
                })
            }
        }
    }
}

/// Build a scripted assistant message with the fixed test usage (input 12, output 7).
pub(crate) fn message_json(content: Value, stop_reason: &str) -> Value {
    json!({
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "test-model",
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": null,
        "usage": {
            "input_tokens": 12,
            "output_tokens": 7,
            "cache_read_input_tokens": 0,
            "cache_creation_input_tokens": 0
        }
    })
}

pub(crate) fn text_block(text: &str) -> Value {
    json!({"type": "text", "text": text})
}

pub(crate) fn tool_use_block(id: &str, name: &str, input: Value) -> Value {
    json!({"type": "tool_use", "id": id, "name": name, "input": input})
}

/// Scripted reply: assistant asks for tool calls (`stop_reason = tool_use`).
pub(crate) fn tool_use_reply(calls: &[(&str, &str, Value)]) -> ScriptedReply {
    let blocks: Vec<Value> = calls
        .iter()
        .map(|(id, name, input)| tool_use_block(id, name, input.clone()))
        .collect();
    ScriptedReply::Message { deltas: Vec::new(), message: message_json(json!(blocks), "tool_use") }
}

/// Scripted reply: plain final text (`stop_reason = end_turn`).
pub(crate) fn end_turn_reply(text: &str) -> ScriptedReply {
    ScriptedReply::Message {
        deltas: vec![text.to_string()],
        message: message_json(json!([text_block(text)]), "end_turn"),
    }
}

/// Scripted reply with a thinking block followed by text (`stop_reason = end_turn`).
pub(crate) fn thinking_end_turn_reply(thinking: &str, text: &str) -> ScriptedReply {
    ScriptedReply::MessageWithThinking {
        thinking: vec![thinking.to_string()],
        deltas: vec![text.to_string()],
        message: message_json(
            json!([
                {"type": "thinking", "thinking": thinking, "signature": "sig-test"},
                text_block(text),
            ]),
            "end_turn",
        ),
    }
}

/// Scripted reply with a thinking block followed by tool calls (`stop_reason = tool_use`).
pub(crate) fn thinking_tool_use_reply(
    thinking: &str,
    calls: &[(&str, &str, Value)],
) -> ScriptedReply {
    let mut blocks = vec![json!({"type": "thinking", "thinking": thinking, "signature": "sig-test"})];
    for (id, name, input) in calls {
        blocks.push(tool_use_block(id, name, input.clone()));
    }
    ScriptedReply::MessageWithThinking {
        thinking: vec![thinking.to_string()],
        deltas: Vec::new(),
        message: message_json(json!(blocks), "tool_use"),
    }
}

/// A tool with a fixed name that echoes its input (used to populate test tool pools).
pub(crate) struct NamedTool(pub &'static str);

#[async_trait]
impl Tool for NamedTool {
    fn name(&self) -> &str {
        self.0
    }

    fn description(&self) -> &str {
        "test tool"
    }

    fn input_schema(&self) -> Value {
        json!({"type": "object", "properties": {"text": {"type": "string"}}})
    }

    async fn call(&self, input: Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        Ok(ToolResult::ok(format!("{}:{}", self.0, input["text"].as_str().unwrap_or(""))))
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        true
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        true
    }
}

/// Registry with fake tools named `bash`, `read`, `write`, `edit`, `glob`, `grep`, `agent`,
/// `skill`.
pub(crate) fn fake_tool_registry() -> ToolRegistry {
    let mut registry = ToolRegistry::new();
    for name in ["bash", "read", "write", "edit", "glob", "grep", "agent", "skill"] {
        registry.register(Arc::new(NamedTool(name)));
    }
    registry
}

/// Registry with the real built-in tools except `agent`, plus a custom `agent` tool.
pub(crate) fn builtin_registry_with_agent(agent_tool: Arc<dyn Tool>) -> ToolRegistry {
    let mut registry = ToolRegistry::new();
    for tool in crate::tools::builtin_tools() {
        if tool.name() != "agent" {
            registry.register(tool);
        }
    }
    registry.register(agent_tool);
    registry
}

/// Build a deterministic parent [`AgentContext`] for tests.
pub(crate) fn parent_context(
    provider: Arc<dyn LlmProvider>,
    tools: ToolRegistry,
    cwd: &Path,
    agents: AgentRegistry,
) -> AgentContext {
    let cfg = Config {
        model: "test-model".into(),
        max_turns: 10,
        cwd: cwd.to_path_buf(),
        ..Config::default()
    };
    let mut ctx = AgentContext::from_config(&cfg, provider, Arc::new(tools));
    ctx.agents = Arc::new(agents);
    ctx.system_prompt = "parent system prompt".into();
    ctx.user_context = UserContext::date_only("2026-12-21");
    ctx.tool_ctx.tool_output_dir = cwd.join("tool-output");
    // Keep session files out of the real ~/.0xsy/sessions directory.
    ctx.session_dir = cwd.join("sessions");
    ctx
}

/// Concatenated text of a `MessageParam` (string or text blocks).
pub(crate) fn message_text(message: &MessageParam) -> String {
    match message.content().as_deref() {
        Some(anthropic::types::messages::MessageContentParam::Text(text)) => text.clone(),
        Some(anthropic::types::messages::MessageContentParam::Blocks(blocks)) => blocks
            .iter()
            .filter_map(|block| match block {
                anthropic::types::messages::ContentBlockParam::Text(text) => Some(text.text.clone()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

/// All `tool_result` blocks in a serialized request: `(tool_use_id, is_error, content)`.
pub(crate) fn tool_results_in_messages(messages: &Value) -> Vec<(String, bool, String)> {
    let mut out = Vec::new();
    let Some(array) = messages.as_array() else { return out };
    for message in array {
        let Some(blocks) = message.get("content").and_then(Value::as_array) else { continue };
        for block in blocks {
            if block.get("type").and_then(Value::as_str) == Some("tool_result") {
                let id = block["tool_use_id"].as_str().unwrap_or("").to_string();
                let is_error = block["is_error"].as_bool().unwrap_or(false);
                let content = block["content"].as_str().unwrap_or("").to_string();
                out.push((id, is_error, content));
            }
        }
    }
    out
}
