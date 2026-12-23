//! `send_message` tool: continue a background agent (design doc §2.7).
//!
//! * **Running** (`pending` / `running`) — the message is pushed into the task's shared
//!   inbox (and recorded in `pending_messages`); the agent loop drains it at the start of its
//!   next tool round and appends it to the child history as a user message.
//! * **Terminal** (`completed` / `failed` / `killed`) — the agent is resumed in the
//!   background: its context is rebuilt from the persisted transcript (`<id>.jsonl`) and
//!   metadata (`<id>.json`), the message is appended as a new user turn, a fresh task is
//!   registered under the same id and the runner is spawned again.
//! * **Unknown** id — an error result.

use crate::agents::runtime::resume_async_subagent;
use crate::prompts::TOOL_SEND_MESSAGE;
use crate::tasks::TaskRegistry;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::util::input_schema_for;
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

pub const SEND_MESSAGE_DESCRIPTION: &str = "Send a message to a background agent by its agentId / task id. If the agent \
is still running, the message is queued and delivered to it at its next tool round. If the agent has already finished, \
failed or been stopped, it is resumed in the background from its saved transcript with your message appended as a new \
user turn. In both cases the agent's reply arrives later as a `<task-notification>`.";

/// Input schema for the `send_message` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SendMessageInput {
    /// Target agent: the task id / agentId returned when it was launched.
    pub to: String,
    /// Message to deliver to the agent.
    pub message: String,
}

struct ParsedSendMessage {
    to: String,
    message: String,
}

fn parse_input(input: &Value) -> Result<ParsedSendMessage, String> {
    let to = match input.get("to") {
        Some(Value::String(to)) if !to.trim().is_empty() => to.trim().to_string(),
        Some(Value::String(_)) => return Err("send_message: `to` must not be empty".to_string()),
        Some(_) => return Err("send_message: `to` must be a string".to_string()),
        None => return Err("send_message: `to` is required".to_string()),
    };
    let message = match input.get("message") {
        Some(Value::String(message)) if !message.trim().is_empty() => message.clone(),
        Some(Value::String(_)) => return Err("send_message: `message` must not be empty".to_string()),
        Some(_) => return Err("send_message: `message` must be a string".to_string()),
        None => return Err("send_message: `message` is required".to_string()),
    };
    Ok(ParsedSendMessage { to, message })
}

fn registry(ctx: &ToolContext) -> Result<&TaskRegistry, ToolError> {
    ctx.tasks
        .as_deref()
        .ok_or_else(|| ToolError::new("send_message: task registry is not available"))
}

/// The `send_message` tool.
#[derive(Debug, Default, Clone)]
pub struct SendMessageTool;

impl SendMessageTool {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Tool for SendMessageTool {
    fn name(&self) -> &str {
        TOOL_SEND_MESSAGE
    }

    fn description(&self) -> &str {
        SEND_MESSAGE_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        input_schema_for::<SendMessageInput>()
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        false
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        true
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        parse_input(input).map(|_| ())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed = parse_input(&input).map_err(ToolError::new)?;
        let registry = registry(ctx)?;
        let Some(task) = registry.get(&parsed.to) else {
            return Err(ToolError::new(format!(
                "send_message: unknown agent/task `{}`",
                parsed.to
            )));
        };

        if !task.status.is_terminal() {
            registry.push_message(&parsed.to, parsed.message).await.ok_or_else(|| {
                ToolError::new(format!("send_message: unknown agent/task `{}`", parsed.to))
            })?;
            return Ok(ToolResult::ok(format!(
                "Message queued for delivery to {} at its next tool round.",
                parsed.to
            ))
            .with_summary(format!("message queued for {}", parsed.to)));
        }

        // Terminal task: resume it in the background from its persisted transcript.
        let parent = ctx.parent_agent.as_ref().ok_or_else(|| {
            ToolError::new("send_message: no active parent agent context to resume the agent")
        })?;
        let status = task.status.as_str();
        resume_async_subagent(parent, &parsed.to, &task.output_file, &parsed.message)
            .map_err(ToolError::new)?;
        Ok(ToolResult::ok(format!(
            "Agent {} was stopped ({status}); resumed it in the background with your message.",
            parsed.to
        ))
        .with_summary(format!("agent {} resumed in background", parsed.to)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::{TaskState, TaskStatus};
    use std::path::PathBuf;
    use std::sync::Arc;

    fn ctx_with_registry() -> (ToolContext, Arc<TaskRegistry>) {
        let registry = Arc::new(TaskRegistry::new());
        let ctx = ToolContext {
            caller_id: None,
            session_id: None,
            cwd: PathBuf::from("."),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 30_000,
            tool_output_dir: std::env::temp_dir(),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: Some(Arc::clone(&registry)),
            tools: None,
        };
        (ctx, registry)
    }

    fn running_task(id: &str) -> TaskState {
        let mut task = TaskState::new_agent(
            id,
            "chatty agent",
            "general-purpose",
            "test-model",
            PathBuf::from(format!("/tmp/agents/{id}.jsonl")),
        );
        task.status = TaskStatus::Running;
        task
    }

    #[test]
    fn schema_validation_and_flags() {
        let tool = SendMessageTool::new();
        let input = serde_json::json!({});
        assert_eq!(tool.name(), "send_message");
        assert!(!tool.is_read_only(&input));
        assert!(tool.is_concurrency_safe(&input));
        assert_eq!(tool.input_schema()["required"], serde_json::json!(["to", "message"]));
        let (ctx, _) = ctx_with_registry();
        assert!(tool.validate_input(&serde_json::json!({"to": "a1", "message": "hi"}), &ctx).is_ok());
        assert!(tool.validate_input(&serde_json::json!({"to": "a1"}), &ctx).is_err());
        assert!(tool.validate_input(&serde_json::json!({"to": "", "message": "hi"}), &ctx).is_err());
        assert!(tool.validate_input(&serde_json::json!({"to": "a1", "message": "  "}), &ctx).is_err());
    }

    #[tokio::test]
    async fn running_agent_message_is_queued_into_the_shared_inbox() {
        let tool = SendMessageTool::new();
        let (ctx, registry) = ctx_with_registry();
        let mut task = running_task("a1");
        let inbox = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        task.inbox = Some(Arc::clone(&inbox));
        registry.register(task);

        let result = tool
            .call(serde_json::json!({"to": "a1", "message": "please also check docs"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error);
        assert_eq!(
            result.content,
            "Message queued for delivery to a1 at its next tool round."
        );
        assert_eq!(inbox.lock().await.as_slice(), &["please also check docs".to_string()]);
        assert_eq!(registry.get("a1").unwrap().pending_messages, vec!["please also check docs".to_string()]);
    }

    #[tokio::test]
    async fn unknown_target_and_missing_registry_are_errors() {
        let tool = SendMessageTool::new();
        let (ctx, _registry) = ctx_with_registry();
        let err = tool
            .call(serde_json::json!({"to": "nope", "message": "hi"}), &ctx)
            .await
            .unwrap_err();
        assert!(err.message.contains("unknown agent/task `nope`"), "{}", err.message);

        let mut bare = ctx.clone();
        bare.tasks = None;
        let err = tool
            .call(serde_json::json!({"to": "a1", "message": "hi"}), &bare)
            .await
            .unwrap_err();
        assert!(err.message.contains("task registry is not available"), "{}", err.message);
    }

    #[tokio::test]
    async fn terminal_task_without_parent_context_is_an_error() {
        let tool = SendMessageTool::new();
        let (ctx, registry) = ctx_with_registry();
        let mut task = running_task("a2");
        task.status = TaskStatus::Completed;
        registry.register(task);

        let err = tool
            .call(serde_json::json!({"to": "a2", "message": "follow up"}), &ctx)
            .await
            .unwrap_err();
        assert!(err.message.contains("no active parent agent context"), "{}", err.message);
    }
}
