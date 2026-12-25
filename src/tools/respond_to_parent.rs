//! `respond_to_parent` tool: child-only mid-run channel to the main agent.
//!
//! Mirrors ZCode's `RespondToCoordinator`: while a subagent is still working it may queue a
//! concise `<subagent-message>` update/answer for its parent without ending the task. The
//! message lands in the shared [`TaskRegistry`]'s parent-message queue and is injected into
//! the main agent's history on its next model step (or wakes an idle web session to
//! auto-continue). The subagent's normal final report still arrives through
//! `<task-notification>` when the task finishes.
//!
//! The tool is only registered in fresh child tool pools (see
//! [`crate::agents::runtime`]); it is not part of the top-level builtin tool list, so the
//! main agent never sees it.

use crate::tasks::{TaskKind, TaskRegistry};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::util::input_schema_for;
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

pub const RESPOND_TO_PARENT_TOOL: &str = "respond_to_parent";
const MAX_SUMMARY_CHARS: usize = 200;

pub const RESPOND_TO_PARENT_DESCRIPTION: &str = "Send a short mid-task message or answer to the main agent that \
launched you, without ending your current task. Use this when the main agent sends you a message while you work \
and a reply is needed before you finish, or for a concise progress update. The main agent receives a \
`<subagent-message>` at its next step; this tool only queues the message (success does not mean the main agent \
has read or answered it). Continue your current task unless the main agent explicitly changes or ends it. Your \
normal final message remains your task report and is still delivered automatically when you finish.";

/// Input schema for `respond_to_parent`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RespondToParentInput {
    /// Message to the main agent (plain text; XML special characters are escaped).
    pub message: String,
    /// Optional short one-line summary shown in the parent UI/preview (defaults to the first
    /// line of `message`, capped at 200 characters).
    #[serde(default)]
    pub summary: Option<String>,
}

fn escape_xml_text(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

fn parse_input(input: &Value) -> Result<(String, String), String> {
    let message = match input.get("message") {
        Some(Value::String(text)) if !text.trim().is_empty() => text.trim().to_string(),
        Some(Value::String(_)) => {
            return Err("respond_to_parent: `message` must not be empty".to_string());
        }
        Some(_) => return Err("respond_to_parent: `message` must be a string".to_string()),
        None => return Err("respond_to_parent: `message` is required".to_string()),
    };
    let summary = match input.get("summary") {
        None | Some(Value::Null) => {
            message.lines().next().unwrap_or("").trim().to_string()
        }
        Some(Value::String(text)) => text.trim().to_string(),
        Some(_) => return Err("respond_to_parent: `summary` must be a string".to_string()),
    };
    let summary = if summary.is_empty() {
        "(no summary)".to_string()
    } else {
        truncate_chars(&summary, MAX_SUMMARY_CHARS)
    };
    Ok((message, summary))
}

/// Build the model-visible `<subagent-message>` carrier injected into the parent history.
pub fn format_subagent_message(
    agent_id: &str,
    agent_type: &str,
    summary: &str,
    message: &str,
) -> String {
    format!(
        "<subagent-message>\n\
         <agent-id>{}</agent-id>\n\
         <agent-type>{}</agent-type>\n\
         <summary>{}</summary>\n\
         <message>{}</message>\n\
         </subagent-message>",
        escape_xml_text(agent_id),
        escape_xml_text(agent_type),
        escape_xml_text(summary),
        escape_xml_text(message),
    )
}

/// The child-only `respond_to_parent` tool.
#[derive(Debug, Default, Clone)]
pub struct RespondToParentTool;

impl RespondToParentTool {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Tool for RespondToParentTool {
    fn name(&self) -> &str {
        RESPOND_TO_PARENT_TOOL
    }

    fn description(&self) -> &str {
        RESPOND_TO_PARENT_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        input_schema_for::<RespondToParentInput>()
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
        let (message, summary) = parse_input(&input).map_err(ToolError::new)?;
        let registry: &TaskRegistry = ctx
            .tasks
            .as_deref()
            .ok_or_else(|| ToolError::new("respond_to_parent: task registry is not available"))?;
        let caller = ctx
            .caller_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                ToolError::new("respond_to_parent: only a running subagent can respond to its parent")
            })?;
        if caller == "main" {
            return Err(ToolError::new(
                "respond_to_parent: only a running subagent can respond to its parent",
            ));
        }
        let task = registry.get(caller).ok_or_else(|| {
            ToolError::new(format!(
                "respond_to_parent: unknown subagent task `{caller}`"
            ))
        })?;
        if task.kind != TaskKind::Agent {
            return Err(ToolError::new(
                "respond_to_parent: only a running subagent can respond to its parent",
            ));
        }
        if task.status.is_terminal() {
            return Ok(ToolResult::error(format!(
                "respond_to_parent: subagent task `{caller}` already finished ({}); its final report is delivered automatically via <task-notification>",
                task.status
            )));
        }

        let carrier = format_subagent_message(&caller, &task.agent_type, &summary, &message);
        registry.push_parent_message(carrier);
        Ok(ToolResult::ok(
            "Response queued for the main agent. Continue the current task unless the main agent explicitly changed or ended it.",
        )
        .with_summary(format!("subagent message queued for {}", task.description)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::{TaskState, TaskStatus};
    use std::path::PathBuf;
    use std::sync::Arc;

    fn ctx_with_task(caller: Option<&str>) -> (ToolContext, Arc<TaskRegistry>) {
        let registry = Arc::new(TaskRegistry::new());
        let mut task = TaskState::new_agent(
            "a1",
            "worker task",
            "general-purpose",
            "test-model",
            PathBuf::from("/tmp/agents/a1.jsonl"),
        );
        task.status = TaskStatus::Running;
        registry.register(task);
        let ctx = ToolContext {
            caller_id: caller.map(str::to_string),
            session_id: Some("s1".into()),
            project_id: None,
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
            traffic: None,
        };
        (ctx, registry)
    }

    #[test]
    fn schema_validation() {
        let tool = RespondToParentTool::new();
        assert_eq!(tool.name(), "respond_to_parent");
        assert!(!tool.is_read_only(&serde_json::json!({})));
        assert!(tool.is_concurrency_safe(&serde_json::json!({})));
        let (ctx, _) = ctx_with_task(Some("a1"));
        assert!(tool.validate_input(&serde_json::json!({"message": "hi"}), &ctx).is_ok());
        assert!(tool.validate_input(&serde_json::json!({"message": "  "}), &ctx).is_err());
        assert!(tool.validate_input(&serde_json::json!({}), &ctx).is_err());
        assert!(tool.validate_input(&serde_json::json!({"message": "hi", "summary": 1}), &ctx).is_err());
    }

    #[tokio::test]
    async fn running_child_queues_escaped_subagent_message() {
        let tool = RespondToParentTool::new();
        let (ctx, registry) = ctx_with_task(Some("a1"));
        let result = tool
            .call(
                serde_json::json!({"message": "found <tag> & more", "summary": "progress <1>"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error);
        assert!(result.content.contains("Response queued for the main agent"));
        assert!(registry.has_pending_parent_messages());
        assert!(registry.has_pending_model_messages());
        let queued = registry.drain_parent_messages();
        assert_eq!(queued.len(), 1);
        assert!(queued[0].starts_with("<subagent-message>\n"), "{}", queued[0]);
        assert!(queued[0].contains("<agent-id>a1</agent-id>"), "{}", queued[0]);
        assert!(queued[0].contains("<agent-type>general-purpose</agent-type>"), "{}", queued[0]);
        assert!(queued[0].contains("<summary>progress &lt;1&gt;</summary>"), "{}", queued[0]);
        assert!(queued[0].contains("<message>found &lt;tag&gt; &amp; more</message>"), "{}", queued[0]);
        assert!(queued[0].ends_with("</subagent-message>"), "{}", queued[0]);
        assert!(!registry.has_pending_parent_messages());
    }

    #[tokio::test]
    async fn summary_defaults_to_first_line_and_is_capped() {
        let tool = RespondToParentTool::new();
        let (ctx, registry) = ctx_with_task(Some("a1"));
        let long = format!("{}\nsecond line", "x".repeat(260));
        tool.call(serde_json::json!({"message": long}), &ctx).await.unwrap();
        let queued = registry.drain_parent_messages();
        let summary = queued[0]
            .split_once("<summary>")
            .and_then(|(_, rest)| rest.split_once("</summary>"))
            .map(|(summary, _)| summary)
            .expect("summary element");
        assert_eq!(summary, "x".repeat(200));
        assert!(!summary.contains("second line"), "{summary}");
        assert!(queued[0].contains("<message>"), "{}", queued[0]);
    }

    #[tokio::test]
    async fn main_and_unknown_and_terminal_are_rejected() {
        let tool = RespondToParentTool::new();
        let (ctx, registry) = ctx_with_task(Some("main"));
        let err = tool.call(serde_json::json!({"message": "hi"}), &ctx).await.unwrap_err();
        assert!(err.message.contains("only a running subagent"), "{}", err.message);

        let (unknown, _) = ctx_with_task(Some("nope"));
        let err = tool.call(serde_json::json!({"message": "hi"}), &unknown).await.unwrap_err();
        assert!(err.message.contains("unknown subagent task"), "{}", err.message);

        registry.complete("a1", "done");
        let (terminal, _) = ctx_with_task(Some("a1"));
        // Complete in the fresh context's own registry too.
        let (_, terminal_registry) = ctx_with_task(Some("a1"));
        terminal_registry.complete("a1", "done");
        let ctx_terminal = ToolContext { tasks: Some(terminal_registry), ..terminal };
        let result = tool.call(serde_json::json!({"message": "late"}), &ctx_terminal).await.unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("already finished"), "{}", result.content);
    }
}
