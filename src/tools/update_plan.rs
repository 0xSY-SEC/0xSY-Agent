//! `update_plan` — the main agent's numbered task plan (rendered in the Web console next to
//! the subagent list with per-step status and progress).
//!
//! The tool validates/normalizes the model-supplied plan, emits
//! [`AgentEvent::PlanUpdate`] on the current run's event channel (the Web runner persists it
//! and publishes a `plan` session SSE event) and echoes the canonical numbered list back to
//! the model.

use crate::core::events::AgentEvent;
use crate::plan::{self, PlanStatus, SessionPlan};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::path::PathBuf;

/// Model-facing name of the tool.
pub const UPDATE_PLAN_TOOL_NAME: &str = "update_plan";

fn persistence_target(ctx: &ToolContext) -> Option<(PathBuf, String)> {
    let parent = ctx.parent_agent.as_ref()?;
    if parent.session_dir.as_os_str().is_empty() {
        return None;
    }
    let session_id = if parent.session_id.trim().is_empty() {
        ctx.session_id.clone().unwrap_or_default()
    } else {
        parent.session_id.clone()
    };
    let session_id = session_id.trim().to_string();
    if session_id.is_empty() {
        None
    } else {
        Some((parent.session_dir.clone(), session_id))
    }
}

/// Built-in `update_plan` tool. Main agent only.
pub struct UpdatePlanTool;

impl UpdatePlanTool {
    pub fn new() -> Self {
        Self
    }
}

impl Default for UpdatePlanTool {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Tool for UpdatePlanTool {
    fn name(&self) -> &str {
        UPDATE_PLAN_TOOL_NAME
    }

    fn description(&self) -> &str {
        "Create or update the main agent's numbered task plan that the user sees in the console (steps 1, 2, 3, ... with status and progress). Call it at the start of every multi-step task with the complete ordered step list (status `pending`), then call it again whenever progress changes: mark the current step `in_progress` with a short `note`, mark finished steps `completed`, and always send the complete list (each call replaces the previous plan). Keep the same step order and numbering across updates. Send `plan: []` to clear the plan. Main agent only — subagents must not call it. Fork subagents cannot use this tool: it is inherited only because a fork shares the parent's tool array for prompt caching, and calling it from a fork is rejected."
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "plan": {
                    "type": "array",
                    "description": "The complete ordered task plan. Each call replaces the previous plan; keep the step order/numbering stable across updates. Pass [] to clear the plan.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "step": {
                                "type": "string",
                                "description": "Short step title, displayed after its 1-based step number."
                            },
                            "status": {
                                "type": "string",
                                "enum": ["pending", "in_progress", "completed"],
                                "description": "Step status. At most one step may be in_progress."
                            },
                            "note": {
                                "type": "string",
                                "description": "Optional short progress or result note for this step (e.g. what is being tested or found so far)."
                            }
                        },
                        "required": ["step", "status"]
                    }
                }
            },
            "required": ["plan"]
        })
    }

    /// Any call carrying a `plan` mutates the persisted session plan, so Plan mode must gate
    /// it like any other write. An input without `plan` is rejected by parsing before any
    /// state change, so it cannot bypass Plan mode for a real update.
    fn is_read_only(&self, input: &Value) -> bool {
        input.get("plan").is_none()
    }

    /// Plans must be applied in call order (a later call replaces the earlier plan).
    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        false
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        // The session plan belongs to the main agent. Subagents (including forked ones that
        // inherit the parent's tool registry) report progress to their parent instead.
        let depth = ctx
            .parent_agent
            .as_ref()
            .map(|parent| parent.agent_depth)
            .unwrap_or(0);
        let caller_is_main = ctx
            .caller_id
            .as_deref()
            .map(str::trim)
            .is_none_or(|id| id.is_empty() || id == "main");
        if depth > 0 || !caller_is_main {
            return Ok(ToolResult::error(
                "`update_plan` is only available to the main agent; subagents should report progress to the parent instead.",
            ));
        }

        let items = match plan::parse_plan_input(&input) {
            Ok(items) => items,
            Err(err) => return Ok(ToolResult::error(format!("invalid plan: {err}"))),
        };
        let plan = SessionPlan {
            items,
            updated_at_ms: plan::now_ms(),
        };
        // Persist here (not only in the Web runner event consumer) so CLI sessions keep their
        // plan across restarts too; a persistence failure is surfaced to the model rather than
        // silently reported as success.
        if let Some((dir, session_id)) = persistence_target(ctx) {
            let result = if plan.items.is_empty() {
                plan::delete_plan(&dir, &session_id)
            } else {
                plan::save_plan(&dir, &session_id, &plan)
            };
            if let Err(err) = result {
                tracing::warn!(
                    session_id = %session_id,
                    %err,
                    "failed to persist session plan"
                );
                return Ok(ToolResult::error(format!(
                    "failed to persist session plan: {err}"
                )));
            }
        }
        if let Some(tx) = &ctx.subagent_event_tx {
            let _ = tx.send(AgentEvent::PlanUpdate { plan: plan.clone() });
        }
        if plan.items.is_empty() {
            return Ok(ToolResult::ok("任务计划已清空。").with_summary("任务计划已清空"));
        }

        let total = plan.items.len();
        let completed = plan
            .items
            .iter()
            .filter(|item| item.status == PlanStatus::Completed)
            .count();
        let in_progress = plan
            .items
            .iter()
            .filter(|item| item.status == PlanStatus::InProgress)
            .count();
        let pending = total - completed - in_progress;
        let mut out = format!(
            "任务计划已更新（共 {total} 步：已完成 {completed}，进行中 {in_progress}，待办 {pending}）："
        );
        for (index, item) in plan.items.iter().enumerate() {
            let note = item
                .note
                .as_deref()
                .map(|note| format!(" — {note}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "\n{}. [{}] {}{}",
                index + 1,
                item.status.as_str(),
                item.step,
                note
            ));
        }
        out.push_str("\n后续每次步骤状态或进度变化，都请再次调用 `update_plan` 传入完整列表（保持编号顺序不变）。");
        Ok(ToolResult::ok(out).with_summary(format!("任务计划 {completed}/{total}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::registry::AgentRegistry;
    use crate::agents::runtime::ParentAgentState;
    use crate::agents::testing::{ScriptedProvider, TempDir, parent_context};
    use crate::tools::registry::ToolRegistry;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use tokio::sync::mpsc;

    fn ctx(caller: Option<&str>, tx: Option<mpsc::UnboundedSender<AgentEvent>>) -> ToolContext {
        ToolContext {
            caller_id: caller.map(str::to_string),
            session_id: Some("sess-1".into()),
            project_id: None,
            cwd: PathBuf::from("."),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 30_000,
            tool_output_dir: std::env::temp_dir(),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: tx,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        }
    }

    #[tokio::test]
    async fn update_plan_emits_event_and_echoes_numbered_plan() {
        let tool = UpdatePlanTool::new();
        assert_eq!(tool.name(), "update_plan");
        assert!(!tool.is_read_only(&json!({"plan": []})), "plan updates write session state");
        assert!(!tool.is_read_only(&json!({"plan": [{"step": "a", "status": "pending"}]})));
        assert!(!tool.is_concurrency_safe(&json!({})));
        assert_eq!(tool.input_schema()["required"], json!(["plan"]));

        let (tx, mut rx) = mpsc::unbounded_channel();
        let result = tool
            .call(
                json!({
                    "plan": [
                        {"step": "信息收集", "status": "completed"},
                        {"step": "目录枚举", "status": "in_progress", "note": "扫描 3 个目录"},
                        {"step": "漏洞验证", "status": "pending"}
                    ]
                }),
                &ctx(Some("main"), Some(tx)),
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("共 3 步：已完成 1，进行中 1，待办 1"));
        assert!(result.content.contains("1. [completed] 信息收集"));
        assert!(result.content.contains("2. [in_progress] 目录枚举 — 扫描 3 个目录"));
        assert!(result.content.contains("3. [pending] 漏洞验证"));
        assert_eq!(result.summary.as_deref(), Some("任务计划 1/3"));

        match rx.recv().await.expect("plan event") {
            AgentEvent::PlanUpdate { plan } => {
                assert_eq!(plan.items.len(), 3);
                assert_eq!(plan.items[1].status, PlanStatus::InProgress);
                assert_eq!(plan.items[1].note.as_deref(), Some("扫描 3 个目录"));
                assert!(plan.updated_at_ms > 0);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    fn parent_state(dir: &Path, session_id: &str, depth: u32) -> Arc<ParentAgentState> {
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let agents = AgentRegistry::with_user_dir(dir, None);
        let mut parent = parent_context(provider, ToolRegistry::new(), dir, agents);
        parent.session_id = session_id.to_string();
        parent.session_dir = dir.join("sessions");
        parent.agent_depth = depth;
        Arc::new(ParentAgentState::from_context(&parent))
    }

    #[tokio::test]
    async fn update_plan_persists_and_clears_for_cli_like_contexts_and_reports_failure() {
        let dir = TempDir::new("plan-persist");
        let parent = parent_state(dir.path(), "sess-plan", 0);
        let tool = UpdatePlanTool::new();
        let sessions = dir.path().join("sessions");
        let mut ok_ctx = ctx(Some("main"), None);
        ok_ctx.parent_agent = Some(Arc::clone(&parent));

        let result = tool
            .call(
                json!({"plan": [
                    {"step": "one", "status": "in_progress"},
                    {"step": "two", "status": "pending"}
                ]}),
                &ok_ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        let stored = plan::load_plan(&sessions, "sess-plan").expect("plan persisted by tool");
        assert_eq!(stored.items.len(), 2);
        assert_eq!(stored.items[0].step, "one");
        assert_eq!(stored.items[0].status, PlanStatus::InProgress);

        let result = tool.call(json!({"plan": []}), &ok_ctx).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(plan::load_plan(&sessions, "sess-plan").is_none(), "clear removes the plan file");

        // Persist failure -> error result, no event.
        let fail_dir = TempDir::new("plan-persist-fail");
        std::fs::write(fail_dir.path().join("sessions"), b"not a directory").unwrap();
        let fail_parent = parent_state(fail_dir.path(), "sess-fail", 0);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut fail_ctx = ctx(Some("main"), Some(tx));
        fail_ctx.parent_agent = Some(fail_parent);
        let result = tool
            .call(json!({"plan": [{"step": "x", "status": "pending"}]}), &fail_ctx)
            .await
            .unwrap();
        assert!(result.is_error, "{}", result.content);
        assert!(result.content.contains("failed to persist session plan"), "{}", result.content);
        assert!(rx.try_recv().is_err(), "no plan event on persist failure");
    }

    #[tokio::test]
    async fn update_plan_rejects_invalid_input_and_subagents() {
        let tool = UpdatePlanTool::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        // Invalid plan -> recoverable tool error, no event.
        let result = tool
            .call(
                json!({"plan": [
                    {"step": "a", "status": "in_progress"},
                    {"step": "b", "status": "in_progress"}
                ]}),
                &ctx(Some("main"), Some(tx.clone())),
            )
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("only one step may be in_progress"));
        assert!(rx.try_recv().is_err());

        // Subagent caller -> rejected, no event.
        let result = tool
            .call(
                json!({"plan": [{"step": "x", "status": "pending"}]}),
                &ctx(Some("a123456"), Some(tx.clone())),
            )
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("only available to the main agent"));
        assert!(rx.try_recv().is_err());

        // Empty plan clears and still emits an update event.
        let result = tool.call(json!({"plan": []}), &ctx(Some("main"), Some(tx))).await.unwrap();
        assert!(!result.is_error);
        assert!(result.content.contains("已清空"));
        match rx.recv().await.expect("clear event") {
            AgentEvent::PlanUpdate { plan } => assert!(plan.items.is_empty()),
            other => panic!("unexpected event: {other:?}"),
        }

        // Without an event channel (unit contexts) the call succeeds with a plain result.
        let result = tool
            .call(
                json!({"plan": [{"step": "only", "status": "pending"}]}),
                &ctx(Some("main"), None),
            )
            .await
            .unwrap();
        assert!(!result.is_error);
    }
}
