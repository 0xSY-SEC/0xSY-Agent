//! `agent` tool: launch a subagent — synchronously and return its final report, or in the
//! background and return immediately (design doc §2, §4.4, §8.3).
//!
//! The tool looks up the requested [`AgentDefinition`] in the parent's [`AgentRegistry`]
//! and derives an isolated child context (see [`crate::agents::runtime`]).
//!
//! * **Synchronous** (`run_in_background: false`): runs the normal agent loop to completion.
//!   The `tool_result` sent back to the parent contains the child's final report wrapped in
//!   the anti-forgery frame (`[Subagent report]` + every report line indented) plus an
//!   unindented `agentId` / `<usage>` trailer.
//! * **Asynchronous** (the default when `run_in_background` is omitted, or
//!   `run_in_background: true`, or `background: true` on the definition): registers a task in
//!   the shared [`crate::tasks::TaskRegistry`], spawns the runner on Tokio and returns
//!   immediately with the `agentId` and `output_file`. When the subagent finishes, a
//!   `<task-notification>` is injected into the parent conversation.
//!
//! `is_read_only` and `is_concurrency_safe` are both `true`: the real permission checks
//! happen inside the child context when the subagent calls its own tools, and several
//! `agent` calls in one assistant message may run in parallel.

use crate::agents::definition::{SubagentContextMode, WORKTREE_ISOLATION};
use crate::agents::registry::GENERAL_PURPOSE_AGENT;
use crate::agents::runtime::{SubagentOptions, launch_async_subagent, run_subagent, wrap_subagent_report};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::util::input_schema_for;
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;

pub const AGENT_DESCRIPTION: &str = "\
Launch a subagent to handle a self-contained task and return its final report.\n\
\n\
## When to use\n\
- Handle small/single-step work yourself when one or a few direct tool calls finish it faster: one lookup, one request/replay, one quick verification, or a follow-up on context you already have. Do NOT spawn a worker for a trivial single-fact lookup or a single quick check.\n\
- Delegate work that benefits from parallelism, fresh context, or background execution: independent branches, long-running or bulk scans, broad searches, or large intermediate output (scan results, JS bundles, HTTP bodies) that would flood your context.\n\
- For security testing, do quick checks directly and delegate concrete larger execution to workers; keep planning, synthesis and user communication to yourself.\n\
- Once you delegate a search or batch, do not also run the same work yourself — wait for the worker (or reuse it with `send_message`).\n\
\n\
## Background and results\n\
- Subagents run in the background by default: the call returns an `agentId` immediately and a `<task-notification>` arrives when finished. After launching background workers, end your turn with a brief status update — do NOT hold the session open with a long `task_output` (`block: true`) wait. Use `task_output` with `block: false` for a quick status peek.\n\
- Never fabricate or predict a pending worker's results — the notification is never something you write yourself. If the user asks before it arrives, say it is still running.\n\
- Pass `run_in_background: false` for a single short task whose result you need immediately in this turn (one tool-call round-trip instead of waiting for a notification); use background workers when you can continue other work in parallel.\n\
- A subagent's report is NOT shown to the user — relay what matters in your own words.\n\
\n\
## Context and continuation\n\
- Fresh subagents cannot see your conversation history: the `prompt` must contain the goal, exact scope/constraints, relevant paths or blackboard keys, prior findings already ruled out, and what to report back.\n\
- Use `send_message` with a worker's `agentId` to continue it with its context intact; a new `agent` call starts fresh. Use `task_stop` to cancel work you no longer need.\n\
- Call `agent` multiple times in one response to run independent workers in parallel. Subagents cannot spawn further subagents.\n\
\n\
## Agent types and options\n\
- Built-in types: `general-purpose` (full execution tools), `explore` (read-only codebase search: read/glob/grep), `research` (web research: web_search/web_fetch/browser/traffic tools, no shell, cited report), `recon` (attack-surface mapping from captured JS/traffic without shell), `指挥` (master controller for the 0xSY Recon asset platform: list projects/scope, dispatch discovery tasks, wait and fetch assets/sites). Custom types come from `.0xsy/agents/*.md` and `~/.0xsy/agents/*.md`.\n\
- `context: \"fork\"` inherits your history, system prompt and tools (shares prompt cache); `isolation: \"worktree\"` runs in a separate git worktree.\n\
- `max_turns` (1–500) overrides the turn budget (defaults to agent definition `max_turns` or `subagent_max_turns`).\n\
- For security-testing tasks, the `prompt` MUST instruct the worker to record confirmed/suspected vulnerabilities with `traffic_annotate` (with reproducible PoC) before finishing. Fork subagents cannot use this tool: it is inherited only because a fork shares the parent's tool array for prompt caching, and calling it from a fork is rejected.";

/// Input schema for the `agent` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AgentInput {
    /// A short (3-5 word) description of the task, shown in tool activity summaries.
    pub description: String,
    /// The complete, self-contained task for the subagent.
    pub prompt: String,
    /// Agent type to use: `general-purpose` (default), `explore`, or a custom agent name.
    #[serde(default)]
    pub subagent_type: Option<String>,
    /// Optional model id for the subagent. Defaults to the agent definition's model, or
    /// inherits the parent's model (ignored for `context: "fork"`).
    #[serde(default)]
    pub model: Option<String>,
    /// Optional reasoning effort override for the subagent: one of `none`, `low`, `medium`,
    /// `high`, `xhigh`, `max`. Defaults to the agent definition's `effort` (frontmatter), or
    /// inherits the parent's reasoning effort when neither sets it.
    #[serde(default)]
    pub effort: Option<String>,
    /// Launch the subagent in the background and return immediately. Defaults to true (the
    /// agent definition's `background` flag or the session config); pass `false` to run
    /// synchronously and receive the result in this same tool call.
    #[serde(default)]
    pub run_in_background: Option<bool>,
    /// Conversation context for the subagent: `fresh` (default, starts with only the prompt)
    /// or `fork` (inherits the parent's history, system prompt and exact tool set to share
    /// its prompt cache).
    #[serde(default)]
    pub context: Option<String>,
    /// Isolation mode: `worktree` runs the subagent in a fresh git worktree of the parent's
    /// repository. Omit for normal execution in the parent working directory.
    #[serde(default)]
    pub isolation: Option<String>,
    /// Optional maximum number of model turns for the subagent (integer 1..=500). Defaults
    /// to the agent definition's `max_turns` frontmatter, or the global `subagent_max_turns`
    /// setting (default 50) when neither specifies one.
    #[serde(default)]
    pub max_turns: Option<u32>,
}

/// The `agent` tool.
#[derive(Debug, Default, Clone)]
pub struct SpawnAgentTool {
    /// Where subagent transcripts and metadata are written. `None` uses the default
    /// (`~/.0xsy/agents`, or a temp directory without a home directory).
    transcript_dir: Option<PathBuf>,
    /// Base directory for worktree isolation. `None` uses `~/.0xsy/worktrees` (or a temp
    /// directory without a home directory).
    worktree_base_dir: Option<PathBuf>,
}

impl SpawnAgentTool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a tool that persists transcripts under an explicit directory (tests / custom
    /// deployments).
    pub fn with_transcript_dir(dir: impl Into<PathBuf>) -> Self {
        Self { transcript_dir: Some(dir.into()), ..Self::default() }
    }

    /// Create worktrees under an explicit base directory instead of `~/.0xsy/worktrees`
    /// (tests / custom deployments).
    pub fn with_worktree_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.worktree_base_dir = Some(dir.into());
        self
    }
}

#[derive(Debug)]
struct ParsedAgentInput {
    description: String,
    prompt: String,
    subagent_type: String,
    model: Option<String>,
    effort: Option<String>,
    run_in_background: Option<bool>,
    context: Option<SubagentContextMode>,
    isolation: Option<String>,
    max_turns: Option<u32>,
}

fn parse_input(input: &Value) -> Result<ParsedAgentInput, String> {
    let field = |key: &str| input.get(key).and_then(Value::as_str).map(str::trim);
    let description = match field("description") {
        Some(description) if !description.is_empty() => description.to_string(),
        Some(_) => return Err("agent: `description` must not be empty".to_string()),
        None => return Err("agent: `description` is required and must be a string".to_string()),
    };
    let prompt = match field("prompt") {
        Some(prompt) if !prompt.is_empty() => prompt.to_string(),
        Some(_) => return Err("agent: `prompt` must not be empty".to_string()),
        None => return Err("agent: `prompt` is required and must be a string".to_string()),
    };
    let subagent_type = field("subagent_type")
        .filter(|value| !value.is_empty())
        .unwrap_or(GENERAL_PURPOSE_AGENT)
        .to_string();
    // `model` / `effort` must be strings when present: silently ignoring a non-string or
    // empty value would hide a malformed tool call (for example `model: 123`).
    let model = match input.get("model") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("agent: `model` must be a non-empty string".to_string());
            }
            Some(trimmed.to_string())
        }
        Some(_) => return Err("agent: `model` must be a string".to_string()),
    };
    let effort = match input.get("effort") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("agent: `effort` must be a non-empty string".to_string());
            }
            Some(
                crate::skills::expansion::parse_effort(trimmed).ok_or_else(|| {
                    format!(
                        "agent: invalid `effort` value `{trimmed}` (expected one of none, low, medium, high, xhigh, max)"
                    )
                })?,
            )
        }
        Some(_) => return Err("agent: `effort` must be a string".to_string()),
    };
    let run_in_background = match input.get("run_in_background") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => return Err("agent: `run_in_background` must be a boolean".to_string()),
    };
    let context = match field("context").filter(|value| !value.is_empty()) {
        None => None,
        Some(raw) => Some(
            raw.parse::<SubagentContextMode>()
                .map_err(|err| format!("agent: {err}"))?,
        ),
    };
    let isolation = match field("isolation").filter(|value| !value.is_empty()) {
        None => None,
        Some(raw) if raw.eq_ignore_ascii_case(WORKTREE_ISOLATION) => {
            Some(WORKTREE_ISOLATION.to_string())
        }
        Some(raw) => {
            return Err(format!(
                "agent: invalid `isolation` value `{raw}` (expected `{WORKTREE_ISOLATION}`)"
            ));
        }
    };
    let max_turns_limit = crate::config::MAX_SUBAGENT_MAX_TURNS;
    let max_turns = match input.get("max_turns") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let Some(raw) = value.as_u64() else {
                return Err(format!(
                    "agent: `max_turns` must be an integer between 1 and {max_turns_limit}"
                ));
            };
            if !(1..=u64::from(max_turns_limit)).contains(&raw) {
                return Err(format!(
                    "agent: `max_turns` must be between 1 and {max_turns_limit} (got {raw})"
                ));
            }
            Some(raw as u32)
        }
    };
    Ok(ParsedAgentInput {
        description,
        prompt,
        subagent_type,
        model,
        effort,
        run_in_background,
        context,
        isolation,
        max_turns,
    })
}

/// Whether an agent call runs in the background.
///
/// An explicit `run_in_background` in the tool input wins in normal CLI sessions; otherwise
/// the call is async when the definition sets `background: true` or the session config
/// defaults to background (`agent_background_default`, true by default). Coordinator mode
/// and auto-continue sessions (web, `wait_background_on_end == false`) always force async,
/// matching ZCode v4's hard always-background Agent tool so the main session never blocks on
/// a synchronous worker.
fn should_run_async(
    run_in_background: Option<bool>,
    def_background: bool,
    default_background: bool,
    coordinator_mode: bool,
    wait_background_on_end: bool,
) -> bool {
    coordinator_mode
        || !wait_background_on_end
        || run_in_background.unwrap_or(def_background || default_background)
}

#[async_trait]
impl Tool for SpawnAgentTool {
    fn name(&self) -> &str {
        "agent"
    }

    fn description(&self) -> &str {
        AGENT_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        input_schema_for::<AgentInput>()
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        true
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        true
    }

    fn validate_input(&self, input: &Value, ctx: &ToolContext) -> Result<(), String> {
        let parsed = parse_input(input)?;
        let parent = ctx
            .parent_agent
            .as_ref()
            .ok_or_else(|| "agent: no active parent agent context".to_string())?;
        if parent.agents.get(&parsed.subagent_type).is_none() {
            return Err(format!(
                "agent: unknown subagent_type `{}` (available: {})",
                parsed.subagent_type,
                parent.agents.names().join(", ")
            ));
        }
        Ok(())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed = parse_input(&input).map_err(ToolError::new)?;
        let parent = ctx
            .parent_agent
            .as_ref()
            .ok_or_else(|| ToolError::new("agent: no active parent agent context"))?;
        if parent.agent_depth >= 1 {
            return Err(ToolError::new(
                "agent: nested agents are disabled — fork/child agents (agent_depth >= 1) must execute the task directly and cannot call the `agent` tool",
            ));
        }
        let def = parent.agents.get(&parsed.subagent_type).cloned().ok_or_else(|| {
            ToolError::new(format!(
                "agent: unknown subagent_type `{}` (available: {})",
                parsed.subagent_type,
                parent.agents.names().join(", ")
            ))
        })?;

        let options = SubagentOptions {
            description: parsed.description.clone(),
            model: parsed.model.clone(),
            max_turns: parsed.max_turns,
            effort: parsed.effort.clone(),
            transcript_dir: self.transcript_dir.clone(),
            context: parsed.context,
            isolation: parsed.isolation.clone(),
            worktree_base_dir: self.worktree_base_dir.clone(),
            // Forwarded by the orchestrator per tool call: synchronous and background runs
            // stream the child's internal events to the parent event channel while it is open.
            parent_tool_use_id: ctx.parent_tool_use_id.clone(),
            subagent_event_tx: ctx.subagent_event_tx.clone(),
            ..SubagentOptions::default()
        };

        // Explicit `run_in_background` wins; otherwise `background: true` on the definition
        // or the session's `agent_background_default` (true by default) launches async.
        // Coordinator mode always launches workers asynchronously.
        let should_run_async = should_run_async(
            parsed.run_in_background,
            def.background,
            parent.agent_background_default,
            parent.coordinator_mode,
            parent.wait_background_on_end,
        );
        if should_run_async {
            let launch = launch_async_subagent(parent, &def, &parsed.prompt, options)
                .map_err(ToolError::new)?;
            tracing::info!(
                agent_id = %launch.agent_id,
                agent_type = %def.name,
                "agent launched in background"
            );
            // Worktree info is only reported once the worker finishes and the worktree is
            // actually kept (see the background runner appending it to the result); the
            // launch summary can still name the branch for visibility.
            let content = format!(
                "Async agent launched successfully.\nagentId: {}\noutput_file: {}\nThe agent is working in the background. You will be notified automatically when it completes.",
                launch.agent_id,
                launch.output_file.display()
            );
            let summary = match &launch.worktree {
                Some(worktree) => format!(
                    "agent {} launched in background [worktree {}]",
                    def.name, worktree.branch
                ),
                None => format!("agent {} launched in background", def.name),
            };
            return Ok(ToolResult::ok(content).with_summary(summary));
        }

        let outcome = run_subagent(parent, &def, &parsed.prompt, options)
            .await
            .map_err(|err| ToolError::new(err.message))?;

        // Only the report body is wrapped in the anti-forgery frame; the `agentId` / `<usage>` /
        // worktree trailer stays at column zero so the frontend can still parse it.
        let mut content = format!(
            "{}\n\nagentId: {}\n<usage>turns: {}, input_tokens: {}, output_tokens: {}, duration_ms: {}</usage>",
            wrap_subagent_report(&outcome.text),
            outcome.agent_id,
            outcome.turns,
            outcome.usage.input_tokens,
            outcome.usage.output_tokens,
            outcome.duration_ms,
        );
        if let Some(worktree) = &outcome.worktree {
            content.push('\n');
            content.push_str(&worktree.result_trailer());
        }
        let summary = match &outcome.worktree {
            Some(worktree) => format!(
                "agent {} → {} turns, {:.1}s [worktree {} kept]",
                def.name,
                outcome.turns,
                outcome.duration_ms as f64 / 1000.0,
                worktree.branch
            ),
            None => format!(
                "agent {} → {} turns, {:.1}s",
                def.name,
                outcome.turns,
                outcome.duration_ms as f64 / 1000.0
            ),
        };
        Ok(ToolResult::ok(content).with_summary(summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::registry::{AgentRegistry, GENERAL_PURPOSE_AGENT};
    use crate::agents::testing::{
        ScriptedProvider, ScriptedReply, SeenRequest, TempDir, builtin_registry_with_agent,
        end_turn_reply, message_json, message_text, parent_context, text_block,
        thinking_end_turn_reply, thinking_tool_use_reply, tool_results_in_messages,
        tool_use_block, tool_use_reply,
    };
    use crate::core::{AgentContext, AgentEvent, run_agent_loop};
    use crate::providers::{
        LlmError, LlmProvider, LlmTurnRequest, LlmTurnResponse, TextCallback, ThinkingCallback,
    };
    use crate::tasks::TaskStatus;
    use crate::tools::send_message::SendMessageTool;
    use crate::tools::task_output::TaskOutputTool;
    use crate::tools::task_stop::TaskStopTool;
    use anthropic::types::messages::Message;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::mpsc;

    fn tool_ctx_for(ctx: &AgentContext) -> ToolContext {
        ctx.execution_env().tool_ctx
    }

    fn parent_with_agent_tool(
        provider: Arc<dyn LlmProvider>,
        dir: &TempDir,
        transcripts: &std::path::Path,
    ) -> AgentContext {
        let agent_tool: Arc<dyn Tool> = Arc::new(SpawnAgentTool::with_transcript_dir(transcripts));
        let registry = builtin_registry_with_agent(agent_tool);
        let agents = AgentRegistry::with_user_dir(dir.path(), None);
        parent_context(provider, registry, dir.path(), agents)
    }

    fn agent_id_from_result(content: &str) -> String {
        content
            .lines()
            .find_map(|line| line.strip_prefix("agentId: "))
            .unwrap_or_else(|| panic!("missing agentId line in tool result: {content}"))
            .trim()
            .to_string()
    }

    fn list_files(dir: &std::path::Path) -> Vec<PathBuf> {
        match std::fs::read_dir(dir) {
            Ok(entries) => entries.filter_map(|entry| entry.ok().map(|entry| entry.path())).collect(),
            Err(_) => Vec::new(),
        }
    }

    #[test]
    fn agent_tool_is_read_only_concurrency_safe_and_has_expected_schema() {
        let tool = SpawnAgentTool::new();
        let input = json!({"description": "x", "prompt": "y"});
        assert_eq!(tool.name(), "agent");
        let description = tool.description();
        assert!(description.contains("MUST instruct the worker to record"), "{description}");
        assert!(description.contains("`traffic_annotate`"), "{description}");
        assert!(description.contains("with reproducible PoC"), "{description}");
        // Hybrid delegation policy: direct small work, delegate only when it pays off.
        assert!(description.contains("Handle small/single-step work yourself"), "{description}");
        assert!(description.contains("Do NOT spawn a worker for a trivial single-fact lookup"), "{description}");
        assert!(
            description.contains("Delegate work that benefits from parallelism, fresh context, or background execution"),
            "{description}"
        );
        assert!(
            !description.contains("prefer delegating concrete execution to workers"),
            "old blanket delegation guidance must be gone: {description}"
        );
        for section in [
            "## When to use",
            "## Background and results",
            "## Context and continuation",
            "## Agent types and options",
        ] {
            assert!(description.contains(section), "missing structured section `{section}`: {description}");
        }
        assert!(description.contains("do NOT hold the session open with a long `task_output` (`block: true`) wait"), "{description}");
        assert!(description.contains("A subagent's report is NOT shown to the user"), "{description}");
        assert!(description.contains("Never fabricate or predict a pending worker's results"), "{description}");
        assert!(description.contains("`context: \"fork\"`"), "{description}");
        assert!(description.contains("`isolation: \"worktree\"`"), "{description}");
        assert!(description.contains("`max_turns` (1–500) overrides the turn budget"), "{description}");
        assert!(description.contains("`subagent_max_turns`"), "{description}");
        assert!(tool.is_read_only(&input));
        assert!(tool.is_concurrency_safe(&input));
        let schema = tool.input_schema();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["required"], json!(["description", "prompt"]));
        // Optional fields accept strings (schemars emits `["string", "null"]` for Option).
        let accepts_string = |name: &str| {
            let ty = &schema["properties"][name]["type"];
            ty == "string" || ty.as_array().is_some_and(|types| types.iter().any(|t| t == "string"))
        };
        assert!(accepts_string("description"));
        assert!(accepts_string("prompt"));
        assert!(accepts_string("subagent_type"));
        assert!(accepts_string("model"));
        assert!(accepts_string("effort"), "effort: none | low | medium | high | xhigh | max");
        assert!(accepts_string("context"), "context: fresh | fork");
        assert!(accepts_string("isolation"), "isolation: worktree");
        // `run_in_background` is an optional boolean.
        let background_ty = &schema["properties"]["run_in_background"]["type"];
        assert!(
            background_ty == "boolean"
                || background_ty.as_array().is_some_and(|types| types.iter().any(|t| t == "boolean")),
            "run_in_background schema: {background_ty}"
        );
        // `max_turns` is an optional integer (schemars emits `["integer", "null"]` for Option).
        let max_turns_ty = &schema["properties"]["max_turns"]["type"];
        assert!(
            max_turns_ty == "integer"
                || max_turns_ty
                    .as_array()
                    .is_some_and(|types| types.iter().any(|t| t == "integer")),
            "max_turns schema: {max_turns_ty}"
        );
        assert!(
            !schema["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|name| name == "max_turns"),
            "max_turns must stay optional: {}",
            schema["required"]
        );
        assert!(description.contains("`max_turns`"), "{description}");
    }

    #[test]
    fn validate_input_checks_registry_prompt_description_and_parent_context() {
        let dir = TempDir::new("validate");
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let transcripts = dir.path().join("transcripts");
        let ctx = parent_with_agent_tool(provider, &dir, &transcripts);
        let tool_ctx = tool_ctx_for(&ctx);
        let tool = SpawnAgentTool::new();

        assert!(tool.validate_input(&json!({"description": "do a task", "prompt": "do it"}), &tool_ctx).is_ok());
        assert!(
            tool.validate_input(
                &json!({"description": "do a task", "prompt": "do it", "subagent_type": "explore"}),
                &tool_ctx
            )
            .is_ok()
        );

        let err = tool
            .validate_input(&json!({"description": "d", "prompt": "p", "subagent_type": "nope"}), &tool_ctx)
            .unwrap_err();
        assert!(err.contains("unknown subagent_type `nope`"), "{err}");
        assert!(err.contains("general-purpose") && err.contains("explore"), "{err}");

        let err = tool.validate_input(&json!({"description": "d", "prompt": "   "}), &tool_ctx).unwrap_err();
        assert!(err.contains("prompt"), "{err}");
        let err = tool.validate_input(&json!({"description": " ", "prompt": "p"}), &tool_ctx).unwrap_err();
        assert!(err.contains("description"), "{err}");
        let err = tool.validate_input(&json!({"prompt": "p"}), &tool_ctx).unwrap_err();
        assert!(err.contains("description"), "{err}");

        let mut bare = tool_ctx.clone();
        bare.parent_agent = None;
        let err = tool.validate_input(&json!({"description": "d", "prompt": "p"}), &bare).unwrap_err();
        assert!(err.contains("parent agent context"), "{err}");

        // context / isolation values are validated.
        for ok in [
            json!({"description": "d", "prompt": "p", "context": "fresh"}),
            json!({"description": "d", "prompt": "p", "context": "fork"}),
            json!({"description": "d", "prompt": "p", "isolation": "worktree"}),
        ] {
            assert!(tool.validate_input(&ok, &tool_ctx).is_ok(), "{ok}");
        }
        let err = tool
            .validate_input(&json!({"description": "d", "prompt": "p", "context": "replay"}), &tool_ctx)
            .unwrap_err();
        assert!(err.contains("context") && err.contains("replay"), "{err}");
        let err = tool
            .validate_input(&json!({"description": "d", "prompt": "p", "isolation": "remote"}), &tool_ctx)
            .unwrap_err();
        assert!(err.contains("isolation") && err.contains("remote"), "{err}");
    }

    #[tokio::test]
    async fn depth_guard_rejects_nested_agents() {
        let dir = TempDir::new("depth");
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let transcripts = dir.path().join("transcripts");
        let mut ctx = parent_with_agent_tool(provider, &dir, &transcripts);
        ctx.agent_depth = 1;
        let tool_ctx = tool_ctx_for(&ctx);
        let tool = SpawnAgentTool::new();
        assert!(tool.validate_input(&json!({"description": "d", "prompt": "p"}), &tool_ctx).is_ok());
        let err = tool
            .call(json!({"description": "d", "prompt": "p"}), &tool_ctx)
            .await
            .unwrap_err();
        assert!(err.message.contains("nested agents are disabled"), "{}", err.message);
        assert!(!transcripts.exists(), "a rejected nested call must not spawn a subagent");
    }

    #[tokio::test]
    async fn explore_subagent_runs_synchronously_and_returns_text_with_usage_trailer() {
        let dir = TempDir::new("sync-explore");
        let transcripts = dir.path().join("transcripts");
        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[(
                "toolu_a1",
                "agent",
                json!({
                    "description": "list files",
                    "subagent_type": "explore",
                    "run_in_background": false,
                    "prompt": "List the files in this directory."
                }),
            )]),
            end_turn_reply("Found: alpha.txt, beta.txt"),
            end_turn_reply("The directory contains alpha.txt and beta.txt."),
        ]));
        let mut ctx = parent_with_agent_tool(provider.clone(), &dir, &transcripts);
        ctx.push_user_message("parent question about the directory");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }

        assert_eq!(done.turns, 2, "parent turns: tool_use + end_turn; the child runs separately");

        let seen = provider.seen();
        assert_eq!(seen.len(), 3, "parent turn 1, child turn 1, parent turn 2");

        // Parent turn 1: normal prompt with the agent tool registered.
        assert_eq!(seen[0].system, "parent system prompt");
        assert!(seen[0].tool_names.iter().any(|name| name == "agent"));
        assert_eq!(seen[0].messages.as_array().unwrap().len(), 2, "meta + user prompt");

        // Child request: fresh conversation, explore-only tools, own system prompt.
        let child = &seen[1];
        assert!(child.system.contains("READ-ONLY"), "{}", child.system);
        assert!(child.system.contains("Subagent notes"), "{}", child.system);
        assert!(child.system.contains("Working directory: "), "{}", child.system);
        assert!(child.system.contains("Today's date: 20"), "{}", child.system);
        assert!(child.system.contains("Model: test-model"), "{}", child.system);
        assert!(!child.system.contains("parent system prompt"));
        assert_eq!(child.tool_names, vec!["read", "glob", "grep", "respond_to_parent"], "explore tool pool");
        assert!(!child.tool_names.iter().any(|name| name == "agent"));
        let child_messages = child.messages.as_array().unwrap();
        assert_eq!(child_messages.len(), 2, "child meta message + its own prompt only");
        assert_eq!(child_messages[1]["role"], "user");
        assert_eq!(child_messages[1]["content"], "List the files in this directory.");
        let child_json = serde_json::to_string(&child.messages).unwrap();
        assert!(!child_json.contains("parent question about the directory"), "child must not inherit parent history");

        // Parent turn 2: receives the child's final text + trailer as the tool_result.
        let results = tool_results_in_messages(&seen[2].messages);
        assert_eq!(results.len(), 1);
        let (tool_use_id, is_error, content) = &results[0];
        assert_eq!(tool_use_id, "toolu_a1");
        assert!(!is_error);
        assert!(content.starts_with("[Subagent report] "), "{content}");
        assert!(content.contains("\n  Found: alpha.txt, beta.txt\n"), "{content}");
        assert!(content.contains("\n\nagentId: a"), "agentId trailer must stay unindented: {content}");
        assert!(content.contains("\n<usage>turns: 1, input_tokens: 12, output_tokens: 7, duration_ms: "), "{content}");
        assert!(content.trim_end().ends_with("</usage>"), "{content}");

        // The child's streamed text deltas are not forwarded to the parent's event stream.
        let parent_deltas: Vec<&str> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::TextDelta { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(parent_deltas, vec!["The directory contains alpha.txt and beta.txt."]);
        let summary = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::ToolResult { name, summary, .. } if name == "agent" => Some(summary.clone()),
                _ => None,
            })
            .expect("agent tool result event");
        assert!(summary.starts_with("agent explore → 1 turns, "), "{summary}");
        assert!(summary.ends_with('s'), "{summary}");

        // Transcript + metadata were persisted under the agent id from the trailer.
        let agent_id = agent_id_from_result(content);
        assert!(agent_id.starts_with('a'));
        let jsonl_path = transcripts.join(format!("{agent_id}.jsonl"));
        assert!(jsonl_path.is_file(), "transcript file missing: {}", jsonl_path.display());
        let transcript = std::fs::read_to_string(&jsonl_path).unwrap();
        let lines: Vec<&str> = transcript.lines().collect();
        assert_eq!(lines.len(), 2, "child transcript = user prompt + assistant reply");
        assert!(lines[0].contains("List the files in this directory."), "{}", lines[0]);
        assert!(lines[1].contains("Found: alpha.txt, beta.txt"), "{}", lines[1]);
        assert!(!transcript.contains("parent question"), "parent history must not leak into child transcript");

        let meta_path = transcripts.join(format!("{agent_id}.json"));
        let metadata: Value = serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
        assert_eq!(metadata["agent_type"], "explore");
        assert_eq!(metadata["description"], "list files");
        assert_eq!(metadata["model"], "test-model");
        assert_eq!(metadata["status"], "completed");
        assert_eq!(metadata["turns"], 1);
        assert!(metadata["prompt"].as_str().unwrap().starts_with("List the files"));
    }

    #[tokio::test]
    async fn general_purpose_subagent_uses_all_tools_and_executes_tool_calls() {
        let dir = TempDir::new("general-purpose");
        let transcripts = dir.path().join("transcripts");
        let file = dir.path().join("hello.txt");
        std::fs::write(&file, "hello from file\nline two\n").unwrap();

        let provider = Arc::new(ScriptedProvider::new(vec![
            // Parent turn 1: delegate with the default subagent type (subagent_type omitted).
            tool_use_reply(&[(
                "toolu_gp",
                "agent",
                json!({
                    "description": "read hello file",
                    "run_in_background": false,
                    "prompt": "Read hello.txt and report its first line."
                }),
            )]),
            // Child turn 1: call the real `read` tool.
            tool_use_reply(&[(
                "toolu_child_read",
                "read",
                json!({"file_path": file.display().to_string()}),
            )]),
            // Child turn 2: final report.
            end_turn_reply("First line: hello from file"),
            // Parent turn 2: summarize.
            end_turn_reply("Done."),
        ]));
        let mut ctx = parent_with_agent_tool(provider.clone(), &dir, &transcripts);
        ctx.push_user_message("read the file via a subagent");

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);

        let seen = provider.seen();
        assert_eq!(seen.len(), 4, "parent t1, child t1, child t2, parent t2");

        // Child has every built-in tool except `agent`.
        let child_t1 = &seen[1];
        assert_eq!(
            child_t1.tool_names,
            vec!["bash", "read", "write", "edit", "glob", "grep", "skill", "browser", "traffic_query", "traffic_get", "traffic_replay", "memory", "web_search", "web_fetch", "site_map", "traffic_annotate", "update_topology", "blackboard", "js_analyze", "recon_platform", "respond_to_parent"],
            "general-purpose keeps all tools except agent"
        );
        assert!(child_t1.system.contains("general-purpose subagent"), "{}", child_t1.system);
        // General-purpose workers inherit `blackboard` and are told to check/post shared findings.
        assert!(child_t1.system.contains("# Shared blackboard"), "{}", child_t1.system);
        assert!(child_t1.system.contains("session `blackboard` tool"), "{}", child_t1.system);
        assert!(!child_t1.tool_names.iter().any(|name| name == "agent"));

        // The child's read tool ran and its result was fed back on child turn 2.
        let child_t2 = &seen[2];
        let child_results = tool_results_in_messages(&child_t2.messages);
        assert_eq!(child_results.len(), 1);
        assert_eq!(child_results[0].0, "toolu_child_read");
        assert!(!child_results[0].1);
        assert!(child_results[0].2.contains("hello from file"), "{}", child_results[0].2);

        // Parent receives the child's final text, 2 turns of usage (24 in / 14 out).
        let results = tool_results_in_messages(&seen[3].messages);
        assert_eq!(results.len(), 1);
        let content = &results[0].2;
        assert!(content.starts_with("[Subagent report] "), "{content}");
        assert!(content.contains("\n  First line: hello from file\n"), "{content}");
        assert!(content.contains("\n<usage>turns: 2, input_tokens: 24, output_tokens: 14, duration_ms: "), "{content}");
        let agent_id = agent_id_from_result(content);
        let metadata: Value = serde_json::from_str(
            &std::fs::read_to_string(transcripts.join(format!("{agent_id}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(metadata["agent_type"], GENERAL_PURPOSE_AGENT);
        assert_eq!(metadata["turns"], 2);
    }

    #[tokio::test]
    async fn sync_subagent_forwards_internal_events_with_parent_tool_use_id() {
        let dir = TempDir::new("subagent-forward");
        let transcripts = dir.path().join("transcripts");
        let file = dir.path().join("a.txt");
        std::fs::write(&file, "alpha\n").unwrap();
        let provider = Arc::new(ScriptedProvider::new(vec![
            // Parent turn 1: spawn a synchronous general-purpose subagent.
            tool_use_reply(&[(
                "toolu_agent_1",
                "agent",
                json!({
                    "description": "read a.txt",
                    "subagent_type": "general-purpose",
                    "run_in_background": false,
                    "prompt": "Read a.txt and report."
                }),
            )]),
            // Child turn 1: think, then call the real `read` tool.
            thinking_tool_use_reply(
                "I should read a.txt.",
                &[("toolu_child_read", "read", json!({"file_path": file.display().to_string()}))],
            ),
            // Child turn 2: think, then final report.
            thinking_end_turn_reply("The file contains alpha.", "a.txt contains: alpha"),
            // Parent turn 2.
            end_turn_reply("Done."),
        ]));
        let mut ctx = parent_with_agent_tool(provider.clone(), &dir, &transcripts);
        ctx.reasoning_effort = Some("high".into());
        ctx.push_user_message("delegate reading a.txt");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }

        // The child inherited the parent's reasoning effort.
        let seen = provider.seen();
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[1].reasoning_effort.as_deref(), Some("high"));
        assert_eq!(seen[2].reasoning_effort.as_deref(), Some("high"));

        let parent_results = tool_results_in_messages(&seen[3].messages);
        assert_eq!(parent_results.len(), 1);
        let agent_id = agent_id_from_result(&parent_results[0].2);

        // Every forwarded event carries the parent tool_use id, the agent name and the agent id.
        let subagent_events: Vec<&AgentEvent> = events
            .iter()
            .filter(|event| matches!(event, AgentEvent::SubagentEvent { .. }))
            .collect();
        assert!(!subagent_events.is_empty(), "subagent events must reach the parent stream");
        for event in &subagent_events {
            let AgentEvent::SubagentEvent { parent_tool_use_id, agent_name, agent_id: id, event: inner } =
                event
            else {
                unreachable!()
            };
            assert_eq!(parent_tool_use_id, "toolu_agent_1");
            assert_eq!(agent_name, "general-purpose");
            assert_eq!(id, &agent_id);
            assert!(
                !matches!(
                    **inner,
                    AgentEvent::TurnDone(_)
                        | AgentEvent::Error { .. }
                        | AgentEvent::SubagentEvent { .. }
                ),
                "only thinking/text/tool/assistant events are forwarded: {inner:?}"
            );
        }
        let has_inner = |pred: &dyn Fn(&AgentEvent) -> bool| {
            subagent_events.iter().any(|event| match event {
                AgentEvent::SubagentEvent { event, .. } => pred(event),
                _ => false,
            })
        };
        assert!(has_inner(&|event| matches!(
            event,
            AgentEvent::AssistantMessage(turn) if turn.text == "a.txt contains: alpha"
        )));
        assert!(has_inner(&|event| matches!(
            event,
            AgentEvent::ThinkingDelta { turn: 1, text } if text == "I should read a.txt."
        )));
        assert!(has_inner(&|event| matches!(
            event,
            AgentEvent::ToolUseStart { id, name, .. } if id == "toolu_child_read" && name == "read"
        )));
        assert!(has_inner(&|event| matches!(
            event,
            AgentEvent::ToolResult { id, name, is_error, content, .. }
                if id == "toolu_child_read" && name == "read" && !is_error && content.contains("alpha")
        )));
        assert!(has_inner(&|event| matches!(
            event,
            AgentEvent::TextDelta { turn: 2, text } if text == "a.txt contains: alpha"
        )));

        // The child's tool calls only appear nested; the top level carries the parent's own
        // agent tool call and final text.
        let top_level_tool_ids: Vec<&str> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ToolUseStart { id, .. } | AgentEvent::ToolResult { id, .. } => {
                    Some(id.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(top_level_tool_ids, vec!["toolu_agent_1", "toolu_agent_1"]);
        let top_level_text: Vec<&str> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::TextDelta { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(top_level_text, vec!["Done."]);
        // Top-level thinking only belongs to the parent (none here); child thinking is wrapped.
        assert!(!events.iter().any(|event| matches!(event, AgentEvent::ThinkingDelta { .. })));
    }

    #[tokio::test]
    async fn background_subagent_forwards_internal_events_with_parent_tool_use_id() {
        let dir = TempDir::new("bg-subagent-forward");
        let transcripts = dir.path().join("transcripts");
        let file = dir.path().join("a.txt");
        std::fs::write(&file, "alpha\n").unwrap();
        let parent_provider = Arc::new(ScriptedProvider::new(vec![
            // Parent turn 1: launch a background general-purpose subagent.
            tool_use_reply(&[(
                "toolu_bg_agent_1",
                "agent",
                json!({
                    "description": "read a.txt in background",
                    "subagent_type": "general-purpose",
                    "model": "child-model",
                    "run_in_background": true,
                    "prompt": "Read a.txt and report."
                }),
            )]),
            // Parent turn 2: receives the immediate async_launched result; end_turn waits.
            end_turn_reply("Launched; waiting."),
            // Parent turn 3: after the <task-notification> was injected.
            end_turn_reply("Done."),
        ]));
        let child_provider = Arc::new(BlockingProvider::new(vec![
            thinking_tool_use_reply(
                "I should read a.txt.",
                &[("toolu_child_read", "read", json!({"file_path": file.display().to_string()}))],
            ),
            thinking_end_turn_reply("The file contains alpha.", "a.txt contains: alpha"),
        ]));
        let mut ctx = parent_with_agent_tool(parent_provider.clone(), &dir, &transcripts);
        ctx.llm_factory = Some(child_model_factory(child_provider.clone()));
        ctx.push_user_message("delegate reading a.txt in the background");

        // Release the gated child only once the parent has issued its second request (after
        // the async_launched tool result), so the child's internal events stream while the
        // parent is waiting at end_turn.
        let parent_probe = parent_provider.clone();
        let release = Arc::clone(&child_provider.release);
        let releaser = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while parent_probe.seen().len() < 2 && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            release.notify_one();
        });

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        releaser.await.unwrap();
        assert_eq!(done.turns, 3, "tool_use turn, end_turn wait + notification, reply turn");

        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }

        // The launch returned the immediate async_launched result carrying the task id.
        let (is_error, content) = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::ToolResult { name, is_error, content, .. } if name == "agent" => {
                    Some((*is_error, content.clone()))
                }
                _ => None,
            })
            .expect("agent tool result event");
        assert!(!is_error, "{content}");
        assert!(content.starts_with("Async agent launched successfully.\n"), "{content}");
        let agent_id = agent_id_from_result(&content);

        // Every forwarded event carries the launch tool_use id, agent name and task id.
        let subagent_events: Vec<&AgentEvent> = events
            .iter()
            .filter(|event| matches!(event, AgentEvent::SubagentEvent { .. }))
            .collect();
        assert!(
            !subagent_events.is_empty(),
            "background subagent events must reach the parent stream"
        );
        for event in &subagent_events {
            let AgentEvent::SubagentEvent { parent_tool_use_id, agent_name, agent_id: id, event: inner } =
                event
            else {
                unreachable!()
            };
            assert_eq!(parent_tool_use_id, "toolu_bg_agent_1");
            assert_eq!(agent_name, "general-purpose");
            assert_eq!(id, &agent_id);
            assert!(
                !matches!(
                    **inner,
                    AgentEvent::TurnDone(_)
                        | AgentEvent::Error { .. }
                        | AgentEvent::SubagentEvent { .. }
                ),
                "only thinking/text/tool/assistant events are forwarded: {inner:?}"
            );
        }
        let has_inner = |pred: &dyn Fn(&AgentEvent) -> bool| {
            subagent_events.iter().any(|event| match event {
                AgentEvent::SubagentEvent { event, .. } => pred(event),
                _ => false,
            })
        };
        assert!(has_inner(&|event| matches!(
            event,
            AgentEvent::AssistantMessage(turn) if turn.text == "a.txt contains: alpha"
        )));
        assert!(has_inner(&|event| matches!(
            event,
            AgentEvent::ThinkingDelta { turn: 1, text } if text == "I should read a.txt."
        )));
        assert!(has_inner(&|event| matches!(
            event,
            AgentEvent::ToolUseStart { id, name, .. } if id == "toolu_child_read" && name == "read"
        )));
        assert!(has_inner(&|event| matches!(
            event,
            AgentEvent::ToolResult { id, name, is_error, content, .. }
                if id == "toolu_child_read" && name == "read" && !is_error && content.contains("alpha")
        )));
        assert!(has_inner(&|event| matches!(
            event,
            AgentEvent::TextDelta { turn: 2, text } if text == "a.txt contains: alpha"
        )));

        // The child's tool calls only appear nested; the top level carries the parent's own
        // agent tool call and final text.
        let top_level_tool_ids: Vec<&str> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ToolUseStart { id, .. } | AgentEvent::ToolResult { id, .. } => {
                    Some(id.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(top_level_tool_ids, vec!["toolu_bg_agent_1", "toolu_bg_agent_1"]);
        let top_level_text: Vec<&str> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::TextDelta { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(top_level_text, vec!["Launched; waiting.", "Done."]);

        // Task accounting is unchanged: the task still completes with the child's report.
        let task = ctx.tasks.get(&agent_id).unwrap();
        assert_eq!(task.status, TaskStatus::Completed);
        assert_eq!(task.result.as_deref(), Some("a.txt contains: alpha"));
        assert_eq!(task.agent_type, "general-purpose");
        assert_eq!(task.description, "read a.txt in background");
        assert!(task.notified);
        assert!(transcripts.join(format!("{agent_id}.jsonl")).is_file());
    }

    #[tokio::test]
    async fn child_failure_is_returned_to_the_parent_as_an_error_tool_result() {
        let dir = TempDir::new("child-fail");
        let transcripts = dir.path().join("transcripts");
        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[(
                "toolu_f",
                "agent",
                json!({"description": "failing task", "run_in_background": false, "prompt": "please fail"}),
            )]),
            ScriptedReply::Fail("child gateway boom".into()),
            end_turn_reply("The subagent failed."),
        ]));
        let mut ctx = parent_with_agent_tool(provider.clone(), &dir, &transcripts);
        ctx.push_user_message("go");

        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2, "the parent recovers from the error result");

        let seen = provider.seen();
        let results = tool_results_in_messages(&seen[2].messages);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, "toolu_f");
        assert!(results[0].1, "the tool_result must be flagged as an error: {}", results[0].2);
        assert!(results[0].2.contains("<tool_use_error>"), "{}", results[0].2);
        assert!(results[0].2.contains("subagent `general-purpose` failed"), "{}", results[0].2);
        assert!(results[0].2.contains("child gateway boom"), "{}", results[0].2);

        // The failed child still leaves a transcript and metadata with status `failed`.
        let meta_files: Vec<PathBuf> = list_files(&transcripts)
            .into_iter()
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
            .collect();
        assert_eq!(meta_files.len(), 1, "one metadata file expected");
        let metadata: Value = serde_json::from_str(&std::fs::read_to_string(&meta_files[0]).unwrap()).unwrap();
        assert_eq!(metadata["status"], "failed");
        assert_eq!(metadata["agent_type"], "general-purpose");
    }

    // ---------- concurrency: two `agent` calls in one assistant message ----------

    /// Routes replies by request content so two concurrent subagents get deterministic
    /// answers, and records how many subagent requests overlapped in flight.
    #[derive(Clone)]
    struct RoutingProvider {
        seen: Arc<Mutex<Vec<SeenRequest>>>,
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        delay: Duration,
    }

    impl RoutingProvider {
        fn new(delay: Duration) -> Self {
            Self {
                seen: Arc::new(Mutex::new(Vec::new())),
                in_flight: Arc::new(AtomicUsize::new(0)),
                max_in_flight: Arc::new(AtomicUsize::new(0)),
                delay,
            }
        }

        fn seen(&self) -> Vec<SeenRequest> {
            self.seen.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl LlmProvider for RoutingProvider {
        async fn stream_turn<'a>(
            &'a self,
            req: LlmTurnRequest<'a>,
            on_text: TextCallback<'a>,
            _on_thinking: ThinkingCallback<'a>,
        ) -> Result<LlmTurnResponse, LlmError> {
            let messages = serde_json::to_value(req.messages).unwrap();
            let tool_names: Vec<String> = req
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
                messages: messages.clone(),
                tool_names,
                reasoning_effort: req.reasoning_effort.map(str::to_string),
            });

            let make = |content: Value, stop_reason: &str| -> Result<LlmTurnResponse, LlmError> {
                let message: Message =
                    serde_json::from_value(message_json(content, stop_reason)).unwrap();
                let stop_reason = message.stop_reason.clone();
                Ok(LlmTurnResponse {
                    message,
                    stop_reason,
                    malformed_tool_calls: Default::default(),
                    effective_model: "test-model".into(),
                    provider: "anthropic".into(),
                })
            };

            // Parent's second turn: the tool results arrived -> finish.
            if !tool_results_in_messages(&messages).is_empty() {
                on_text("All subagents finished.");
                return make(json!([text_block("All subagents finished.")]), "end_turn");
            }

            let last_user = messages
                .as_array()
                .and_then(|array| array.last())
                .and_then(|message| message.get("content"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();

            if last_user.starts_with("PromptA") || last_user.starts_with("PromptB") {
                let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_in_flight.fetch_max(current, Ordering::SeqCst);
                tokio::time::sleep(self.delay).await;
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                let (label, reply) = if last_user.starts_with("PromptA") {
                    ("A", "Subagent A result")
                } else {
                    ("B", "Subagent B result")
                };
                let _ = label;
                on_text(reply);
                return make(json!([text_block(reply)]), "end_turn");
            }

            // Parent's first turn: delegate two independent tasks in parallel.
            let blocks = json!([
                tool_use_block(
                    "toolu_a",
                    "agent",
                    json!({"description": "task a", "run_in_background": false, "prompt": "PromptA: do the first task"})
                ),
                tool_use_block(
                    "toolu_b",
                    "agent",
                    json!({"description": "task b", "run_in_background": false, "prompt": "PromptB: do the second task"})
                ),
            ]);
            make(blocks, "tool_use")
        }
    }

    #[tokio::test]
    async fn parallel_agent_calls_in_one_message_run_concurrently_and_keep_order() {
        let dir = TempDir::new("parallel");
        let transcripts = dir.path().join("transcripts");
        let provider = Arc::new(RoutingProvider::new(Duration::from_millis(80)));
        let mut ctx = parent_with_agent_tool(provider.clone(), &dir, &transcripts);
        ctx.push_user_message("delegate both");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        assert_eq!(done.stop_reason, "end_turn");

        // Both subagents overlapped in flight -> the orchestrator ran them concurrently.
        assert!(
            provider.max_in_flight.load(Ordering::SeqCst) >= 2,
            "agent calls should run in parallel (max in flight: {})",
            provider.max_in_flight.load(Ordering::SeqCst)
        );

        // Both agent tool_use blocks were executed and their results came back in order.
        let seen = provider.seen();
        let parent_final = seen.last().unwrap();
        let results = tool_results_in_messages(&parent_final.messages);
        assert_eq!(results.len(), 2, "two agent tool results expected");
        assert_eq!(results[0].0, "toolu_a");
        assert!(results[0].2.contains("Subagent A result"), "{}", results[0].2);
        assert!(!results[0].2.contains("Subagent B result"));
        assert_eq!(results[1].0, "toolu_b");
        assert!(results[1].2.contains("Subagent B result"), "{}", results[1].2);
        assert!(!results[1].2.contains("Subagent A result"));

        // Both results carry an agentId trailer and a transcript file.
        let id_a = agent_id_from_result(&results[0].2);
        let id_b = agent_id_from_result(&results[1].2);
        assert_ne!(id_a, id_b);
        for id in [&id_a, &id_b] {
            assert!(transcripts.join(format!("{id}.jsonl")).is_file(), "missing transcript for {id}");
            assert!(transcripts.join(format!("{id}.json")).is_file(), "missing metadata for {id}");
        }
        let transcript_b = std::fs::read_to_string(transcripts.join(format!("{id_b}.jsonl"))).unwrap();
        assert!(transcript_b.contains("PromptB: do the second task"), "{transcript_b}");
        assert!(transcript_b.contains("Subagent B result"), "{transcript_b}");

        // Both agent tool results were reported to the parent event stream, in order.
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        let result_ids: Vec<String> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ToolResult { id, name, .. } if name == "agent" => Some(id.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(result_ids, vec!["toolu_a", "toolu_b"]);
        let deltas: Vec<String> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::TextDelta { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(deltas, vec!["All subagents finished."], "child text must not reach the parent stream");

        // Each parallel agent call forwards its child's events tagged with its own tool_use id.
        let nested_text: Vec<(&str, &str)> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::SubagentEvent { parent_tool_use_id, event: inner, .. } => match inner.as_ref() {
                    AgentEvent::TextDelta { text, .. } => {
                        Some((parent_tool_use_id.as_str(), text.as_str()))
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect();
        assert!(
            nested_text.contains(&("toolu_a", "Subagent A result")),
            "child A events tagged with toolu_a: {nested_text:?}"
        );
        assert!(
            nested_text.contains(&("toolu_b", "Subagent B result")),
            "child B events tagged with toolu_b: {nested_text:?}"
        );
    }

    // ---------- asynchronous (background) subagents ----------

    /// `LlmFactory` that always returns the given (already built) provider, e.g. an isolated
    /// child `ScriptedProvider`. Used with a `model` override so the child never shares the
    /// parent's scripted reply queue.
    fn child_model_factory(provider: Arc<dyn LlmProvider>) -> crate::providers::LlmFactory {
        Arc::new(move |_model: &str| Ok(provider.clone()))
    }

    /// Provider whose *first* call signals `started` and then blocks on `release` before
    /// delegating to the inner scripted provider. Later calls pass straight through.
    #[derive(Clone)]
    struct BlockingProvider {
        inner: ScriptedProvider,
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        calls: Arc<AtomicUsize>,
    }

    impl BlockingProvider {
        fn new(replies: Vec<ScriptedReply>) -> Self {
            Self {
                inner: ScriptedProvider::new(replies),
                started: Arc::new(tokio::sync::Notify::new()),
                release: Arc::new(tokio::sync::Notify::new()),
                calls: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    #[async_trait]
    impl LlmProvider for BlockingProvider {
        async fn stream_turn<'a>(
            &'a self,
            req: LlmTurnRequest<'a>,
            on_text: TextCallback<'a>,
            on_thinking: ThinkingCallback<'a>,
        ) -> Result<LlmTurnResponse, LlmError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                self.started.notify_one();
                self.release.notified().await;
            }
            self.inner.stream_turn(req, on_text, on_thinking).await
        }
    }

    async fn wait_until(mut condition: impl FnMut() -> bool, timeout_ms: u64) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        while tokio::time::Instant::now() < deadline {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        condition()
    }

    #[tokio::test]
    async fn background_launch_returns_immediately_parent_waits_and_sees_notification() {
        let dir = TempDir::new("async-parent-loop");
        let transcripts = dir.path().join("transcripts");
        let parent_provider = Arc::new(ScriptedProvider::new(vec![
            // Parent turn 1: launch the agent in the background.
            tool_use_reply(&[(
                "toolu_bg",
                "agent",
                json!({
                    "description": "run in background",
                    "prompt": "Echo bg-ok",
                    "subagent_type": "general-purpose",
                    "model": "child-model",
                    "run_in_background": true
                }),
            )]),
            // Parent turn 2: reply that it was launched, then end the turn (the loop waits).
            end_turn_reply("Launched; waiting for the notification."),
            // Parent turn 3: reply after the <task-notification> was injected.
            end_turn_reply("The subagent reported bg-ok."),
        ]));
        let child_provider = Arc::new(BlockingProvider::new(vec![end_turn_reply("bg-ok")]));
        let mut ctx = parent_with_agent_tool(parent_provider.clone(), &dir, &transcripts);
        ctx.llm_factory = Some(child_model_factory(child_provider.clone()));
        ctx.push_user_message("run a background task");

        // Release the gated child only once the parent has issued its second request (after
        // the async_launched tool result), so the notification cannot be drained early.
        let parent_probe = parent_provider.clone();
        let release = Arc::clone(&child_provider.release);
        let releaser = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while parent_probe.seen().len() < 2 && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            release.notify_one();
        });

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        releaser.await.unwrap();

        assert_eq!(done.turns, 3, "tool_use turn, end_turn (wait + notification), reply turn");
        assert_eq!(done.stop_reason, "end_turn");

        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        let (is_error, content, summary) = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::ToolResult { name, is_error, content, summary, .. } if name == "agent" => {
                    Some((*is_error, content.clone(), summary.clone()))
                }
                _ => None,
            })
            .expect("agent tool result event");
        assert!(!is_error, "{content}");
        assert!(content.starts_with("Async agent launched successfully.\n"), "{content}");
        assert!(content.contains("The agent is working in the background. You will be notified automatically when it completes."), "{content}");
        assert_eq!(summary, "agent general-purpose launched in background");
        let agent_id = agent_id_from_result(&content);
        assert!(agent_id.starts_with('a'));

        // Parent request 2 received the immediate async_launched tool_result.
        let parent_seen = parent_provider.seen();
        assert_eq!(parent_seen.len(), 3);
        let results = tool_results_in_messages(&parent_seen[1].messages);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, "toolu_bg");
        assert!(!results[0].1);
        assert!(results[0].2.starts_with("Async agent launched successfully."), "{}", results[0].2);
        assert!(results[0].2.contains(&format!("agentId: {agent_id}")), "{}", results[0].2);
        let expected_output = transcripts.join(format!("{agent_id}.jsonl"));
        assert!(results[0].2.contains(&format!("output_file: {}", expected_output.display())), "{}", results[0].2);

        // Parent request 3 carries the <task-notification> injected at the end of turn 2.
        let third = parent_seen[2].messages.as_array().unwrap();
        let last = third.last().unwrap();
        assert_eq!(last["role"], "user");
        let xml = last["content"].as_str().expect("notification is a text user message");
        assert!(xml.starts_with("<task-notification>\n"), "{xml}");
        assert!(xml.contains(&format!("<task-id>{agent_id}</task-id>")), "{xml}");
        assert!(xml.contains("<status>completed</status>"), "{xml}");
        assert!(xml.contains("<summary>Agent \"run in background\" completed</summary>"), "{xml}");
        assert!(xml.contains(&format!("<result>{}</result>", wrap_subagent_report("bg-ok"))), "{xml}");
        assert!(xml.contains("<usage>turns: 1, input_tokens: 12, output_tokens: 7, duration_ms: "), "{xml}");
        assert!(xml.contains("</usage>"), "{xml}");
        assert!(xml.trim_end().ends_with("</task-notification>"), "{xml}");

        // The notification is persisted in the parent history; the task is terminal.
        assert!(ctx.messages.iter().any(|message| message_text(message).contains("<task-notification>")));
        let task = ctx.tasks.get(&agent_id).unwrap();
        assert_eq!(task.status, TaskStatus::Completed);
        assert_eq!(task.result.as_deref(), Some("bg-ok"));
        assert_eq!(task.description, "run in background");
        assert_eq!(task.agent_type, GENERAL_PURPOSE_AGENT);
        assert_eq!(task.model, "child-model");
        assert!(task.notified);
        assert!(task.start_time > 0 && task.end_time.is_some());
        assert_eq!(task.output_file, expected_output);
        assert_eq!(task.turns, 1);
        assert_eq!(task.input_tokens, 12);
        assert_eq!(task.output_tokens, 7);
        assert!(!ctx.tasks.has_pending_notifications());
        assert_eq!(ctx.tasks.running_count(), 0);

        // The child ran on its isolated provider with a fresh conversation, and the
        // transcript + metadata were persisted.
        let child_seen = child_provider.inner.seen();
        assert_eq!(child_seen.len(), 1);
        assert!(child_seen[0].system.contains("Model: child-model"), "{}", child_seen[0].system);
        let child_messages = child_seen[0].messages.as_array().unwrap();
        assert_eq!(child_messages.len(), 2, "child meta message + its own prompt only");
        assert_eq!(child_messages[1]["content"], "Echo bg-ok");
        assert!(!serde_json::to_string(&child_seen[0].messages).unwrap().contains("run a background task"));
        assert!(expected_output.is_file(), "transcript missing: {}", expected_output.display());
        let transcript = std::fs::read_to_string(&expected_output).unwrap();
        assert!(transcript.contains("Echo bg-ok") && transcript.contains("bg-ok"), "{transcript}");
        let metadata: Value = serde_json::from_str(
            &std::fs::read_to_string(transcripts.join(format!("{agent_id}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(metadata["agent_type"], "general-purpose");
        assert_eq!(metadata["description"], "run in background");
        assert_eq!(metadata["model"], "child-model");
        assert_eq!(metadata["status"], "completed");

        // Parent stream only saw the parent's own text (no child deltas).
        let deltas: Vec<String> = events
            .iter()
            .filter_map(|event| match event {
                AgentEvent::TextDelta { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(deltas, vec!["Launched; waiting for the notification.", "The subagent reported bg-ok."]);
    }

    #[tokio::test]
    async fn definition_background_true_forces_async_launch_without_run_in_background() {
        let dir = TempDir::new("async-def-background");
        let transcripts = dir.path().join("transcripts");
        let agents_dir = dir.path().join(".0xsy").join("agents");
        std::fs::create_dir_all(&agents_dir).unwrap();
        std::fs::write(
            agents_dir.join("bg-worker.md"),
            "---\nname: bg-worker\ndescription: always background\nbackground: true\ntools: read, glob, grep\nmodel: child-model\n---\nBackground worker prompt.\n",
        )
        .unwrap();

        let child_provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("worker done")]));
        let mut ctx = parent_with_agent_tool(
            Arc::new(ScriptedProvider::new(Vec::new())),
            &dir,
            &transcripts,
        );
        ctx.agents = Arc::new(AgentRegistry::with_user_dir(dir.path(), None));
        ctx.llm_factory = Some(child_model_factory(child_provider.clone()));
        let tool = SpawnAgentTool::with_transcript_dir(&transcripts);
        let function_ctx = tool_ctx_for(&ctx);

        let result = tool
            .call(
                json!({"description": "bg definition", "prompt": "do the work", "subagent_type": "bg-worker"}),
                &function_ctx,
            )
            .await
            .unwrap();
        assert!(result.content.starts_with("Async agent launched successfully.\n"), "{}", result.content);
        assert_eq!(
            result.summary.as_deref(),
            Some("agent bg-worker launched in background")
        );
        let id = agent_id_from_result(&result.content);

        let state = ctx.tasks.wait_for_terminal(&id, Duration::from_secs(5)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Completed);
        assert_eq!(state.result.as_deref(), Some("worker done"));
        assert_eq!(state.agent_type, "bg-worker");
        assert_eq!(state.model, "child-model", "definition model override resolved through the factory");

        // Subagents still get only their allowed tools: no agent tool, no task tools.
        let seen = child_provider.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].tool_names, vec!["read", "glob", "grep", "respond_to_parent"]);
        assert!(seen[0].system.contains("Background worker prompt."), "{}", seen[0].system);
    }

    #[tokio::test]
    async fn task_output_tool_reports_running_then_waits_for_background_completion() {
        let dir = TempDir::new("async-output");
        let transcripts = dir.path().join("transcripts");
        let blocking = Arc::new(BlockingProvider::new(vec![end_turn_reply("bg task result")]));
        let mut ctx = parent_with_agent_tool(
            Arc::new(ScriptedProvider::new(Vec::new())),
            &dir,
            &transcripts,
        );
        ctx.llm_factory = Some(child_model_factory(blocking.clone()));
        let spawn_tool = SpawnAgentTool::with_transcript_dir(&transcripts);
        let function_ctx = tool_ctx_for(&ctx);

        let launched = spawn_tool
            .call(
                json!({
                    "description": "slow background task",
                    "prompt": "do work",
                    "subagent_type": "explore",
                    "model": "child-model",
                    "run_in_background": true
                }),
                &function_ctx,
            )
            .await
            .unwrap();
        let id = agent_id_from_result(&launched.content);
        blocking.started.notified().await; // child model request is in flight

        let output_tool = TaskOutputTool::new();
        // block=false returns the current progress immediately.
        let snapshot = output_tool
            .call(json!({"task_id": id, "block": false}), &function_ctx)
            .await
            .unwrap();
        assert!(!snapshot.is_error);
        assert!(snapshot.content.contains("Status: running"), "{}", snapshot.content);
        assert!(snapshot.content.contains("Agent type: explore"), "{}", snapshot.content);
        assert!(snapshot.content.contains("Running for: "), "{}", snapshot.content);
        assert!(snapshot.content.contains("Pending messages: 0"), "{}", snapshot.content);

        // block=true with a short timeout returns the running state on timeout.
        let started = std::time::Instant::now();
        let timed = output_tool
            .call(json!({"task_id": id, "block": true, "timeout_ms": 40}), &function_ctx)
            .await
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(30));
        assert!(timed.content.contains("Status: running"), "{}", timed.content);

        // Unblock the child; block=true now wakes on completion and returns the result.
        blocking.release.notify_one();
        let done = output_tool
            .call(json!({"task_id": id, "block": true, "timeout_ms": 5000}), &function_ctx)
            .await
            .unwrap();
        assert!(done.content.contains("Status: completed"), "{}", done.content);
        assert!(done.content.contains("bg task result"), "{}", done.content);
        assert!(ctx.tasks.get(&id).unwrap().notified);
        assert_eq!(ctx.tasks.drain_notifications().len(), 1, "completion queued exactly one notification");
    }

    #[tokio::test]
    async fn task_stop_kills_background_agent_cancels_child_loop_and_notifies_once() {
        let dir = TempDir::new("async-stop");
        let transcripts = dir.path().join("transcripts");
        let blocking = Arc::new(BlockingProvider::new(vec![end_turn_reply("late reply")]));
        let mut ctx = parent_with_agent_tool(
            Arc::new(ScriptedProvider::new(Vec::new())),
            &dir,
            &transcripts,
        );
        ctx.llm_factory = Some(child_model_factory(blocking.clone()));
        let spawn_tool = SpawnAgentTool::with_transcript_dir(&transcripts);
        let function_ctx = tool_ctx_for(&ctx);

        let launched = spawn_tool
            .call(
                json!({
                    "description": "stoppable task",
                    "prompt": "run until stopped",
                    "subagent_type": "explore",
                    "model": "child-model",
                    "run_in_background": true
                }),
                &function_ctx,
            )
            .await
            .unwrap();
        let id = agent_id_from_result(&launched.content);
        blocking.started.notified().await; // first model request in flight

        let stop_tool = TaskStopTool::new();
        let stopped = stop_tool.call(json!({"task_id": id}), &function_ctx).await.unwrap();
        assert!(!stopped.is_error);
        assert!(stopped.content.contains("Stopped task"), "{}", stopped.content);
        assert!(stopped.content.contains("Agent \"stoppable task\" was stopped"), "{}", stopped.content);
        let state = ctx.tasks.get(&id).unwrap();
        assert_eq!(state.status, TaskStatus::Killed);
        assert!(state.cancel_flag.as_ref().unwrap().load(Ordering::SeqCst), "cancel flag set");
        assert!(state.notified);
        let notifications = ctx.tasks.drain_notifications();
        assert_eq!(notifications.len(), 1);
        assert!(notifications[0].contains("<status>killed</status>"), "{}", notifications[0]);
        assert!(notifications[0].contains("<summary>Agent \"stoppable task\" was stopped</summary>"), "{}", notifications[0]);

        // Let the in-flight request return: the child loop notices the cancel flag after the
        // model response, exits with `agent was cancelled`, and the runner persists `killed`
        // without emitting a second notification.
        blocking.release.notify_one();
        let meta = transcripts.join(format!("{id}.json"));
        assert!(wait_until(|| meta.is_file(), 2_000).await, "runner should persist the killed transcript");
        let metadata: Value = serde_json::from_str(&std::fs::read_to_string(&meta).unwrap()).unwrap();
        assert_eq!(metadata["status"], "killed");
        let transcript = std::fs::read_to_string(transcripts.join(format!("{id}.jsonl"))).unwrap();
        assert!(!transcript.contains("late reply"), "cancelled reply must not enter history: {transcript}");
        assert_eq!(blocking.inner.seen().len(), 1, "no second model request after cancellation");

        assert!(ctx.tasks.drain_notifications().is_empty(), "runner must not send a second notification");
        let state = ctx.tasks.get(&id).unwrap();
        assert_eq!(state.status, TaskStatus::Killed);
        assert!(state.notified);

        let again = stop_tool.call(json!({"task_id": id}), &function_ctx).await.unwrap();
        assert!(again.content.contains("already killed; nothing to stop."), "{}", again.content);
    }

    #[tokio::test]
    async fn send_message_while_running_is_delivered_at_the_childs_next_tool_round() {
        let dir = TempDir::new("async-inbox");
        let transcripts = dir.path().join("transcripts");
        let note = dir.path().join("note.txt");
        std::fs::write(&note, "note contents\n").unwrap();
        let blocking = Arc::new(BlockingProvider::new(vec![
            tool_use_reply(&[("toolu_read", "read", json!({"file_path": note.display().to_string()}))]),
            end_turn_reply("read the note and handled the message"),
        ]));
        let mut ctx = parent_with_agent_tool(
            Arc::new(ScriptedProvider::new(Vec::new())),
            &dir,
            &transcripts,
        );
        ctx.llm_factory = Some(child_model_factory(blocking.clone()));
        let spawn_tool = SpawnAgentTool::with_transcript_dir(&transcripts);
        let function_ctx = tool_ctx_for(&ctx);

        let launched = spawn_tool
            .call(
                json!({
                    "description": "long running agent",
                    "prompt": "Read note.txt first",
                    "subagent_type": "general-purpose",
                    "model": "child-model",
                    "run_in_background": true
                }),
                &function_ctx,
            )
            .await
            .unwrap();
        let id = agent_id_from_result(&launched.content);
        blocking.started.notified().await; // first model request in flight

        let send_tool = SendMessageTool::new();
        let queued = send_tool
            .call(json!({"to": id, "message": "please also check the docs"}), &function_ctx)
            .await
            .unwrap();
        assert!(!queued.is_error);
        assert_eq!(queued.content, format!("Message queued for delivery to {id} at its next tool round."));
        assert_eq!(
            ctx.tasks.get(&id).unwrap().pending_messages,
            vec!["please also check the docs".to_string()]
        );

        blocking.release.notify_one();
        let state = ctx.tasks.wait_for_terminal(&id, Duration::from_secs(5)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Completed);
        assert_eq!(state.result.as_deref(), Some("read the note and handled the message"));
        assert!(state.pending_messages.is_empty(), "delivered message was drained from pending_messages");

        // Child turn 1 returned tool_use(read); the queued message was drained at the start
        // of turn 2 and appended after the tool_result.
        let seen = blocking.inner.seen();
        assert_eq!(seen.len(), 2, "child turn 1 + turn 2");
        let results = tool_results_in_messages(&seen[1].messages);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, "toolu_read");
        assert!(results[0].2.contains("note contents"), "{}", results[0].2);
        let second = seen[1].messages.as_array().unwrap();
        let last = second.last().unwrap();
        assert_eq!(last["role"], "user");
        // The message is merged after the tool_result block of the trailing user message.
        let blocks = last["content"].as_array().expect("merged tool_result + text blocks");
        assert_eq!(blocks[0]["type"], "tool_result");
        assert_eq!(blocks[1]["type"], "text");
        assert_eq!(
            blocks[1]["text"],
            "Message from the main agent:\nplease also check the docs\n\nIf this asks for a reply before you finish, respond with `respond_to_parent`; otherwise continue your task unless the main agent explicitly changed or ended it."
        );

        let notifications = ctx.tasks.drain_notifications();
        assert_eq!(notifications.len(), 1);
        assert!(
            notifications[0].contains(&format!(
                "<result>{}</result>",
                wrap_subagent_report("read the note and handled the message")
            )),
            "{}",
            notifications[0]
        );
    }

    #[tokio::test]
    async fn send_message_to_finished_agent_resumes_it_from_the_transcript() {
        let dir = TempDir::new("async-resume");
        let transcripts = dir.path().join("transcripts");
        let child_provider = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("first answer"),
            end_turn_reply("second answer"),
        ]));
        let mut ctx = parent_with_agent_tool(
            Arc::new(ScriptedProvider::new(Vec::new())),
            &dir,
            &transcripts,
        );
        ctx.llm_factory = Some(child_model_factory(child_provider.clone()));
        let spawn_tool = SpawnAgentTool::with_transcript_dir(&transcripts);
        let function_ctx = tool_ctx_for(&ctx);

        let launched = spawn_tool
            .call(
                json!({
                    "description": "resumable task",
                    "prompt": "Original task",
                    "subagent_type": "explore",
                    "model": "child-model",
                    "run_in_background": true
                }),
                &function_ctx,
            )
            .await
            .unwrap();
        let id = agent_id_from_result(&launched.content);
        let state = ctx.tasks.wait_for_terminal(&id, Duration::from_secs(5)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Completed);
        assert_eq!(state.result.as_deref(), Some("first answer"));
        assert_eq!(ctx.tasks.drain_notifications().len(), 1);
        let jsonl_path = transcripts.join(format!("{id}.jsonl"));
        let meta_path = transcripts.join(format!("{id}.json"));
        assert!(jsonl_path.is_file() && meta_path.is_file());

        let send_tool = SendMessageTool::new();
        let resumed = send_tool
            .call(json!({"to": id, "message": "Also do part two"}), &function_ctx)
            .await
            .unwrap();
        assert!(!resumed.is_error);
        assert_eq!(
            resumed.content,
            format!("Agent {id} was stopped (completed); resumed it in the background with your message.")
        );
        let expected_summary = format!("agent {id} resumed in background");
        assert_eq!(resumed.summary.as_deref(), Some(expected_summary.as_str()));

        let state = ctx.tasks.wait_for_terminal(&id, Duration::from_secs(5)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Completed);
        assert_eq!(state.result.as_deref(), Some("second answer"));
        assert!(state.notified, "the resumed run notifies again after completion");
        let notifications = ctx.tasks.drain_notifications();
        assert_eq!(notifications.len(), 1, "resumed run emits its own completion notification");
        assert!(
            notifications[0].contains(&format!("<result>{}</result>", wrap_subagent_report("second answer"))),
            "{}",
            notifications[0]
        );
        assert!(notifications[0].contains("<summary>Agent \"resumable task\" completed</summary>"), "{}", notifications[0]);

        // The resumed child received the replayed transcript plus the new user message.
        let seen = child_provider.seen();
        assert_eq!(seen.len(), 2, "first run + resumed run");
        let resumed_request = seen[1].messages.as_array().unwrap();
        let last = resumed_request.last().unwrap();
        assert_eq!(last["role"], "user");
        assert_eq!(last["content"], "Also do part two");
        let serialized = serde_json::to_string(&seen[1].messages).unwrap();
        assert!(serialized.contains("Original task"), "resumed request replays the prompt: {serialized}");
        assert!(serialized.contains("first answer"), "resumed request replays the assistant reply: {serialized}");
        assert!(resumed_request.len() >= 4, "meta + user + assistant + follow-up user: {}", resumed_request.len());
        // Same agent type / system prompt / tool pool as the original run.
        assert!(seen[1].system.contains("READ-ONLY"), "{}", seen[1].system);
        assert_eq!(seen[1].tool_names, vec!["read", "glob", "grep", "respond_to_parent"]);

        // Transcript + metadata were updated in place (same id, same directory).
        let transcript = std::fs::read_to_string(&jsonl_path).unwrap();
        assert!(transcript.contains("first answer"), "{transcript}");
        assert!(transcript.contains("Also do part two"), "{transcript}");
        assert!(transcript.contains("second answer"), "{transcript}");
        let metadata: Value = serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
        assert_eq!(metadata["status"], "completed");
        assert_eq!(metadata["description"], "resumable task");
        assert_eq!(metadata["agent_type"], "explore");
    }

    // ---------- fork context (design doc §2.8) ----------

    #[tokio::test]
    async fn fork_agent_shares_parent_prefix_system_prompt_and_tools_and_cannot_spawn_again() {
        let dir = TempDir::new("fork-loop");
        let transcripts = dir.path().join("transcripts");
        let provider = Arc::new(ScriptedProvider::new(vec![
            // Parent turn 1: fork a worker from this tool round.
            tool_use_reply(&[(
                "toolu_parent_fork",
                "agent",
                json!({
                    "description": "fork math",
                    "run_in_background": false,
                    "prompt": "What is 2+2? Report only the number.",
                    "context": "fork"
                }),
            )]),
            // Child turn 1: try to nest another agent (must be rejected by the depth guard).
            tool_use_reply(&[(
                "toolu_child_agent",
                "agent",
                json!({"description": "nested", "prompt": "should not run"}),
            )]),
            // Child turn 2: final answer.
            end_turn_reply("4"),
            // Parent turn 2: relay the fork result.
            end_turn_reply("The forked worker answered 4."),
        ]));
        let mut ctx = parent_with_agent_tool(provider.clone(), &dir, &transcripts);
        ctx.push_user_message("parent question: use a fork");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2, "parent: agent tool_use + final reply");
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }

        let seen = provider.seen();
        assert_eq!(seen.len(), 4, "parent t1, child t1, child t2, parent t2");
        let parent_t1 = &seen[0];
        let child_t1 = &seen[1];

        // The fork inherits the parent prompt as its prefix (static cache prefix untouched)
        // and appends a dynamic role-override section; the tool array is the parent's exact
        // pool (including `agent`, kept for cache consistency).
        assert!(
            child_t1.system.starts_with(&parent_t1.system),
            "fork prompt must keep the parent prompt as a prefix"
        );
        assert!(
            child_t1.system.contains("# Fork subagent execution role"),
            "fork prompt must include the role override: {}",
            child_t1.system
        );
        assert!(child_t1.system.contains("does NOT apply to you"), "{}", child_t1.system);
        assert!(child_t1.system.contains("Do NOT call the `agent` tool"), "{}", child_t1.system);
        assert_eq!(child_t1.tool_names, parent_t1.tool_names);
        assert!(child_t1.tool_names.contains(&"agent".to_string()));
        assert!(child_t1.tool_names.contains(&"bash".to_string()));

        // Request messages: parent prefix (meta + parent user + parent assistant tool_use)
        // followed by a user message with placeholder tool_result + fork directive.
        let parent_messages = parent_t1.messages.as_array().unwrap();
        let child_messages = child_t1.messages.as_array().unwrap();
        assert_eq!(parent_messages.len(), 2, "meta + user prompt");
        assert_eq!(child_messages.len(), parent_messages.len() + 2);
        assert_eq!(&child_messages[..parent_messages.len()], &parent_messages[..]);
        let assistant = &child_messages[parent_messages.len()];
        assert_eq!(assistant["role"], "assistant");
        assert!(
            assistant["content"]
                .as_array()
                .unwrap()
                .iter()
                .any(|block| block["type"] == "tool_use" && block["id"] == "toolu_parent_fork"),
            "{assistant}"
        );
        let directive = &child_messages[parent_messages.len() + 1];
        assert_eq!(directive["role"], "user");
        let blocks = directive["content"].as_array().expect("fork user message blocks");
        assert_eq!(blocks.len(), 2, "placeholder tool_result + directive text: {blocks:?}");
        assert_eq!(blocks[0]["type"], "tool_result");
        assert_eq!(blocks[0]["tool_use_id"], "toolu_parent_fork");
        assert_eq!(blocks[0]["content"], "Fork started — processing in background");
        assert_eq!(blocks[0]["is_error"], false);
        assert_eq!(blocks[1]["type"], "text");
        let text = blocks[1]["text"].as_str().unwrap();
        assert!(text.contains("forked subagent"), "{text}");
        assert!(text.contains("What is 2+2?"), "{text}");

        // The fork's attempt to spawn a nested agent was rejected.
        let child_t2 = &seen[2];
        let child_results = tool_results_in_messages(&child_t2.messages);
        let nested = child_results
            .iter()
            .find(|(id, _, _)| id == "toolu_child_agent")
            .unwrap_or_else(|| panic!("missing nested agent result: {child_results:?}"));
        assert!(nested.1, "nested agent call must be an error: {}", nested.2);
        assert!(nested.2.contains("nested agents are disabled"), "{}", nested.2);
        assert!(
            child_results.iter().any(|(id, is_error, content)| {
                id == "toolu_parent_fork"
                    && !is_error
                    && content == "Fork started — processing in background"
            }),
            "fork placeholder tool_result stays in the child history: {child_results:?}"
        );

        // The parent received the standard sync trailer with the fork's answer.
        let parent_results = tool_results_in_messages(&seen[3].messages);
        assert_eq!(parent_results.len(), 1);
        assert_eq!(parent_results[0].0, "toolu_parent_fork");
        assert!(!parent_results[0].1);
        assert!(parent_results[0].2.starts_with("[Subagent report] "), "{}", parent_results[0].2);
        assert!(parent_results[0].2.contains("\n  4\n"), "{}", parent_results[0].2);
        assert!(parent_results[0].2.contains("agentId: a"), "{}", parent_results[0].2);
        assert!(
            parent_results[0].2.contains("<usage>turns: 2, input_tokens: 24, output_tokens: 14, duration_ms: "),
            "{}",
            parent_results[0].2
        );

        // The child did not modify the parent's history: no fork directive or nested call
        // leaked into the parent conversation.
        let parent_t2 = &seen[3].messages;
        let parent_serialized = serde_json::to_string(parent_t2).unwrap();
        assert!(!parent_serialized.contains("Fork started — processing in background"), "{parent_serialized}");
        assert!(!parent_serialized.contains("toolu_child_agent"), "{parent_serialized}");
        assert_eq!(ctx.messages.len(), 4, "parent: user, assistant tool_use, tool_result, assistant");
        let summary = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::ToolResult { name, summary, .. } if name == "agent" => Some(summary.clone()),
                _ => None,
            })
            .expect("agent tool summary");
        assert!(summary.starts_with("agent general-purpose → 2 turns, "), "{summary}");
    }

    // ---------- worktree isolation (design doc §2.9 / §8.4) ----------

    fn parent_with_worktree_tool(
        provider: Arc<dyn LlmProvider>,
        dir: &TempDir,
        transcripts: &std::path::Path,
        worktree_base: &std::path::Path,
    ) -> AgentContext {
        let agent_tool: Arc<dyn Tool> = Arc::new(
            SpawnAgentTool::with_transcript_dir(transcripts).with_worktree_dir(worktree_base),
        );
        let registry = builtin_registry_with_agent(agent_tool);
        let agents = AgentRegistry::with_user_dir(dir.path(), None);
        parent_context(provider, registry, dir.path(), agents)
    }

    fn git_branch_exists(repo: &std::path::Path, branch: &str) -> bool {
        std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["rev-parse", "--verify", "--quiet", branch])
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    }

    #[tokio::test]
    async fn worktree_isolation_runs_child_in_worktree_and_keeps_changes() {
        let repo = TempDir::new("wt-agent-repo");
        if crate::context::system_context::init_test_repo(repo.path()).is_none() {
            eprintln!("skipping worktree agent test: git is not available");
            return;
        }
        let base = TempDir::new("wt-agent-base");
        let transcripts = repo.path().join("transcripts");
        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[(
                "toolu_wt",
                "agent",
                json!({
                    "description": "write in worktree",
                    "subagent_type": "general-purpose",
                    "isolation": "worktree",
                    "run_in_background": false,
                    "prompt": "Create wt-test.txt containing from-worktree with the write tool."
                }),
            )]),
            // Child: write relative path -> resolves against the child's cwd (the worktree).
            tool_use_reply(&[(
                "toolu_wt_write",
                "write",
                json!({"file_path": "wt-test.txt", "content": "from-worktree"}),
            )]),
            end_turn_reply("Created wt-test.txt in the worktree."),
            end_turn_reply("Done."),
        ]));
        let mut ctx = parent_with_worktree_tool(provider.clone(), &repo, &transcripts, base.path());
        ctx.push_user_message("create a file in a worktree");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }

        let seen = provider.seen();
        assert_eq!(seen.len(), 4, "parent t1, child t1 write, child t2 end, parent t2");
        let parent_results = tool_results_in_messages(&seen[3].messages);
        assert_eq!(parent_results.len(), 1);
        let content = &parent_results[0].2;
        assert!(!parent_results[0].1, "{content}");

        let agent_id = agent_id_from_result(content);
        let expected_path = base.path().join(&agent_id);
        let expected_branch = crate::agents::worktree::worktree_branch_for(&agent_id);
        assert!(expected_branch.starts_with("oxsy-wt/"), "{expected_branch}");
        assert!(
            content.contains(&format!("worktreePath: {}", expected_path.display())),
            "tool result must report worktreePath: {content}"
        );
        assert!(
            content.contains(&format!("worktreeBranch: {expected_branch}")),
            "tool result must report worktreeBranch: {content}"
        );

        // The child worked inside the worktree: the notice is in its prompt, its write landed
        // in the worktree (not the main checkout), and the worktree/branch were kept.
        let child_t1 = &seen[1];
        assert!(child_t1.system.contains("Worktree isolation"), "{}", child_t1.system);
        assert!(child_t1.system.contains(&expected_path.display().to_string()), "{}", child_t1.system);
        assert!(child_t1.system.contains(&expected_branch), "{}", child_t1.system);
        assert!(expected_path.is_dir(), "worktree kept at {}", expected_path.display());
        assert_eq!(
            std::fs::read_to_string(expected_path.join("wt-test.txt")).unwrap(),
            "from-worktree"
        );
        assert!(
            !repo.path().join("wt-test.txt").exists(),
            "the main checkout must stay untouched"
        );
        assert!(git_branch_exists(repo.path(), &expected_branch), "branch kept");

        // Summary mentions the kept worktree.
        let summary = events
            .iter()
            .find_map(|event| match event {
                AgentEvent::ToolResult { name, summary, .. } if name == "agent" => Some(summary.clone()),
                _ => None,
            })
            .expect("agent summary");
        assert!(summary.contains("worktree"), "{summary}");
        assert!(summary.contains(&expected_branch), "{summary}");

        // Cleanup for the test run.
        let info = crate::agents::worktree::WorktreeIsolation {
            repo_root: crate::agents::worktree::git_toplevel(repo.path()).unwrap(),
            path: expected_path,
            branch: expected_branch,
        };
        crate::agents::worktree::remove_worktree(&info);
        assert!(!info.path.exists());
    }

    #[tokio::test]
    async fn worktree_isolation_removes_clean_worktree_and_omits_worktree_info() {
        let repo = TempDir::new("wt-clean-agent-repo");
        if crate::context::system_context::init_test_repo(repo.path()).is_none() {
            eprintln!("skipping worktree agent test: git is not available");
            return;
        }
        let base = TempDir::new("wt-clean-agent-base");
        let transcripts = repo.path().join("transcripts");
        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[(
                "toolu_wt_clean",
                "agent",
                json!({
                    "description": "read only worktree",
                    "subagent_type": "general-purpose",
                    "isolation": "worktree",
                    "run_in_background": false,
                    "prompt": "Just report done; do not modify any files."
                }),
            )]),
            end_turn_reply("done, no changes"),
            end_turn_reply("Done."),
        ]));
        let mut ctx = parent_with_worktree_tool(provider.clone(), &repo, &transcripts, base.path());
        ctx.push_user_message("run a clean worktree agent");

        let (tx, _rx) = mpsc::unbounded_channel();
        run_agent_loop(&mut ctx, tx).await.unwrap();

        let seen = provider.seen();
        assert_eq!(seen.len(), 3);
        let parent_results = tool_results_in_messages(&seen[2].messages);
        let content = &parent_results[0].2;
        assert!(!parent_results[0].1, "{content}");
        assert!(content.starts_with("[Subagent report] "), "{content}");
        assert!(content.contains("\n  done, no changes\n"), "{content}");
        assert!(!content.contains("worktreePath"), "removed worktree must not be reported: {content}");
        assert!(!content.contains("worktreeBranch"), "{content}");

        let agent_id = agent_id_from_result(content);
        let expected_path = base.path().join(&agent_id);
        let expected_branch = crate::agents::worktree::worktree_branch_for(&agent_id);
        assert!(!expected_path.exists(), "clean worktree removed");
        assert!(!git_branch_exists(repo.path(), &expected_branch), "clean worktree branch deleted");
    }

    #[tokio::test]
    async fn worktree_isolation_outside_git_returns_an_error_result() {
        let dir = TempDir::new("wt-nogit-agent");
        let transcripts = dir.path().join("transcripts");
        let base = TempDir::new("wt-nogit-base");
        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[(
                "toolu_wt_err",
                "agent",
                json!({
                    "description": "worktree in non-git dir",
                    "subagent_type": "general-purpose",
                    "isolation": "worktree",
                    "run_in_background": false,
                    "prompt": "do something"
                }),
            )]),
            end_turn_reply("The worktree agent failed as expected."),
        ]));
        let mut ctx = parent_with_worktree_tool(provider.clone(), &dir, &transcripts, base.path());
        ctx.push_user_message("go");
        let (tx, _rx) = mpsc::unbounded_channel();
        let done = run_agent_loop(&mut ctx, tx).await.unwrap();
        assert_eq!(done.turns, 2);

        let seen = provider.seen();
        assert_eq!(seen.len(), 2, "child must not run when the worktree cannot be created");
        let results = tool_results_in_messages(&seen[1].messages);
        assert_eq!(results.len(), 1);
        assert!(results[0].1, "tool_result must be flagged as an error: {}", results[0].2);
        assert!(results[0].2.contains("<tool_use_error>"), "{}", results[0].2);
        assert!(
            results[0].2.contains("not") && results[0].2.contains("git repository"),
            "clear error expected: {}",
            results[0].2
        );
    }

    // ---------- coordinator mode (design doc §2.9) ----------

    #[test]
    fn should_run_async_is_forced_by_coordinator_mode() {
        // Explicit input wins over definition and config defaults.
        assert!(!should_run_async(Some(false), false, true, false, true));
        assert!(!should_run_async(Some(false), true, true, false, true), "explicit false runs synchronously");
        assert!(should_run_async(Some(true), false, false, false, true));
        // Omitted flag falls back to definition `background` or the session default.
        assert!(should_run_async(None, false, true, false, true));
        assert!(should_run_async(None, true, false, false, true));
        assert!(!should_run_async(None, false, false, false, true));
        // Coordinator mode always forces async.
        assert!(should_run_async(None, false, false, true, true), "coordinator mode forces async");
        assert!(should_run_async(Some(false), false, false, true, true), "coordinator mode forces async");
        assert!(should_run_async(Some(true), false, false, true, true));
        // Auto-continue sessions (web: wait_background_on_end=false) always force async,
        // even when the model explicitly asks for a synchronous call.
        assert!(should_run_async(Some(false), false, false, false, false), "auto-continue forces async");
        assert!(should_run_async(None, false, false, false, false));
    }

    #[tokio::test]
    async fn background_default_config_and_explicit_run_in_background_false() {
        let dir = TempDir::new("bg-default");
        let transcripts = dir.path().join("transcripts");
        // Custom agent with background omitted (false) so only the session config decides.
        let agents_dir = dir.path().join(".0xsy").join("agents");
        std::fs::create_dir_all(&agents_dir).unwrap();
        std::fs::write(
            agents_dir.join("worker.md"),
            "---\nname: worker\ndescription: config-driven worker\ntools: read\nmodel: child-model\n---\nWorker prompt.\n",
        )
        .unwrap();

        // Default config: omitted run_in_background launches in the background.
        let async_provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("async work")]));
        let mut ctx = parent_with_agent_tool(
            Arc::new(ScriptedProvider::new(Vec::new())),
            &dir,
            &transcripts,
        );
        ctx.agents = Arc::new(AgentRegistry::with_user_dir(dir.path(), None));
        ctx.llm_factory = Some(child_model_factory(async_provider.clone()));
        assert!(ctx.agent_background_default, "background default is true");
        let tool = SpawnAgentTool::with_transcript_dir(&transcripts);
        let tool_ctx = tool_ctx_for(&ctx);
        let result = tool
            .call(
                json!({"description": "default bg", "prompt": "do work", "subagent_type": "worker"}),
                &tool_ctx,
            )
            .await
            .unwrap();
        assert!(result.content.starts_with("Async agent launched successfully.\n"), "{}", result.content);
        assert_eq!(result.summary.as_deref(), Some("agent worker launched in background"));
        let id = agent_id_from_result(&result.content);
        let state = ctx.tasks.wait_for_terminal(&id, Duration::from_secs(5)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Completed);
        assert_eq!(state.result.as_deref(), Some("async work"));
        assert_eq!(ctx.tasks.list().len(), 1);

        // Explicit `run_in_background: false` overrides the default and runs synchronously.
        let sync_provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("sync work")]));
        ctx.llm_factory = Some(child_model_factory(sync_provider.clone()));
        let tool_ctx = tool_ctx_for(&ctx);
        let result = tool
            .call(
                json!({
                    "description": "explicit sync",
                    "prompt": "do work now",
                    "subagent_type": "worker",
                    "run_in_background": false
                }),
                &tool_ctx,
            )
            .await
            .unwrap();
        assert!(result.content.starts_with("[Subagent report] "), "{}", result.content);
        assert!(result.content.contains("\n  sync work\n"), "{}", result.content);
        assert!(result.content.contains("<usage>turns: 1"), "{}", result.content);
        assert_eq!(result.summary.as_deref().map(|s| s.starts_with("agent worker → 1 turns")), Some(true));
        assert_eq!(ctx.tasks.list().len(), 1, "sync launch registers no background task");
        assert_eq!(sync_provider.seen().len(), 1);

        // Config `agent_background_default = false`: omitted flag runs synchronously.
        let cfg_provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("cfg sync work")]));
        ctx.agent_background_default = false;
        ctx.llm_factory = Some(child_model_factory(cfg_provider.clone()));
        let tool_ctx = tool_ctx_for(&ctx);
        let result = tool
            .call(
                json!({"description": "config sync", "prompt": "do work now", "subagent_type": "worker"}),
                &tool_ctx,
            )
            .await
            .unwrap();
        assert!(result.content.starts_with("[Subagent report] "), "{}", result.content);
        assert!(result.content.contains("\n  cfg sync work\n"), "{}", result.content);
        assert!(result.content.contains("<usage>turns: 1"), "{}", result.content);
        assert_eq!(ctx.tasks.list().len(), 1, "sync launch registers no background task");
        assert_eq!(cfg_provider.seen().len(), 1);
    }

    #[tokio::test]
    async fn coordinator_mode_launches_workers_asynchronously_without_run_in_background() {
        let dir = TempDir::new("coordinator-async");
        let transcripts = dir.path().join("transcripts");
        let child_provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("worker done")]));
        let mut ctx = parent_with_agent_tool(
            Arc::new(ScriptedProvider::new(Vec::new())),
            &dir,
            &transcripts,
        );
        ctx.coordinator_mode = true;
        ctx.llm_factory = Some(child_model_factory(child_provider.clone()));
        let tool = SpawnAgentTool::with_transcript_dir(&transcripts);
        let function_ctx = tool_ctx_for(&ctx);

        // No run_in_background flag: coordinator mode alone forces the async path.
        let result = tool
            .call(
                json!({
                    "description": "coordinated work",
                    "prompt": "do the work",
                    "model": "child-model"
                }),
                &function_ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error);
        assert!(
            result.content.starts_with("Async agent launched successfully.\n"),
            "coordinator mode must force async: {}",
            result.content
        );
        assert!(result.content.contains("The agent is working in the background."), "{}", result.content);
        let id = agent_id_from_result(&result.content);

        let state = ctx.tasks.wait_for_terminal(&id, Duration::from_secs(5)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Completed);
        assert_eq!(state.result.as_deref(), Some("worker done"));

        // Workers keep normal agent behavior (own prompt + filtered tool pool, not coordinator).
        let seen = child_provider.seen();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].system.contains("general-purpose subagent"), "{}", seen[0].system);
        assert_eq!(
            seen[0].tool_names,
            vec!["bash", "read", "write", "edit", "glob", "grep", "skill", "browser", "traffic_query", "traffic_get", "traffic_replay", "memory", "web_search", "web_fetch", "site_map", "traffic_annotate", "update_topology", "blackboard", "js_analyze", "recon_platform", "respond_to_parent"]
        );
        assert!(!seen[0].tool_names.contains(&"agent".to_string()));
    }

    #[tokio::test]
    async fn worktree_isolation_async_keeps_dirty_worktree_and_reports_it() {
        let repo = TempDir::new("wt-async-repo");
        if crate::context::system_context::init_test_repo(repo.path()).is_none() {
            eprintln!("skipping async worktree test: git is not available");
            return;
        }
        let base = TempDir::new("wt-async-base");
        let transcripts = repo.path().join("transcripts");
        let child_provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[(
                "toolu_async_wt_write",
                "write",
                json!({"file_path": "async-wt.txt", "content": "from-async"}),
            )]),
            end_turn_reply("async wrote a file"),
        ]));
        let mut ctx = parent_with_worktree_tool(
            Arc::new(ScriptedProvider::new(Vec::new())),
            &repo,
            &transcripts,
            base.path(),
        );
        ctx.llm_factory = Some(child_model_factory(child_provider.clone()));
        let tool = SpawnAgentTool::with_transcript_dir(&transcripts).with_worktree_dir(base.path());
        let function_ctx = tool_ctx_for(&ctx);

        let launched = tool
            .call(
                json!({
                    "description": "async worktree",
                    "prompt": "Create async-wt.txt with the write tool.",
                    "model": "child-model",
                    "isolation": "worktree",
                    "run_in_background": true
                }),
                &function_ctx,
            )
            .await
            .unwrap();
        assert!(launched.content.starts_with("Async agent launched successfully.\n"), "{}", launched.content);
        let id = agent_id_from_result(&launched.content);
        let expected_path = base.path().join(&id);
        let expected_branch = crate::agents::worktree::worktree_branch_for(&id);
        let trailer = format!(
            "worktreePath: {}\nworktreeBranch: {expected_branch}",
            expected_path.display()
        );
        assert!(!launched.content.contains("worktreePath"), "launch precedes worktree finalization: {}", launched.content);
        assert!(
            launched.summary.as_deref().unwrap_or("").contains(&expected_branch),
            "launch summary names the worktree branch: {:?}",
            launched.summary
        );

        let state = ctx.tasks.wait_for_terminal(&id, Duration::from_secs(5)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Completed);
        let result = state.result.as_deref().unwrap_or("");
        assert!(result.contains("async wrote a file"), "{result}");
        assert!(result.contains(&trailer), "completed result reports kept worktree: {result}");
        assert_eq!(
            std::fs::read_to_string(expected_path.join("async-wt.txt")).unwrap(),
            "from-async"
        );
        assert!(git_branch_exists(repo.path(), &expected_branch));

        let notifications = ctx.tasks.drain_notifications();
        assert_eq!(notifications.len(), 1);
        assert!(
            notifications[0].contains("  worktreePath: ") && notifications[0].contains("  worktreeBranch: "),
            "report body (including the worktree lines) is indented inside the wrapped result: {}",
            notifications[0]
        );
        assert!(
            notifications[0].contains(&wrap_subagent_report(&format!("async wrote a file\n\n{trailer}"))),
            "{}",
            notifications[0]
        );

        let info = crate::agents::worktree::WorktreeIsolation {
            repo_root: crate::agents::worktree::git_toplevel(repo.path()).unwrap(),
            path: expected_path,
            branch: expected_branch,
        };
        crate::agents::worktree::remove_worktree(&info);
        assert!(!info.path.exists());
    }

    #[tokio::test]
    async fn worktree_isolation_async_failure_removes_clean_worktree() {
        let repo = TempDir::new("wt-async-fail-repo");
        if crate::context::system_context::init_test_repo(repo.path()).is_none() {
            eprintln!("skipping async worktree test: git is not available");
            return;
        }
        let base = TempDir::new("wt-async-fail-base");
        let transcripts = repo.path().join("transcripts");
        let child_provider = Arc::new(ScriptedProvider::new(vec![ScriptedReply::Fail("worker boom".into())]));
        let mut ctx = parent_with_worktree_tool(
            Arc::new(ScriptedProvider::new(Vec::new())),
            &repo,
            &transcripts,
            base.path(),
        );
        ctx.llm_factory = Some(child_model_factory(child_provider));
        let tool = SpawnAgentTool::with_transcript_dir(&transcripts).with_worktree_dir(base.path());
        let function_ctx = tool_ctx_for(&ctx);

        let launched = tool
            .call(
                json!({
                    "description": "failing async worktree",
                    "prompt": "This worker will fail without editing files.",
                    "model": "child-model",
                    "isolation": "worktree",
                    "run_in_background": true
                }),
                &function_ctx,
            )
            .await
            .unwrap();
        let id = agent_id_from_result(&launched.content);
        let expected_path = base.path().join(&id);
        let expected_branch = crate::agents::worktree::worktree_branch_for(&id);

        let state = ctx.tasks.wait_for_terminal(&id, Duration::from_secs(5)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Failed);
        assert!(
            state.error.as_deref().unwrap_or("").contains("worker boom"),
            "{:?}",
            state.error
        );
        assert!(!expected_path.exists(), "clean worktree removed after the worker failed");
        assert!(
            !git_branch_exists(repo.path(), &expected_branch),
            "clean worktree branch deleted after the worker failed"
        );
    }

    #[test]
    fn effort_input_parsing_normalizes_and_rejects_invalid_values() {
        let parsed = parse_input(&json!({
            "description": "d",
            "prompt": "p",
            "effort": "  MeDiUm "
        }))
        .unwrap();
        assert_eq!(parsed.effort.as_deref(), Some("medium"));

        for absent in [
            json!({"description": "d", "prompt": "p"}),
            json!({"description": "d", "prompt": "p", "effort": null}),
            json!({"description": "d", "prompt": "p", "model": null}),
        ] {
            assert_eq!(parse_input(&absent).unwrap().effort, None);
        }

        // Non-string or empty `model` / `effort` values are rejected instead of silently
        // ignored.
        for bad in [
            json!({"description": "d", "prompt": "p", "effort": ""}),
            json!({"description": "d", "prompt": "p", "effort": "  "}),
            json!({"description": "d", "prompt": "p", "effort": 3}),
            json!({"description": "d", "prompt": "p", "model": ""}),
            json!({"description": "d", "prompt": "p", "model": 42}),
            json!({"description": "d", "prompt": "p", "model": ["m"]}),
        ] {
            let err = parse_input(&bad).unwrap_err();
            assert!(err.contains("must be"), "{bad} -> {err}");
        }

        let err = parse_input(&json!({"description": "d", "prompt": "p", "effort": "warp"})).unwrap_err();
        assert!(err.contains("effort") && err.contains("warp"), "{err}");

        // validate_input surfaces the same errors before hooks/permissions run.
        let dir = TempDir::new("bad-model-effort");
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let ctx = parent_with_agent_tool(provider, &dir, &dir.path().join("transcripts"));
        let tool_ctx = tool_ctx_for(&ctx);
        let tool = SpawnAgentTool::new();
        let err = tool
            .validate_input(&json!({"description": "d", "prompt": "p", "model": 123}), &tool_ctx)
            .unwrap_err();
        assert!(err.contains("`model` must be a string"), "{err}");
        let err = tool
            .validate_input(&json!({"description": "d", "prompt": "p", "effort": 123}), &tool_ctx)
            .unwrap_err();
        assert!(err.contains("`effort` must be a string"), "{err}");
    }

    #[tokio::test]
    async fn agent_tool_effort_overrides_definition_and_parent_effort() {
        let dir = TempDir::new("agent-effort-override");
        let transcripts = dir.path().join("transcripts");
        let provider = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("child one"),
            end_turn_reply("child two"),
            end_turn_reply("child three"),
        ]));
        let mut ctx = parent_with_agent_tool(provider.clone(), &dir, &transcripts);
        ctx.reasoning_effort = Some("medium".into());

        let mut registry = AgentRegistry::with_user_dir(dir.path(), None);
        let with_effort = crate::agents::parse_agent_markdown(
            "---\nname: deep-thinker\ndescription: thinks deeply\neffort: high\ntools: [read]\n---\nThink.\n",
        )
        .unwrap();
        registry.insert(with_effort);
        let plain = crate::agents::parse_agent_markdown(
            "---\nname: plain-worker\ndescription: plain\ntools: [read]\n---\nWork.\n",
        )
        .unwrap();
        registry.insert(plain);
        ctx.agents = std::sync::Arc::new(registry);

        let tool = SpawnAgentTool::with_transcript_dir(&transcripts);
        let tool_ctx = tool_ctx_for(&ctx);

        // 1. Agent definition `effort: high` wins over parent's `medium`.
        let r1 = tool
            .call(
                json!({"description": "t1", "prompt": "go", "subagent_type": "deep-thinker", "run_in_background": false}),
                &tool_ctx,
            )
            .await
            .unwrap();
        assert!(!r1.is_error, "{}", r1.content);

        // 2. Explicit tool `effort` parameter wins over agent definition `effort: high`.
        let r2 = tool
            .call(
                json!({"description": "t2", "prompt": "go", "subagent_type": "deep-thinker", "effort": "LOW", "run_in_background": false}),
                &tool_ctx,
            )
            .await
            .unwrap();
        assert!(!r2.is_error, "{}", r2.content);

        // 3. Definition without `effort` inherits parent's `medium`.
        let r3 = tool
            .call(
                json!({"description": "t3", "prompt": "go", "subagent_type": "plain-worker", "run_in_background": false}),
                &tool_ctx,
            )
            .await
            .unwrap();
        assert!(!r3.is_error, "{}", r3.content);

        let seen = provider.seen();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0].reasoning_effort.as_deref(), Some("high"));
        assert_eq!(seen[1].reasoning_effort.as_deref(), Some("low"));
        assert_eq!(seen[2].reasoning_effort.as_deref(), Some("medium"));

        // Invalid `effort` is rejected cleanly (both validate_input and call).
        let bad = json!({
            "description": "t4", "prompt": "go", "subagent_type": "deep-thinker", "effort": "invalid"
        });
        assert!(tool.validate_input(&bad, &tool_ctx).is_err());
        let r_err = tool.call(bad, &tool_ctx).await.unwrap_err();
        assert!(r_err.to_string().contains("effort"), "{r_err}");
    }

    #[test]
    fn max_turns_input_parsing_validates_range_and_integers() {
        for absent in [
            json!({"description": "d", "prompt": "p"}),
            json!({"description": "d", "prompt": "p", "max_turns": null}),
        ] {
            assert_eq!(parse_input(&absent).unwrap().max_turns, None, "{absent}");
        }
        for (value, expected) in [(1u64, 1u32), (500, 500), (25, 25)] {
            let parsed =
                parse_input(&json!({"description": "d", "prompt": "p", "max_turns": value})).unwrap();
            assert_eq!(parsed.max_turns, Some(expected), "{value}");
        }
        for bad in [
            json!({"description": "d", "prompt": "p", "max_turns": 0}),
            json!({"description": "d", "prompt": "p", "max_turns": 501}),
            json!({"description": "d", "prompt": "p", "max_turns": -1}),
            json!({"description": "d", "prompt": "p", "max_turns": 1.5}),
            json!({"description": "d", "prompt": "p", "max_turns": "50"}),
            json!({"description": "d", "prompt": "p", "max_turns": true}),
            json!({"description": "d", "prompt": "p", "max_turns": [10]}),
        ] {
            let err = parse_input(&bad).unwrap_err();
            assert!(err.contains("`max_turns`") && err.contains("1 and 500"), "{bad} -> {err}");
        }

        // Shorter invalid values get a clear range message; validate_input surfaces the same.
        let dir = TempDir::new("bad-max-turns");
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let ctx = parent_with_agent_tool(provider, &dir, &dir.path().join("transcripts"));
        let tool_ctx = tool_ctx_for(&ctx);
        let tool = SpawnAgentTool::new();
        let err = tool
            .validate_input(&json!({"description": "d", "prompt": "p", "max_turns": 0}), &tool_ctx)
            .unwrap_err();
        assert!(err.contains("`max_turns`") && err.contains("got 0"), "{err}");
        let err = tool
            .validate_input(&json!({"description": "d", "prompt": "p", "max_turns": 501}), &tool_ctx)
            .unwrap_err();
        assert!(err.contains("`max_turns`") && err.contains("got 501"), "{err}");
        assert!(tool
            .validate_input(&json!({"description": "d", "prompt": "p", "max_turns": 500}), &tool_ctx)
            .is_ok());
    }

    #[tokio::test]
    async fn agent_tool_max_turns_overrides_definition_and_global_on_sync_and_async_paths() {
        let dir = TempDir::new("agent-max-turns");
        let transcripts = dir.path().join("transcripts");
        let glob_reply = || tool_use_reply(&[("t1", "glob", json!({"pattern": "*"}))]);
        let provider = Arc::new(ScriptedProvider::new(vec![
            glob_reply(),
            glob_reply(),
            glob_reply(),
        ]));
        let mut ctx = parent_with_agent_tool(provider.clone(), &dir, &transcripts);
        ctx.subagent_max_turns = 9;

        let mut registry = AgentRegistry::with_user_dir(dir.path(), None);
        let bounded = crate::agents::parse_agent_markdown(
            "---\nname: bounded-worker\ndescription: bounded\ntools: [glob]\nmax_turns: 5\n---\nWork.\n",
        )
        .unwrap();
        registry.insert(bounded);
        ctx.agents = Arc::new(registry);

        let tool = SpawnAgentTool::with_transcript_dir(&transcripts);
        let tool_ctx = tool_ctx_for(&ctx);

        // Sync: explicit tool `max_turns: 1` wins over frontmatter 5 and global 9.
        let err = tool
            .call(
                json!({
                    "description": "sync bounded",
                    "prompt": "go",
                    "subagent_type": "bounded-worker",
                    "run_in_background": false,
                    "max_turns": 1
                }),
                &tool_ctx,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("max_turns (1)"), "{err}");

        // Sync: without the tool parameter, frontmatter `max_turns` wins over global config.
        let mut registry2 = AgentRegistry::with_user_dir(dir.path(), None);
        let def_two = crate::agents::parse_agent_markdown(
            "---\nname: two-turn-worker\ndescription: two\ntools: [glob]\nmax_turns: 2\n---\nWork.\n",
        )
        .unwrap();
        registry2.insert(def_two);
        // Rebuild the parent snapshot with the new registry while keeping the same transcript dir.
        ctx.agents = Arc::new(registry2);
        ctx.subagent_max_turns = 9;
        let tool_ctx = tool_ctx_for(&ctx);
        let err = tool
            .call(
                json!({
                    "description": "sync def",
                    "prompt": "go",
                    "subagent_type": "two-turn-worker",
                    "run_in_background": false
                }),
                &tool_ctx,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("max_turns (2)"), "{err}");

        // Async: with no definition/parameter limit, the global `subagent_max_turns` (3)
        // applies to background subagents too.
        ctx.subagent_max_turns = 3;
        let provider_async = Arc::new(ScriptedProvider::new(vec![
            glob_reply(),
            glob_reply(),
            glob_reply(),
        ]));
        ctx.llm = provider_async;
        ctx.llm_factory = None;
        let tool_ctx = tool_ctx_for(&ctx);
        let result = tool
            .call(
                json!({
                    "description": "async global",
                    "prompt": "go",
                    "subagent_type": "general-purpose",
                    "run_in_background": true
                }),
                &tool_ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        let id = agent_id_from_result(&result.content);
        let state = ctx.tasks.wait_for_terminal(&id, Duration::from_secs(5)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Failed);
        let error = state.error.unwrap_or_default();
        assert!(error.contains("max_turns (3)"), "{error}");
    }

    #[tokio::test]
    async fn auto_continue_session_forces_async_launch_and_blocks_blocking_task_output() {
        let dir = TempDir::new("auto-continue-async");
        let transcripts = dir.path().join("transcripts");
        let child_provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("background done")]));
        let mut ctx = parent_with_agent_tool(
            Arc::new(ScriptedProvider::new(Vec::new())),
            &dir,
            &transcripts,
        );
        ctx.wait_background_on_end = false;
        ctx.agent_background_default = false;
        ctx.llm_factory = Some(child_model_factory(child_provider.clone()));
        let tool = SpawnAgentTool::with_transcript_dir(&transcripts);
        let tool_ctx = tool_ctx_for(&ctx);

        // Explicit run_in_background=false is ignored in auto-continue (web) sessions.
        let result = tool
            .call(
                json!({
                    "description": "forced background",
                    "prompt": "do work",
                    "subagent_type": "general-purpose",
                    "model": "child-model",
                    "run_in_background": false
                }),
                &tool_ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error);
        assert!(
            result.content.starts_with("Async agent launched successfully.\n"),
            "auto-continue forces background: {}",
            result.content
        );
        let id = agent_id_from_result(&result.content);
        let state = ctx.tasks.wait_for_terminal(&id, Duration::from_secs(5)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Completed);
        assert_eq!(state.result.as_deref(), Some("background done"));

        // A blocking task_output wait on a running agent is rejected in auto-continue
        // sessions; non-blocking status peeks still work.
        let mut running = crate::tasks::TaskState::new_agent(
            "slow-auto",
            "long worker",
            "general-purpose",
            "test-model",
            transcripts.join("slow-auto.jsonl"),
        );
        running.status = TaskStatus::Running;
        ctx.tasks.register(running);
        let tctx = tool_ctx_for(&ctx);
        let blocked = TaskOutputTool::new()
            .call(json!({"task_id": "slow-auto", "block": true, "timeout_ms": 5_000}), &tctx)
            .await
            .unwrap();
        assert!(blocked.is_error, "{}", blocked.content);
        assert!(blocked.content.contains("blocking waits on background agents are disabled"), "{}", blocked.content);
        assert!(blocked.content.contains("block=false"), "{}", blocked.content);
        let peek = TaskOutputTool::new()
            .call(json!({"task_id": "slow-auto", "block": false}), &tctx)
            .await
            .unwrap();
        assert!(!peek.is_error, "{}", peek.content);
        assert!(peek.content.contains("Status: running"), "{}", peek.content);
    }
}
