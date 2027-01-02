//! Tool contract (Phase 1 simplified version of design doc §8.3).
//!
//! Defaults are fail-closed: a tool is assumed to be neither read-only nor safe for
//! concurrent execution unless it says otherwise.

use crate::agents::runtime::ParentAgentState;
use crate::core::events::AgentEvent;
use crate::permissions::PermissionDecision;
use crate::skills::registry::SkillRegistry;
use crate::tasks::TaskRegistry;
use crate::tools::registry::ToolRegistry;
use async_trait::async_trait;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio::sync::mpsc;

/// Runtime context handed to every tool call.
#[derive(Debug, Clone)]
pub struct ToolContext {
    /// Working directory in which tools operate.
    pub cwd: PathBuf,
    /// Default timeout for bash commands (milliseconds).
    pub bash_timeout_ms: u64,
    /// Maximum number of characters a tool result may contain before truncation.
    pub max_result_size_chars: usize,
    /// Directory where full tool outputs are persisted.
    pub tool_output_dir: PathBuf,
    /// Snapshot of the calling agent, attached per tool round by
    /// [`crate::core::AgentContext::execution_env`]. `None` outside an agent loop; used by
    /// the `agent` tool to derive a child context.
    pub parent_agent: Option<Arc<ParentAgentState>>,
    /// `tool_use` id of the parent tool call that is currently executing. Set per call by the
    /// orchestrator; the `agent` tool copies it onto forwarded subagent events and
    /// [`crate::core::events::AgentEvent::SubagentEvent`] tags them with it. `None` outside a
    /// tool round.
    pub parent_tool_use_id: Option<String>,
    /// Event channel of the run that is currently executing this tool call. Set per call by
    /// the orchestrator; the `agent` tool forwards synchronous subagent events to it.
    pub subagent_event_tx: Option<mpsc::UnboundedSender<AgentEvent>>,
    /// Skill registry available to the `skill` tool. Set by
    /// [`crate::core::AgentContext::from_config`] (and shared with child agents);
    /// `None` outside an agent context.
    pub skills: Option<Arc<SkillRegistry>>,
    /// Background task registry shared with the agent loop. Used by `task_output`,
    /// `task_stop` and `send_message`; `None` outside an agent context.
    pub tasks: Option<Arc<TaskRegistry>>,
    /// Tool registry of the calling agent. Used by `tool_search` to look up deferred tools
    /// and activate the ones it loads; `None` outside an agent context.
    pub tools: Option<Arc<ToolRegistry>>,
    /// Session identifier of the calling session (web / CLI session id, inherited from the
    /// root session by subagents). Used by `browser` to pick its isolated pool instance.
    pub session_id: Option<String>,
    /// Owning project id of the calling session (inherited from the root session by
    /// subagents). Used by traffic / vulnerability tools to attribute data to a project.
    pub project_id: Option<String>,
    /// Caller identity of the agent invoking the tool (`"main"` for the main agent, or the
    /// subagent's `agent_id`). Used as sidecar `owner` for tab-level isolation.
    pub caller_id: Option<String>,
    /// Shared traffic store for agent-initiated traffic (`web_fetch` + bash/skill capture
    /// proxy). Injected by the Web layer; `None` for CLI/standalone contexts so agent traffic
    /// capture is skipped naturally.
    pub traffic: Option<Arc<crate::traffic::TrafficStore>>,
}

impl ToolContext {
    /// Cooperative cancel flag of the agent run executing this tool call, read from the
    /// parent-agent snapshot attached by `AgentContext::execution_env`. `None` outside an
    /// agent loop (unit tests / standalone tool calls) or for runs that cannot be cancelled.
    ///
    /// Long-running tools (foreground `bash`, blocking `task_output`) race their wait against
    /// this flag so `task_stop` / session interruption stops them promptly.
    pub fn cancel_flag(&self) -> Option<Arc<AtomicBool>> {
        self.parent_agent.as_ref().and_then(|parent| parent.cancel_flag.clone())
    }

    /// Project/session scope hard gate attached to the calling agent run. Read from the
    /// parent-agent snapshot (set per call by `AgentContext::execution_env`) so `ToolContext`
    /// needs no extra field and every derived subagent inherits the same policy.
    pub fn scope(&self) -> Option<Arc<crate::scope::ScopePolicy>> {
        self.parent_agent.as_ref().and_then(|parent| parent.scope.clone())
    }

    /// Engagement workflow mode of the calling agent run, read from the parent-agent
    /// snapshot attached per tool call by `AgentContext::execution_env` (so every derived
    /// subagent inherits it). Defaults to `RedTeam` outside an agent loop.
    pub fn engagement_mode(&self) -> crate::engagement::EngagementMode {
        self.parent_agent
            .as_ref()
            .map(|parent| parent.engagement_mode)
            .unwrap_or_default()
    }
}

/// Test helper: attach a scope policy to a standalone `ToolContext` by building a parent-agent
/// snapshot that carries it (production contexts get this from `AgentContext::execution_env`).
#[cfg(test)]
pub(crate) fn tool_ctx_with_test_scope(
    mut ctx: ToolContext,
    scope: crate::scope::ScopePolicy,
) -> ToolContext {
    use crate::agents::registry::AgentRegistry;
    use crate::agents::testing::{ScriptedProvider, parent_context};
    use crate::tools::registry::ToolRegistry;

    let provider = Arc::new(ScriptedProvider::new(Vec::new()));
    let agents = AgentRegistry::with_user_dir(&ctx.cwd, None);
    let mut parent = parent_context(provider, ToolRegistry::new(), &ctx.cwd, agents);
    parent.scope = Some(Arc::new(scope));
    ctx.parent_agent = Some(Arc::new(ParentAgentState::from_context(&parent)));
    ctx
}

/// Test helper: attach an engagement mode to a standalone `ToolContext` via a parent-agent
/// snapshot (mirrors production `AgentContext::execution_env`).
#[cfg(test)]
pub(crate) fn tool_ctx_with_test_engagement_mode(
    mut ctx: ToolContext,
    mode: crate::engagement::EngagementMode,
) -> ToolContext {
    use crate::agents::registry::AgentRegistry;
    use crate::agents::testing::{ScriptedProvider, parent_context};
    use crate::tools::registry::ToolRegistry;

    let provider = Arc::new(ScriptedProvider::new(Vec::new()));
    let agents = AgentRegistry::with_user_dir(&ctx.cwd, None);
    let mut parent = parent_context(provider, ToolRegistry::new(), &ctx.cwd, agents);
    parent.engagement_mode = mode;
    parent.scope = ctx.scope();
    parent.session_id = ctx.session_id.clone().unwrap_or_default();
    ctx.parent_agent = Some(Arc::new(ParentAgentState::from_context(&parent)));
    ctx
}

/// One inline base64 image attached to a [`ToolResult`] (design doc §13.1).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ToolImage {
    /// Image MIME type (e.g. `image/png`, `image/jpeg`).
    pub media_type: String,
    /// Base64-encoded image bytes (no data-url prefix).
    pub data_base64: String,
}

impl ToolImage {
    pub fn new(media_type: impl Into<String>, data_base64: impl Into<String>) -> Self {
        Self { media_type: media_type.into(), data_base64: data_base64.into() }
    }
}

/// What a tool returns to the agent loop.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ToolResult {
    /// Text content that is sent back to the model as the `tool_result` block.
    pub content: String,
    /// Whether the call failed (sets `is_error` on the `tool_result` block).
    pub is_error: bool,
    /// Optional one-line activity summary for the CLI (e.g. `echo hi → exit 0 (0.01s)`).
    pub summary: Option<String>,
    /// Inline images sent to the model as `image` content blocks inside the `tool_result`
    /// (multimodal result; empty for text-only tools).
    #[serde(default)]
    pub images: Vec<ToolImage>,
}

impl ToolResult {
    pub fn ok(content: impl Into<String>) -> Self {
        Self { content: content.into(), is_error: false, summary: None, images: Vec::new() }
    }

    pub fn error(content: impl Into<String>) -> Self {
        Self { content: content.into(), is_error: true, summary: None, images: Vec::new() }
    }

    pub fn with_summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = Some(summary.into());
        self
    }

    /// Attach inline images to this result (builder style).
    pub fn with_images(mut self, images: Vec<ToolImage>) -> Self {
        self.images = images;
        self
    }

    /// Convenience constructor for a successful result carrying text and inline images.
    pub fn text_and_images(text: impl Into<String>, images: Vec<ToolImage>) -> Self {
        Self { content: text.into(), is_error: false, summary: None, images }
    }
}

/// Fatal tool error. The agent loop converts it into an error `tool_result`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolError {
    pub message: String,
}

impl ToolError {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ToolError {}

#[async_trait]
pub trait Tool: Send + Sync {
    /// Unique tool name as exposed to the model.
    fn name(&self) -> &str;
    /// Short description sent to the model with the tool definition.
    fn description(&self) -> &str;
    /// JSON Schema describing the tool input object.
    fn input_schema(&self) -> serde_json::Value;
    /// Execute the tool. `input` is the raw `tool_use.input` object from the model.
    async fn call(&self, input: serde_json::Value, ctx: &ToolContext) -> Result<ToolResult, ToolError>;

    fn is_read_only(&self, _input: &serde_json::Value) -> bool {
        false
    }

    fn is_concurrency_safe(&self, _input: &serde_json::Value) -> bool {
        false
    }

    fn max_result_size_chars(&self) -> usize {
        30_000
    }

    /// Validate the model-supplied input before hooks and permissions run. Returning `Err`
    /// turns the call into a `<tool_use_error>` result without running the tool.
    fn validate_input(&self, _input: &serde_json::Value, _ctx: &ToolContext) -> Result<(), String> {
        Ok(())
    }

    /// Tool-specific permission check, consulted by the permission checker after the deny /
    /// ask / allow rules (and before the mode fallback). The default simply defers to the
    /// generic permission system.
    fn check_permissions(
        &self,
        _input: &serde_json::Value,
        _ctx: &ToolContext,
    ) -> PermissionDecision {
        PermissionDecision::Allow
    }

    /// SRC-mode non-destructive red line (BUG-32). Returning `Some(reason)` requires explicit
    /// user confirmation (`Ask`) in SRC sessions; the permission checker applies this gate
    /// **before** `bypassPermissions`, `allow` rules and inline-skill allow rules so the
    /// SRC red line can never be silently bypassed. `Deny`/`Plan` modes still deny.
    /// Default: no SRC-specific restriction.
    fn src_redline(&self, _input: &serde_json::Value, _ctx: &ToolContext) -> Option<String> {
        None
    }

    /// Dangerous-operation gate (delete / move / overwrite / disk / remote destruction /
    /// non-safe HTTP method replay). Returning `Some(hit)` makes the permission checker ask
    /// the user before allow rules and inline-skill `allowed-tools` in every mode including
    /// `bypassPermissions`; Plan mode denies, `dontAsk` denies, deny rules and hard denies
    /// still win; `risk_gate.enabled=false` disables the gate. The checker decides whether the hit's level is covered by the
    /// configured gate level and whether the target is exempt (deletes ignore both and always
    /// prompt), so tools only report the raw classification. Default: no risk (`None`).
    fn risk_assessment(
        &self,
        _input: &serde_json::Value,
        _ctx: &ToolContext,
    ) -> Option<crate::tools::risk::RiskHit> {
        None
    }

    /// The value matched by `tool(pattern)` permission rules — e.g. the `command` for bash,
    /// the `file_path` for read/write/edit, the `pattern` for glob/grep. `None` means
    /// `tool(pattern)` rules never match this tool (whole-tool rules still do).
    fn permission_subject(&self, _input: &serde_json::Value) -> Option<String> {
        None
    }

    /// Whether the tool is deferred by default: it stays registered and callable, but its
    /// schema is omitted from the SDK tool list sent to the model until a `tool_search` call
    /// activates it (design doc §5.6). Default: `false` (eagerly loaded).
    fn should_defer(&self) -> bool {
        false
    }

    /// Whether the tool must always be sent to the model even when [`Tool::should_defer`] is
    /// `true` (for example MCP tools with `_meta["anthropic/alwaysLoad"]`). Default: `false`.
    fn always_load(&self) -> bool {
        false
    }

    /// Extra search text used by `tool_search` in addition to the name and description (for
    /// example an MCP tool's `_meta["anthropic/searchHint"]`). Default: `None`.
    fn search_hint(&self) -> Option<&str> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dummy;

    #[async_trait]
    impl Tool for Dummy {
        fn name(&self) -> &str {
            "dummy"
        }
        fn description(&self) -> &str {
            "dummy tool"
        }
        fn input_schema(&self) -> serde_json::Value {
            serde_json::json!({"type": "object", "properties": {}})
        }
        async fn call(&self, _input: serde_json::Value, _ctx: &ToolContext) -> Result<ToolResult, ToolError> {
            Ok(ToolResult::ok("ok"))
        }
    }

    #[test]
    fn defaults_are_fail_closed() {        let tool = Dummy;
        let input = serde_json::json!({});
        assert!(!tool.is_read_only(&input));
        assert!(!tool.is_concurrency_safe(&input));
        assert_eq!(tool.max_result_size_chars(), 30_000);
        // New extension points default to "no opinion": valid, no tool-level permission
        // verdict (the generic checker decides), and no permission subject.
        let ctx = ToolContext {
            caller_id: None,
            session_id: None,
            project_id: None,
            cwd: std::path::PathBuf::from("."),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 100,
            tool_output_dir: std::env::temp_dir(),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        };
        assert_eq!(tool.validate_input(&input, &ctx), Ok(()));
        assert_eq!(tool.check_permissions(&input, &ctx), PermissionDecision::Allow);
        assert_eq!(tool.permission_subject(&input), None);
        assert_eq!(tool.src_redline(&input, &ctx), None);
        assert_eq!(tool.risk_assessment(&input, &ctx), None);
        // Deferred-loading and search extension points also default to "no opinion".
        assert!(!tool.should_defer());
        assert!(!tool.always_load());
        assert_eq!(tool.search_hint(), None);
    }

    #[test]
    fn tool_result_text_helpers_and_images_builder() {
        let plain = ToolResult::ok("hello");
        assert!(plain.images.is_empty());
        assert!(ToolResult::error("boom").images.is_empty());

        let images = vec![ToolImage::new("image/png", "QUFBQQ==")];
        let with_images = ToolResult::ok("shot").with_images(images.clone());
        assert_eq!(with_images.content, "shot");
        assert!(!with_images.is_error);
        assert_eq!(with_images.images, images);
        assert_eq!(with_images.summary, None);

        let combined = ToolResult::text_and_images("caption", images.clone())
            .with_summary("agent screenshot");
        assert_eq!(combined.content, "caption");
        assert_eq!(combined.images, images);
        assert_eq!(combined.summary.as_deref(), Some("agent screenshot"));
        assert!(!combined.is_error);

        // JSON round-trip keeps the image payload.
        let json = serde_json::to_value(&combined).unwrap();
        assert_eq!(json["images"][0]["media_type"], "image/png");
        assert_eq!(json["images"][0]["data_base64"], "QUFBQQ==");
    }
}
